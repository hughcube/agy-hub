package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hughcube/agy-hub/internal/assets"
	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/probe"
)

func gzipBytes(b []byte) []byte {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	_, _ = gw.Write(b)
	_ = gw.Close()
	return buf.Bytes()
}

func gunzipBytes(t *testing.T, b []byte) []byte {
	t.Helper()
	gr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("gunzip failed: %v", err)
	}
	defer gr.Close()
	out, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("gunzip read failed: %v", err)
	}
	return out
}

func newTestProxyServer(t *testing.T, upstreamHandler http.HandlerFunc) (*Server, *httptest.Server, *AuthStore) {
	t.Helper()
	up := httptest.NewServer(upstreamHandler)
	t.Cleanup(up.Close)

	u, _ := url.Parse(up.URL)
	port, _ := strconv.Atoi(u.Port())

	cfg := config.Default()
	cfg.HubHost = "127.0.0.1"
	cfg.HubPort = port
	cfg.ProxyHost = "127.0.0.1"
	cfg.ProxyPort = 4401

	paths := config.ResolvePaths(cfg, t.TempDir(), t.TempDir()+"/config.json", config.Overrides{})
	auth := NewAuthStore(cfg.HubHost, cfg.HubPort)
	auth.SetSessionForTest("test-session-token-123456")

	srv := NewServer(cfg, paths, auth, Hooks{
		HubRefreshHandler: func(_ context.Context, force, reloadAnyway, confirmRestart bool) (int, map[string]any) {
			return 200, map[string]any{"ok": true, "force": force, "reload_anyway": reloadAnyway, "confirm_restart": confirmRestart}
		},
		TakeoverInspect: func(_ context.Context, cid string) (int, map[string]any) {
			return 200, map[string]any{"ok": true, "cid": cid}
		},
		TakeoverExecute: func(_ context.Context, cid, tok string, allowCancel, forceRestart bool) (int, map[string]any) {
			return 200, map[string]any{"ok": true, "cid": cid, "token_ok": tok != ""}
		},
	})
	return srv, up, auth
}

func TestHostAllowlistAndOriginDefense(t *testing.T) {
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	})

	// Evil Host rejected (DNS Rebinding defense)
	req := httptest.NewRequest("GET", "http://evil.attacker.com/__agy_health", nil)
	req.Host = "evil.attacker.com"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("expected 403 for evil Host, got %d", rec.Code)
	}

	// Cross-origin POST rejected
	req2 := httptest.NewRequest("POST", "http://127.0.0.1:4401/__agy_hub/refresh", strings.NewReader("{}"))
	req2.Host = "127.0.0.1:4401"
	req2.Header.Set("Origin", "http://evil.attacker.com")
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("x-codeium-csrf-token", "test-session-token-123456")
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	if rec2.Code != 403 {
		t.Fatalf("expected 403 for cross-origin POST, got %d", rec2.Code)
	}
}

func TestPrivacyGuardCachePoisoningAnd304(t *testing.T) {
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {})
	_, _, sha12 := srv.guardCache.Get()

	// Exact ?v=<sha12> gets immutable
	req := httptest.NewRequest("GET", "http://127.0.0.1:4401/__agy_assets/privacy_guard.js?v="+sha12, nil)
	req.Host = "127.0.0.1:4401"
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("expected 200 immutable for exact ?v=, got %d cc=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzipped privacy_guard.js")
	}

	// Wrong/extra query parameter gets no-store (anti-cache-poisoning!)
	reqBad := httptest.NewRequest("GET", "http://127.0.0.1:4401/__agy_assets/privacy_guard.js?v=wrong1234567", nil)
	reqBad.Host = "127.0.0.1:4401"
	recBad := httptest.NewRecorder()
	srv.ServeHTTP(recBad, reqBad)
	if recBad.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected no-store for wrong ?v=, got %q", recBad.Header().Get("Cache-Control"))
	}

	// If-None-Match returns 304 without Content-Length
	req304 := httptest.NewRequest("GET", "http://127.0.0.1:4401/__agy_assets/privacy_guard.js?v="+sha12, nil)
	req304.Host = "127.0.0.1:4401"
	req304.Header.Set("If-None-Match", `W/"`+sha12+`"`)
	rec304 := httptest.NewRecorder()
	srv.ServeHTTP(rec304, req304)
	if rec304.Code != 304 || rec304.Header().Get("Content-Length") != "" {
		t.Fatalf("expected 304 without Content-Length, got %d cl=%q", rec304.Code, rec304.Header().Get("Content-Length"))
	}
}

func TestFiveGateSecurityAndGzipBombDefense(t *testing.T) {
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {})

	// Missing Content-Type: application/json -> 415
	req415 := httptest.NewRequest("POST", "http://127.0.0.1:4401/__agy_hub/refresh", strings.NewReader(`{}`))
	req415.Host = "127.0.0.1:4401"
	req415.Header.Set("Origin", "http://127.0.0.1:4401")
	req415.Header.Set("x-codeium-csrf-token", "test-session-token-123456")
	req415.Header.Set("Content-Type", "text/plain")
	rec415 := httptest.NewRecorder()
	srv.ServeHTTP(rec415, req415)
	if rec415.Code != 415 {
		t.Fatalf("expected 415, got %d", rec415.Code)
	}

	// Gzip Bomb on 4KB endpoint -> 413
	bomb := gzipBytes(bytes.Repeat([]byte("A"), 20000))
	reqBomb := httptest.NewRequest("POST", "http://127.0.0.1:4401/__agy_hub/refresh", bytes.NewReader(bomb))
	reqBomb.Host = "127.0.0.1:4401"
	reqBomb.Header.Set("Origin", "http://127.0.0.1:4401")
	reqBomb.Header.Set("x-codeium-csrf-token", "test-session-token-123456")
	reqBomb.Header.Set("Content-Type", "application/json")
	reqBomb.Header.Set("Content-Encoding", "gzip")
	reqBomb.Header.Set("X-Agy-Req-Encoding", "gzip")
	recBomb := httptest.NewRecorder()
	srv.ServeHTTP(recBomb, reqBomb)
	if recBomb.Code != 413 {
		t.Fatalf("expected 413 for gzip bomb on builtin endpoint, got %d (%s)", recBomb.Code, recBomb.Body.String())
	}

	// Valid gzipped JSON passes all 5 gates
	validGZ := gzipBytes([]byte(`{"force":true}`))
	reqOK := httptest.NewRequest("POST", "http://127.0.0.1:4401/__agy_hub/refresh", bytes.NewReader(validGZ))
	reqOK.Host = "127.0.0.1:4401"
	reqOK.Header.Set("Origin", "http://127.0.0.1:4401")
	reqOK.Header.Set("x-codeium-csrf-token", "test-session-token-123456")
	reqOK.Header.Set("Content-Type", "application/json")
	reqOK.Header.Set("Content-Encoding", "gzip")
	reqOK.Header.Set("X-Agy-Req-Encoding", "gzip")
	recOK := httptest.NewRecorder()
	srv.ServeHTTP(recOK, reqOK)
	if recOK.Code != 200 || !strings.Contains(recOK.Body.String(), `"force":true`) {
		t.Fatalf("expected 200 with decompressed force:true, got %d %s", recOK.Code, recOK.Body.String())
	}
}

func TestMainJSPatchingAndHTMLInjection(t *testing.T) {
	mainJS := `var x="https://fonts.googleapis.com/css2?family=${f}";var c={REPORTING_ENABLED:!0};var r="https://csp.withgoogle.com/csp/lcreport/";var a="https://www.gstatic.com/antigravity/logos/a.png";`
	patched := string(PatchMainJS([]byte(mainJS)))
	if strings.Contains(patched, "fonts.googleapis.com") || strings.Contains(patched, "csp.withgoogle.com") || strings.Contains(patched, "https://www.gstatic.com/antigravity") || strings.Contains(patched, "REPORTING_ENABLED:!0") {
		t.Fatalf("PatchMainJS failed to localize/neutralize external URLs: %s", patched)
	}
	if !strings.Contains(patched, "/__agy_assets/empty.css") || !strings.Contains(patched, "/__agy_ext_raw/www.gstatic.com/antigravity/logos/") || !strings.Contains(patched, "REPORTING_ENABLED:!1") {
		t.Fatalf("PatchMainJS missing localized replacements: %s", patched)
	}

	rawHTML := `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,viewport-fit=cover"><link rel="preconnect" href="https://fonts.googleapis.com"><link rel="icon" type="image/svg+xml" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>🎁</text></svg>" /><script>window.__APP_CONFIG__={"csrfToken":null,"foo":"bar"};</script></head><body>hi</body></html>`
	outHTML := string(PatchIndexHTML([]byte(rawHTML), "my-secret-sess", "abc123def456"))
	if !strings.Contains(outHTML, `csrfToken:"my-secret-sess"`) && !strings.Contains(outHTML, `"csrfToken":"my-secret-sess"`) {
		t.Fatalf("CSRF token not injected into __APP_CONFIG__: %s", outHTML)
	}
	if !strings.Contains(outHTML, `/__agy_assets/privacy_guard.js?v=abc123def456`) {
		t.Fatalf("privacy_guard.js script tag missing: %s", outHTML)
	}
	if strings.Contains(outHTML, "fonts.googleapis.com") || strings.Contains(outHTML, "viewport-fit=cover") || strings.Contains(outHTML, "🎁") || strings.Contains(outHTML, "font-size='90'") {
		t.Fatalf("external hint, inline SVG icon tail, or viewport-fit=cover leaked: %s", outHTML)
	}
}

func TestUpstreamRequestDecompressionAndDownstreamSpill(t *testing.T) {
	var seenBody string
	var seenCE string
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/echo" {
			seenCE = r.Header.Get("Content-Encoding")
			b, _ := io.ReadAll(r.Body)
			seenBody = string(b)
			w.Header().Set("Content-Type", "application/json")
			// Send compressible > 512B JSON response
			_, _ = w.Write([]byte(`{"data":"` + strings.Repeat("hello-world-", 80) + `"}`))
			return
		}
		if r.URL.Path == "/slow-chunk" {
			w.Header().Set("Content-Type", "application/json")
			fl := w.(http.Flusher)
			_, _ = w.Write([]byte(`{"part1":"`))
			fl.Flush()
			time.Sleep(150 * time.Millisecond)
			_, _ = w.Write([]byte(`part2"}`))
			fl.Flush()
		}
	})

	// Upstream gzipped POST -> transparently decompressed before hub; response gzipped back to client
	gzReq := gzipBytes([]byte(`{"hello":"from-browser"}`))
	req := httptest.NewRequest("POST", "http://127.0.0.1:4401/echo", bytes.NewReader(gzReq))
	req.Host = "127.0.0.1:4401"
	req.Header.Set("Origin", "http://127.0.0.1:4401")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("X-Agy-Req-Encoding", "gzip")
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != 200 || seenCE != "" || seenBody != `{"hello":"from-browser"}` {
		t.Fatalf("upstream decompression mismatch: code=%d seenCE=%q seenBody=%q", rec.Code, seenCE, seenBody)
	}
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzipped downstream response")
	}
	plain := string(gunzipBytes(t, rec.Body.Bytes()))
	if !strings.Contains(plain, "hello-world-") {
		t.Fatalf("unexpected gunzipped response: %s", plain)
	}

	// ProbeBodyBoundedOrSpill lossless timeout spill test
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte("chunk-1-"))
		time.Sleep(80 * time.Millisecond)
		_, _ = pw.Write([]byte("chunk-2-end"))
		_ = pw.Close()
	}()
	probed, complete, rest, err := ProbeBodyBoundedOrSpill(pr, 1024*1024, 30*time.Millisecond)
	if err != nil || complete {
		t.Fatalf("expected timeout spill, got complete=%v err=%v", complete, err)
	}
	tail, err := io.ReadAll(rest)
	if err != nil {
		t.Fatalf("spill rest read failed: %v", err)
	}
	if got := string(probed) + string(tail); got != "chunk-1-chunk-2-end" {
		t.Fatalf("lossless spill failed: got %q", got)
	}
}

func TestExtRawSSRFValidation(t *testing.T) {
	if _, _, _, ok := ParseExtRawTarget("/__agy_ext_raw/169.254.169.254/latest/meta-data", ""); ok {
		t.Fatal("SSRF to metadata IP must be blocked")
	}
	if _, _, _, ok := ParseExtRawTarget("/__agy_ext_raw/www.gstatic.com/foo/%2e%2e/bar", ""); ok {
		t.Fatal("encoded path traversal must be blocked")
	}
	host, remote, isImg, ok := ParseExtRawTarget("/__agy_ext_raw/www.gstatic.com/antigravity/logos/a.png", "v=1")
	if !ok || host != "www.gstatic.com" || !isImg || remote != "https://www.gstatic.com/antigravity/logos/a.png?v=1" {
		t.Fatalf("valid ext_raw target rejected: ok=%v host=%s remote=%s isImg=%v", ok, host, remote, isImg)
	}
}

func TestHeadRequestDoesNotPoisonCaches(t *testing.T) {
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/main.js" {
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			if r.Method == http.MethodHead {
				w.Header().Set("Content-Length", "18")
				w.WriteHeader(200)
				return
			}
			_, _ = w.Write([]byte(`console.log("ok");`))
			return
		}
		if r.URL.Path == "/jetbox.css" {
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
			if r.Method == http.MethodHead {
				w.Header().Set("Content-Length", "16")
				w.WriteHeader(200)
				return
			}
			_, _ = w.Write([]byte(`body{color:#fff}`))
			return
		}
	})

	// 1. Cold HEAD must NOT write 0 bytes into cache
	for _, p := range []string{"/main.js?v=1", "/jetbox.css?v=1"} {
		reqH := httptest.NewRequest("HEAD", "http://127.0.0.1:4401"+p, nil)
		reqH.Host = "127.0.0.1:4401"
		recH := httptest.NewRecorder()
		srv.ServeHTTP(recH, reqH)
		if recH.Code != 200 {
			t.Fatalf("HEAD %s expected 200, got %d", p, recH.Code)
		}

		reqG := httptest.NewRequest("GET", "http://127.0.0.1:4401"+p, nil)
		reqG.Host = "127.0.0.1:4401"
		recG := httptest.NewRecorder()
		srv.ServeHTTP(recG, reqG)
		if recG.Code != 200 || recG.Body.Len() == 0 {
			t.Fatalf("GET %s after cold HEAD returned empty body (cache poisoned!): code=%d len=%d", p, recG.Code, recG.Body.Len())
		}
	}
}

func TestCSRFTokenDollarLiteralAndOpenRedirectAndWebSocketGates(t *testing.T) {
	// Token containing $1 / $$ / $x must not be regex-expanded
	raw := `<html><head><script>window.__APP_CONFIG__={"csrfToken":null};</script></head></html>`
	tok := `tok$1$$$name_xyz`
	out, ok := InjectCSRFTokenHTML([]byte(raw), tok)
	if !ok || !strings.Contains(string(out), `"csrfToken":"tok$1$$$name_xyz"`) {
		t.Fatalf("dollar characters in CSRF token corrupted: %s", string(out))
	}

	// Open redirect defenses including /\evil.com and //evil.com
	cases := map[string]string{
		`http://localhost:4400/\evil.com`:   `/evil.com`,
		`http://127.0.0.1:4400//evil.com#t=secret`: `/evil.com`,
		`/\evil.com`:                        `/evil.com`,
		`//evil.com/path`:                   `/evil.com/path`,
	}
	for in, want := range cases {
		if got := rewriteUpstreamLocation(in, 4400); got != want {
			t.Fatalf("rewriteUpstreamLocation(%q) = %q, want %q", in, got, want)
		}
	}

	// WebSocket method & body smuggling gates + Telemetry RPC fixed MIME
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Report-To", `{"group":"default"}`)
		w.Header().Set("NEL", `{"report_to":"default"}`)
		w.Header().Set("Access-Control-Allow-Origin", "*")
		_, _ = w.Write([]byte(`<!doctype html><html><head><link href="https://fonts.googleapis.com" rel="preconnect"><script>window.__APP_CONFIG__={"csrfToken":null};</script></head><body>ok</body></html>`))
	})

	// Non-GET WebSocket upgrade -> 405
	reqWS := httptest.NewRequest("POST", "http://127.0.0.1:4401/ws", nil)
	reqWS.Host = "127.0.0.1:4401"
	reqWS.Header.Set("Origin", "http://127.0.0.1:4401")
	reqWS.Header.Set("Upgrade", "websocket")
	reqWS.Header.Set("Connection", "Upgrade")
	recWS := httptest.NewRecorder()
	srv.ServeHTTP(recWS, reqWS)
	if recWS.Code != 405 {
		t.Fatalf("expected 405 for POST WebSocket upgrade, got %d", recWS.Code)
	}

	// HTML response strips telemetry headers, CORS, and href-before-rel external hints
	reqHTML := httptest.NewRequest("GET", "http://127.0.0.1:4401/", nil)
	reqHTML.Host = "127.0.0.1:4401"
	recHTML := httptest.NewRecorder()
	srv.ServeHTTP(recHTML, reqHTML)
	if recHTML.Code != 200 {
		t.Fatalf("expected 200 HTML, got %d", recHTML.Code)
	}
	if recHTML.Header().Get("Report-To") != "" || recHTML.Header().Get("NEL") != "" || recHTML.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("telemetry or CORS headers leaked on HTML response: %+v", recHTML.Header())
	}
	if recHTML.Header().Get("Content-Security-Policy") == "" || strings.Contains(recHTML.Body.String(), "fonts.googleapis.com") {
		t.Fatalf("CSP missing or href-before-rel preconnect hint not stripped: %s", recHTML.Body.String())
	}

	// Missing CSRF on /__agy_takeover/inspect -> 403
	reqNoCSRF := httptest.NewRequest("POST", "http://127.0.0.1:4401/__agy_takeover/inspect", strings.NewReader(`{"cid":"11111111-2222-3333-4444-555555555555"}`))
	reqNoCSRF.Host = "127.0.0.1:4401"
	reqNoCSRF.Header.Set("Origin", "http://127.0.0.1:4401")
	reqNoCSRF.Header.Set("Content-Type", "application/json")
	recNoCSRF := httptest.NewRecorder()
	srv.ServeHTTP(recNoCSRF, reqNoCSRF)
	if recNoCSRF.Code != 403 {
		t.Fatalf("expected 403 for missing CSRF token, got %d", recNoCSRF.Code)
	}
}

func TestProjectsResourceFolderURIAndPathDecoding(t *testing.T) {
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {})
	projDir := t.TempDir()
	srv.paths.ProjectsDir = projDir

	winProj := `{
		"id": "proj-win",
		"name": "agy-hub",
		"projectResources": {
			"resources": [
				{"folderUri": "file:///c%3A/Users/dev/my%20repo/%E9%A1%B9%E7%9B%AE"}
			]
		}
	}`
	gitOnlyProj := `{
		"id": "proj-git",
		"name": "linux-app",
		"projectResources": {
			"resources": [
				{"gitFolder": {"folderUri": "file:///home/dev/linux%20app"}}
			]
		}
	}`
	if err := os.WriteFile(filepath.Join(projDir, "proj-win.json"), []byte(winProj), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "proj-git.json"), []byte(gitOnlyProj), 0o600); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("GET", "http://127.0.0.1:4401/__agy_projects", nil)
	req.Host = "127.0.0.1:4401"
	req.Header.Set("x-codeium-csrf-token", "test-session-token-123456")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("expected 200 for /__agy_projects, got %d", rec.Code)
	}
	var got map[string]map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("invalid projects json: %v", err)
	}
	if got["proj-win"]["uri"] != "file:///c%3A/Users/dev/my%20repo/%E9%A1%B9%E7%9B%AE" {
		t.Fatalf("unexpected win uri: %+v", got["proj-win"])
	}
	if got["proj-win"]["path"] != `c:\Users\dev\my repo\项目` {
		t.Fatalf("unexpected win path: %q", got["proj-win"]["path"])
	}
	if got["proj-git"]["uri"] != "file:///home/dev/linux%20app" {
		t.Fatalf("unexpected gitFolder uri: %+v", got["proj-git"])
	}
	if got["proj-git"]["path"] != "/home/dev/linux app" {
		t.Fatalf("unexpected posix path: %q", got["proj-git"]["path"])
	}
}

func TestTieredCachingAppVersionInjectionAndSVGNormalization(t *testing.T) {
	// 1. Empty appVersion in window.__APP_CONFIG__ is populated with live hub version; non-empty is preserved.
	htmlEmpty := []byte(`<!doctype html><html><head><script>window.__APP_CONFIG__={"csrfToken":null,"appVersion":""};</script></head><body></body></html>`)
	patched := PatchIndexHTML(htmlEmpty, "sess-123", "abcd1234ef56", "2.43.0")
	if !strings.Contains(string(patched), `appVersion:"2.43.0"`) && !strings.Contains(string(patched), `"appVersion":"2.43.0"`) {
		t.Fatalf("expected appVersion 2.43.0 injected into HTML: %s", string(patched))
	}

	htmlPreset := []byte(`<!doctype html><html><head><script>window.__APP_CONFIG__={"csrfToken":null,"appVersion":"9.9.9"};</script></head><body></body></html>`)
	patchedPreset := PatchIndexHTML(htmlPreset, "sess-123", "abcd1234ef56", "2.43.0")
	if !strings.Contains(string(patchedPreset), `9.9.9`) || strings.Contains(string(patchedPreset), `2.43.0`) {
		t.Fatalf("existing non-empty appVersion must not be overwritten: %s", string(patchedPreset))
	}

	// 2. Passthrough static Cache-Control tiers + /static/artifacts/ never cached
	if got := PassthroughStaticCacheControl("/workers/shiki_worker.js", "v=2.43.0", 200, "2.43.0"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("unexpected versioned worker cc: %q", got)
	}
	if got := PassthroughStaticCacheControl("/workers/shiki_worker.js", "v=stale", 200, "2.43.0"); got != "public, max-age=3600, stale-while-revalidate=86400" {
		t.Fatalf("mismatched worker ?v= must not get immutable: %q", got)
	}
	if got := PassthroughStaticCacheControl("/audio_processor.js", "v=", 200, "2.43.0"); got != "public, max-age=3600, stale-while-revalidate=86400" {
		t.Fatalf("unexpected unversioned worker cc: %q", got)
	}
	if got := PassthroughStaticCacheControl("/symbols-icons/icons/files/go.svg", "", 200, "2.43.0"); got != "public, max-age=86400, stale-while-revalidate=604800" {
		t.Fatalf("unexpected symbols-icons cc: %q", got)
	}
	if got := PassthroughStaticCacheControl("/prism/components/prism-php.min.js", "", 200, "2.43.0"); got != "public, max-age=86400, stale-while-revalidate=604800" {
		t.Fatalf("unexpected prism cc: %q", got)
	}
	if got := PassthroughStaticCacheControl("/antigravityCascadeDone.mp3", "", 200, "2.43.0"); got != "public, max-age=86400, stale-while-revalidate=604800" {
		t.Fatalf("unexpected mp3 cc: %q", got)
	}
	if got := PassthroughStaticCacheControl("/static/artifacts/abc/pic.png", "csrf=tok", 200, "2.43.0"); got != "" {
		t.Fatalf("private artifact must never be rewritten as public cacheable: %q", got)
	}

	// 3. End-to-end proxy test: upstream image/svg + no-cache -> normalized image/svg+xml + CSP sandbox + SWR Cache-Control + preserved ETag
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/symbols-icons/icons/files/go.svg":
			w.Header().Set("Content-Type", "image/svg")
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("ETag", `W/"go-svg-1"`)
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(gzipBytes([]byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`)))
		case "/audio_processor.js":
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("ETag", `W/"ap-1"`)
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(gzipBytes([]byte(`console.log("ok");`)))
		default:
			w.WriteHeader(404)
		}
	})

	srv.hooks.HubVersionProvider = func() string { return "2.43.0" }

	reqSVG := httptest.NewRequest("GET", "http://127.0.0.1:4401/symbols-icons/icons/files/go.svg", nil)
	reqSVG.Host = "127.0.0.1:4401"
	reqSVG.Header.Set("Accept-Encoding", "gzip")
	recSVG := httptest.NewRecorder()
	srv.ServeHTTP(recSVG, reqSVG)
	if recSVG.Code != 200 {
		t.Fatalf("expected 200 svg, got %d", recSVG.Code)
	}
	if recSVG.Header().Get("Content-Type") != "image/svg+xml" {
		t.Fatalf("expected normalized image/svg+xml, got %q", recSVG.Header().Get("Content-Type"))
	}
	if recSVG.Header().Get("Content-Security-Policy") != "sandbox; default-src 'none'" {
		t.Fatalf("expected SVG sandbox CSP, got %q", recSVG.Header().Get("Content-Security-Policy"))
	}
	if recSVG.Header().Get("Cache-Control") != "public, max-age=86400, stale-while-revalidate=604800" {
		t.Fatalf("unexpected svg Cache-Control: %q", recSVG.Header().Get("Cache-Control"))
	}
	if recSVG.Header().Get("ETag") != `W/"go-svg-1"` {
		t.Fatalf("expected ETag preserved for Nginx background revalidation, got %q", recSVG.Header().Get("ETag"))
	}

	reqWorker := httptest.NewRequest("GET", "http://127.0.0.1:4401/audio_processor.js?v=2.43.0", nil)
	reqWorker.Host = "127.0.0.1:4401"
	reqWorker.Header.Set("Accept-Encoding", "gzip")
	recWorker := httptest.NewRecorder()
	srv.ServeHTTP(recWorker, reqWorker)
	if recWorker.Code != 200 || recWorker.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("expected immutable worker response, got %d cc=%q", recWorker.Code, recWorker.Header().Get("Cache-Control"))
	}
}

func TestExtRawClaudeURLAndTraversalEdgeCases(t *testing.T) {
	if got := LocalizedExternalAssets["claude.svg"]; got != "https://www.gstatic.com/vertexaisearch/icons/svg/claude.svg" {
		t.Fatalf("unexpected claude.svg localized URL: %q", got)
	}
	if _, _, _, ok := ParseExtRawTarget("/__agy_ext_raw/www.gstatic.com/", ""); ok {
		t.Fatal("empty rel path '/' must be rejected")
	}
	if _, _, _, ok := ParseExtRawTarget("/__agy_ext_raw/www.gstatic.com/%ZZ/%2e%2e/secret", ""); ok {
		t.Fatal("invalid %ZZ before %2e%2e must not bypass traversal check")
	}
	if _, _, _, ok := ParseExtRawTarget("/__agy_ext_raw/www.gstatic.com/%ZZ/%252e%252e/secret", ""); ok {
		t.Fatal("invalid %ZZ before double-encoded %252e%252e must not bypass traversal check")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestExternalAssetProxySingleflightEmptyAnd502(t *testing.T) {
	var hits atomic.Int32
	var curInflight atomic.Int32
	var maxSeen atomic.Int32

	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {})
	srv.extProxy.httpClientFn = func(remoteURL string) (*http.Client, error) {
		return &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				n := curInflight.Add(1)
				for {
					prev := maxSeen.Load()
					if n <= prev || maxSeen.CompareAndSwap(prev, n) {
						break
					}
				}
				defer curInflight.Add(-1)

				switch req.URL.Path {
				case "/sf.png":
					hits.Add(1)
					time.Sleep(40 * time.Millisecond)
					return &http.Response{
						StatusCode: 200,
						Header:     http.Header{"Content-Type": []string{"image/png"}},
						Body:       io.NopCloser(bytes.NewReader([]byte("PNGDATA"))),
					}, nil
				case "/empty.png":
					return &http.Response{
						StatusCode: 200,
						Header:     http.Header{"Content-Type": []string{"image/png"}},
						Body:       io.NopCloser(bytes.NewReader(nil)),
					}, nil
				case "/badmime.png":
					return &http.Response{
						StatusCode: 200,
						Header:     http.Header{"Content-Type": []string{"text/html"}},
						Body:       io.NopCloser(strings.NewReader("<html>xss</html>")),
					}, nil
				case "/huge.png":
					return &http.Response{
						StatusCode: 200,
						Header:     http.Header{"Content-Type": []string{"image/png"}},
						Body:       io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("A"), MaxExternalAssetBytes+1))),
					}, nil
				case "/notfound.png":
					return &http.Response{
						StatusCode: 404,
						Header:     http.Header{"Content-Type": []string{"text/plain"}},
						Body:       io.NopCloser(strings.NewReader("not found")),
					}, nil
				default:
					time.Sleep(25 * time.Millisecond)
					return &http.Response{
						StatusCode: 200,
						Header:     http.Header{"Content-Type": []string{"image/png"}},
						Body:       io.NopCloser(bytes.NewReader([]byte("OK"))),
					}, nil
				}
			}),
		}, nil
	}

	// 1. Singleflight deduplicates concurrent misses on the same remoteURL.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			it, err := srv.extProxy.Fetch("www.gstatic.com", "https://www.gstatic.com/sf.png")
			if err != nil || string(it.body) != "PNGDATA" {
				t.Errorf("unexpected singleflight Fetch result: it=%v err=%v", it, err)
			}
		}()
	}
	wg.Wait()
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected singleflight to coalesce 6 concurrent requests into 1 upstream hit, got %d", got)
	}

	// 2. Semaphore caps concurrent distinct outbound fetches at maxInflightExt (8).
	maxSeen.Store(0)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := srv.extProxy.Fetch("www.gstatic.com", fmt.Sprintf("https://www.gstatic.com/item-%d.png", idx))
			if err != nil {
				t.Errorf("concurrent Fetch %d failed: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()
	if maxSeen.Load() > maxInflightExt {
		t.Fatalf("outbound concurrency exceeded maxInflightExt=%d: maxSeen=%d", maxInflightExt, maxSeen.Load())
	}

	// 3. 0-byte body, disallowed MIME, and >5MB must return 502 Bad Gateway (never 200 fallback SVG).
	for _, tc := range []struct {
		path    string
		wantErr error
	}{
		{"/__agy_ext_raw/www.gstatic.com/empty.png", ErrExtEmptyBody},
		{"/__agy_ext_raw/www.gstatic.com/badmime.png", ErrInvalidExtMIME},
		{"/__agy_ext_raw/www.gstatic.com/huge.png", ErrExtTooLarge},
	} {
		if _, err := srv.extProxy.Fetch("www.gstatic.com", "https://www.gstatic.com"+strings.TrimPrefix(tc.path, "/__agy_ext_raw/www.gstatic.com")); !errors.Is(err, tc.wantErr) {
			t.Fatalf("expected error %v for %s, got %v", tc.wantErr, tc.path, err)
		}
		req := httptest.NewRequest("GET", "http://127.0.0.1:4401"+tc.path, nil)
		req.Host = "127.0.0.1:4401"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 Bad Gateway for %s, got %d (ct=%q)", tc.path, rec.Code, rec.Header().Get("Content-Type"))
		}
	}

	// 4. Upstream 404 on image still yields 200 fallback SVG.
	req404 := httptest.NewRequest("GET", "http://127.0.0.1:4401/__agy_ext_raw/www.gstatic.com/notfound.png", nil)
	req404.Host = "127.0.0.1:4401"
	rec404 := httptest.NewRecorder()
	srv.ServeHTTP(rec404, req404)
	if rec404.Code != 200 || rec404.Header().Get("Content-Type") != "image/svg+xml" || rec404.Body.String() != assets.FallbackIconSVG {
		t.Fatalf("expected 200 fallback SVG for 404 image, got %d ct=%q body=%q", rec404.Code, rec404.Header().Get("Content-Type"), rec404.Body.String())
	}
}

func TestJSBraceCommentTemplateAndNoFallthrough(t *testing.T) {
	// Comments and template literal ${ {nested} } inside window.__APP_CONFIG__ must parse properly.
	htmlComplex := `<!doctype html><html><head><script>
window.__APP_CONFIG__ = {
  // single line comment with } brace
  /* block comment with } and "unclosed */
  tpl: ` + "`prefix ${ {nested: `inner ${1} }`, a: '}' } } suffix`" + `,
  "csrfToken": null
};
var other = {"csrfToken": "do-not-touch"};
</script></head></html>`
	out, ok := InjectCSRFTokenHTML([]byte(htmlComplex), "tok-complex")
	if !ok {
		t.Fatalf("expected InjectCSRFTokenHTML to succeed with comments and nested template interpolation")
	}
	if !strings.Contains(string(out), `"csrfToken": "tok-complex"`) || !strings.Contains(string(out), `"csrfToken": "do-not-touch"`) {
		t.Fatalf("unexpected CSRF injection result: %s", string(out))
	}

	// Balanced window.__APP_CONFIG__ WITHOUT csrfToken must return (body, false) and never fall through!
	htmlNoCSRF := `<!doctype html><html><head><script>
window.__APP_CONFIG__ = { appVersion: "1.0.0" };
window.__OTHER__ = { "csrfToken": null };
</script></head></html>`
	out2, ok2 := InjectCSRFTokenHTML([]byte(htmlNoCSRF), "tok-should-not-leak")
	if ok2 {
		t.Fatalf("expected ok=false when window.__APP_CONFIG__ lacks csrfToken, got ok=true: %s", string(out2))
	}
	if strings.Contains(string(out2), "tok-should-not-leak") {
		t.Fatalf("csrfToken leaked outside window.__APP_CONFIG__ via global fallthrough: %s", string(out2))
	}
}

func TestHTMLTagRegexSkipsScriptStyleAndComments(t *testing.T) {
	raw := `<!doctype html><html><head>` +
		`<meta charset="utf-8">` +
		`<!-- <meta name="viewport" content="viewport-fit=cover"> <link rel="preconnect" href="https://fonts.googleapis.com"> -->` +
		`<style>/* <link rel="icon" href="https://evil.example/a.png"> */</style>` +
		`<script>var htmlLit = '<link rel="preconnect" href="https://fonts.googleapis.com"><meta name="viewport" content="viewport-fit=cover"><link rel="icon" href="https://evil.example/b.png">';</script>` +
		`<meta name="viewport" content="width=device-width,viewport-fit=cover">` +
		`<link rel="preconnect" href="https://fonts.googleapis.com">` +
		`<link rel="icon" href="https://old.example/icon.png">` +
		`<script>window.__APP_CONFIG__={"csrfToken":null};</script>` +
		`</head><body>ok</body></html>`

	out := string(PatchIndexHTML([]byte(raw), "sess-1", "deadbeef1234"))
	if !strings.Contains(out, `var htmlLit`) || !strings.Contains(out, `evil.example/b.png`) || !strings.Contains(out, `fonts.googleapis.com`) {
		t.Fatalf("literal inside <script> must not be stripped/rewritten: %s", out)
	}
	// Real <meta viewport> outside script/comments should be rewritten to viewport-fit=auto,
	// and the real <link rel="preconnect"> outside script/comments should be removed.
	if strings.Contains(out, `width=device-width,viewport-fit=cover`) {
		t.Fatalf("real viewport meta tag was not rewritten: %s", out)
	}
	if strings.Contains(out, `old.example/icon.png`) {
		t.Fatalf("real favicon link was not replaced: %s", out)
	}
}

func TestUpstreamStaticCacheDiskEvictionAndUnpackBackfill(t *testing.T) {
	baseDir := t.TempDir()
	cache := NewUpstreamStaticCache(4, 32*1024*1024, baseDir)

	// 1. Old version subdir and old PatchRev file cleanup.
	oldVerDir := filepath.Join(baseDir, "upstream", "v1.0")
	_ = os.MkdirAll(oldVerDir, 0o700)
	_ = os.WriteFile(filepath.Join(oldVerDir, "stale.gz"), []byte("old"), 0o600)

	v2Path := cache.DiskPath("v2.0", "/main.js?v=1")
	_ = os.MkdirAll(filepath.Dir(v2Path), 0o700)
	oldRevFile := filepath.Join(filepath.Dir(v2Path), "p0__"+strings.TrimPrefix(filepath.Base(v2Path), PatchRev+"__"))
	_ = os.WriteFile(oldRevFile, []byte("old-rev"), 0o600)

	gzData := gzipBytes([]byte(`console.log("v2");`))
	cache.SaveDiskGZ("v2.0", "/main.js?v=1", gzData)

	if _, err := os.Stat(oldVerDir); !os.IsNotExist(err) {
		t.Fatalf("expected old version subdir v1.0 to be removed")
	}
	if _, err := os.Stat(oldRevFile); !os.IsNotExist(err) {
		t.Fatalf("expected old PatchRev file %s to be removed", oldRevFile)
	}

	// 2. Per-version disk quota eviction (max 8 files).
	for i := 0; i < 10; i++ {
		k := fmt.Sprintf("/chunk-%d.js?v=1", i)
		cache.SaveDiskGZ("v2.0", k, gzipBytes([]byte(fmt.Sprintf("console.log(%d);", i))))
		p := cache.DiskPath("v2.0", k)
		ts := time.Now().Add(time.Duration(i) * time.Second)
		_ = os.Chtimes(p, ts, ts)
	}
	entries, err := os.ReadDir(filepath.Dir(v2Path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) > MaxDiskUpstreamFiles {
		t.Fatalf("expected <= %d files in version dir after eviction, got %d", MaxDiskUpstreamFiles, len(entries))
	}

	// 3. Disk .gz hit serves !acceptGzip client AND backfills in-memory s.jsCache.
	var upHits atomic.Int32
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		upHits.Add(1)
		w.WriteHeader(404)
	})
	srv.hooks.HubVersionProvider = func() string { return "v9.9" }
	jsRaw := []byte(`console.log("from-disk-cache");`)
	srv.jsCache.SaveDiskGZ("v9.9", "/main.js?v=disk1", gzipBytes(jsRaw))

	req := httptest.NewRequest("GET", "http://127.0.0.1:4401/main.js?v=disk1", nil)
	req.Host = "127.0.0.1:4401"
	// Explicitly do NOT set Accept-Encoding: gzip!
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Header().Get("Content-Encoding") != "" || rec.Body.String() != string(jsRaw) {
		t.Fatalf("expected unpacked plain JS from disk cache for !acceptGzip client, got code=%d ce=%q body=%q", rec.Code, rec.Header().Get("Content-Encoding"), rec.Body.String())
	}
	if upHits.Load() != 0 {
		t.Fatalf("expected 0 upstream hits when disk cache hit, got %d", upHits.Load())
	}
	if ent := srv.jsCache.Get("/main.js?v=disk1"); ent == nil || string(ent.raw) != string(jsRaw) {
		t.Fatalf("expected disk hit to backfill in-memory jsCache LRU")
	}
}

func TestAuthStoreCooldownAndBootstrapReset(t *testing.T) {
	var authCalls atomic.Int32
	var returnSession atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := authCalls.Add(1)
		if !returnSession.Load() {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"sessionToken":"sess-%d"}`, n)
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())

	store := NewAuthStore("127.0.0.1", port)
	store.SetBootstrap("boot-1")

	// When sessionToken == "", forceRefresh with respectCooldown must NOT be throttled.
	if got := store.EnsureSessionTokenEx(true, true); got != "" {
		t.Fatalf("expected empty session on 503, got %q", got)
	}
	returnSession.Store(true)
	if got := store.EnsureSessionTokenEx(true, true); got == "" {
		t.Fatalf("expected immediate retry to succeed when sessionToken was empty (no cooldown throttling)")
	}
	callsBefore := authCalls.Load()

	// Now sessionToken != "": forceRefresh within 5s cooldown must return cached token without calling /auth.
	if got := store.EnsureSessionTokenEx(true, true); got == "" || authCalls.Load() != callsBefore {
		t.Fatalf("expected cooldown to throttle forceRefresh when sessionToken already exists")
	}

	// SetBootstrap with new token resets lastForceRefresh and clears sessionToken.
	if changed := store.SetBootstrap("boot-2"); !changed {
		t.Fatal("expected SetBootstrap with new token to report changed=true")
	}
	store.SetSessionForTest("stale-if-any")
	if got := store.EnsureSessionTokenEx(true, true); got == "stale-if-any" || authCalls.Load() == callsBefore {
		t.Fatalf("expected SetBootstrap to reset lastForceRefresh so immediate forceRefresh succeeds; got=%q calls=%d/%d", got, authCalls.Load(), callsBefore)
	}
}

func TestBranchEHTMLSecurityHeadersAndConnectionHopByHop(t *testing.T) {
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Proxy-Connection", "keep-alive")
		w.Header().Add("Connection", "X-Custom-Hop, Keep-Alive")
		w.Header().Set("X-Custom-Hop", "secret-hop-val")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("X-Frame-Options", "ALLOWALL")
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", "11")
			w.WriteHeader(200)
			return
		}
		w.WriteHeader(404)
		_, _ = w.Write([]byte("<html>404</html>"))
	})

	for _, method := range []string{"GET", "HEAD"} {
		req := httptest.NewRequest(method, "http://127.0.0.1:4401/missing-page", nil)
		req.Host = "127.0.0.1:4401"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Header().Get("Content-Security-Policy") == "" {
			t.Fatalf("%s Branch E HTML missing Content-Security-Policy", method)
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatalf("%s Branch E HTML X-Frame-Options = %q, want DENY", method, rec.Header().Get("X-Frame-Options"))
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s Branch E HTML missing nosniff", method)
		}
		if rec.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("%s Branch E HTML missing Referrer-Policy", method)
		}
		if rec.Header().Get("Cache-Control") != "no-store, no-cache, must-revalidate" {
			t.Fatalf("%s Branch E HTML Cache-Control = %q", method, rec.Header().Get("Cache-Control"))
		}
		if rec.Header().Get("Proxy-Connection") != "" || rec.Header().Get("X-Custom-Hop") != "" {
			t.Fatalf("%s failed to strip Proxy-Connection or Connection-nominated hop header: %+v", method, rec.Header())
		}
	}
}

func TestWebSocketMalformedUpgradeAndNon101SanitizationAnd101Relay(t *testing.T) {
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {})

	// 1. Malformed WebSocket upgrade (missing Sec-WebSocket-Key) -> 400
	reqBadWS := httptest.NewRequest("GET", "http://127.0.0.1:4401/ws", nil)
	reqBadWS.Host = "127.0.0.1:4401"
	reqBadWS.Header.Set("Origin", "http://127.0.0.1:4401")
	reqBadWS.Header.Set("Upgrade", "websocket")
	reqBadWS.Header.Set("Connection", "Upgrade")
	recBadWS := httptest.NewRecorder()
	srv.ServeHTTP(recBadWS, reqBadWS)
	if recBadWS.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed WebSocket upgrade, got %d", recBadWS.Code)
	}

	// 2. Malformed Origin (userinfo, query, fragment, non-root path) -> 403
	for _, badOrigin := range []string{
		"http://user@127.0.0.1:4401",
		"http://127.0.0.1:4401?x=1",
		"http://127.0.0.1:4401#frag",
		"http://127.0.0.1:4401/subpath",
	} {
		reqOrig := httptest.NewRequest("GET", "http://127.0.0.1:4401/ws", nil)
		reqOrig.Host = "127.0.0.1:4401"
		reqOrig.Header.Set("Origin", badOrigin)
		reqOrig.Header.Set("Upgrade", "websocket")
		reqOrig.Header.Set("Connection", "Upgrade")
		reqOrig.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		reqOrig.Header.Set("Sec-WebSocket-Version", "13")
		recOrig := httptest.NewRecorder()
		srv.ServeHTTP(recOrig, reqOrig)
		if recOrig.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for malformed Origin %q, got %d", badOrigin, recOrig.Code)
		}
	}

	// 3. Real TCP non-101 upstream response sanitization
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln1.Close()
	upPort1 := ln1.Addr().(*net.TCPAddr).Port
	go func() {
		c, err := ln1.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = bufio.NewReader(c).ReadString('\n')
		body := "<html>forbidden</html>"
		_, _ = fmt.Fprintf(c, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nReport-To: x\r\nAccess-Control-Allow-Origin: *\r\nLocation: http://localhost:%d/login#t=secret\r\nConnection: X-Secret-Hop\r\nX-Secret-Hop: leaked\r\nContent-Length: %d\r\n\r\n%s", upPort1, len(body), body)
	}()

	cfg1 := config.Default()
	cfg1.HubHost = "127.0.0.1"
	cfg1.HubPort = upPort1
	cfg1.ProxyHost = "127.0.0.1"
	cfg1.ProxyPort = 0
	srv1 := NewServer(cfg1, nil, NewAuthStore(cfg1.HubHost, cfg1.HubPort), Hooks{})
	ts1 := httptest.NewServer(srv1)
	defer ts1.Close()
	u1, _ := url.Parse(ts1.URL)

	conn1, err := net.DialTimeout("tcp", u1.Host, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn1.Close()
	_, _ = fmt.Fprintf(conn1, "GET /ws HTTP/1.1\r\nHost: %s\r\nOrigin: http://%s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", u1.Host, u1.Host)
	resp1, err := http.ReadResponse(bufio.NewReader(conn1), nil)
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != 403 || string(b1) != "<html>forbidden</html>" {
		t.Fatalf("unexpected non-101 response: status=%d body=%q", resp1.StatusCode, string(b1))
	}
	if resp1.Header.Get("Report-To") != "" || resp1.Header.Get("Access-Control-Allow-Origin") != "" || resp1.Header.Get("X-Secret-Hop") != "" {
		t.Fatalf("telemetry/CORS/hop headers leaked in WS non-101 response: %+v", resp1.Header)
	}
	if resp1.Header.Get("Location") != "/login" || resp1.Header.Get("X-Frame-Options") != "DENY" || resp1.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("Location or HTML security headers missing on WS non-101 response: %+v", resp1.Header)
	}

	// 4. Real TCP 101 Switching Protocols bidirectional relay + clean close
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	upPort2 := ln2.Addr().(*net.TCPAddr).Port
	go func() {
		c, err := ln2.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nReport-To: leak\r\n\r\n")
		buf := make([]byte, 4)
		if _, err := io.ReadFull(br, buf); err == nil {
			_, _ = c.Write([]byte(strings.ToUpper(string(buf))))
		}
	}()

	cfg2 := config.Default()
	cfg2.HubHost = "127.0.0.1"
	cfg2.HubPort = upPort2
	srv2 := NewServer(cfg2, nil, NewAuthStore(cfg2.HubHost, cfg2.HubPort), Hooks{})
	ts2 := httptest.NewServer(srv2)
	defer ts2.Close()
	u2, _ := url.Parse(ts2.URL)

	conn2, err := net.DialTimeout("tcp", u2.Host, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	_, _ = fmt.Fprintf(conn2, "GET /ws HTTP/1.1\r\nHost: %s\r\nOrigin: http://%s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", u2.Host, u2.Host)
	br2 := bufio.NewReader(conn2)
	resp2, err := http.ReadResponse(br2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp2.StatusCode != 101 || resp2.Header.Get("Report-To") != "" {
		t.Fatalf("expected 101 without Report-To, got %d hdrs=%+v", resp2.StatusCode, resp2.Header)
	}
	_, _ = io.WriteString(conn2, "ping")
	echo := make([]byte, 4)
	if _, err := io.ReadFull(br2, echo); err != nil || string(echo) != "PING" {
		t.Fatalf("WS bidirectional relay failed: echo=%q err=%v", string(echo), err)
	}
}

func TestHealthSoftRestartingWaitingPageGzipAndBusyPoll(t *testing.T) {
	var state atomic.Value
	state.Store("soft_restarting")
	srv, _, auth := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	})
	auth.SetSessionForTest("old-session-still-in-mem")
	srv.hooks.ReadinessProvider = func() (string, probe.Status) {
		return state.Load().(string), probe.Status{State: "probing", Streak: 1, Required: 3}
	}

	req := httptest.NewRequest("GET", "http://127.0.0.1:4401/__agy_health", nil)
	req.Host = "127.0.0.1:4401"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != 503 {
		t.Fatalf("expected 503 during soft_restarting, got %d", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["csrf_hash"] != "" || body["session_ready"] != false || body["hub_state"] != "soft_restarting" {
		t.Fatalf("expected empty csrf_hash and session_ready=false during soft_restarting, got %+v", body)
	}
	probeObj, _ := body["probe"].(map[string]any)
	if _, hasElapsed := probeObj["elapsed_secs"]; !hasElapsed {
		t.Fatalf("expected elapsed_secs in health probe object, got %+v", probeObj)
	}

	// Waiting page: supports HEAD & GET, Accept */* & empty Accept -> HTML, gzip compression, and busy poll guard.
	for _, tc := range []struct {
		method string
		accept string
	}{
		{"GET", ""},
		{"GET", "*/*"},
		{"HEAD", "text/html"},
	} {
		rw := httptest.NewRequest(tc.method, "http://127.0.0.1:4401/", nil)
		rw.Host = "127.0.0.1:4401"
		if tc.accept != "" {
			rw.Header.Set("Accept", tc.accept)
		}
		rw.Header.Set("Accept-Encoding", "gzip")
		recW := httptest.NewRecorder()
		srv.ServeHTTP(recW, rw)
		if recW.Code != 503 || !strings.Contains(recW.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("%s Accept=%q expected 503 HTML, got %d ct=%q", tc.method, tc.accept, recW.Code, recW.Header().Get("Content-Type"))
		}
		if recW.Header().Get("Content-Encoding") != "gzip" {
			t.Fatalf("%s waiting page expected gzip encoding", tc.method)
		}
		if tc.method == "GET" {
			htmlStr := string(gunzipBytes(t, recW.Body.Bytes()))
			if !strings.Contains(htmlStr, "busy") && !strings.Contains(htmlStr, "if(e)return;e=!0") {
				t.Fatalf("waiting page inline poll missing busy reentrancy guard: %s", htmlStr)
			}
		} else if recW.Body.Len() != 0 {
			t.Fatalf("HEAD waiting page must have empty body")
		}
	}
}

type failReadCloser struct{}

func (failReadCloser) Read([]byte) (int, error) { return 0, errors.New("body must not be read") }
func (failReadCloser) Close() error             { return nil }

func TestReadBoundedBodyContentLengthShortCircuit(t *testing.T) {
	reqPlain := httptest.NewRequest("POST", "http://127.0.0.1:4401/test", failReadCloser{})
	reqPlain.ContentLength = MaxBuiltinJSONBytes + 10
	_, status, code := ReadBoundedBody(reqPlain, MaxBuiltinJSONBytes, MaxBuiltinJSONBytes)
	if status != http.StatusRequestEntityTooLarge || code != "payload_too_large" {
		t.Fatalf("expected 413 short-circuit for plain ContentLength > maxRaw, got %d %q", status, code)
	}

	reqGZ := httptest.NewRequest("POST", "http://127.0.0.1:4401/test", failReadCloser{})
	reqGZ.Header.Set("Content-Encoding", "gzip")
	reqGZ.Header.Set("X-Agy-Req-Encoding", "gzip")
	reqGZ.ContentLength = MaxBuiltinJSONBytes + 10
	_, statusGZ, codeGZ := ReadBoundedBody(reqGZ, MaxBuiltinJSONBytes, MaxBuiltinJSONBytes*2)
	if statusGZ != http.StatusRequestEntityTooLarge || codeGZ != "payload_too_large" {
		t.Fatalf("expected 413 short-circuit for gzip ContentLength > maxWire, got %d %q", statusGZ, codeGZ)
	}
}

func TestVaryHeaderHooksAndStaticSingleflight(t *testing.T) {
	var mainHits atomic.Int32
	var cssHits atomic.Int32
	var htmlHookCalled atomic.Bool

	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/main.js":
			mainHits.Add(1)
			time.Sleep(30 * time.Millisecond)
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			_, _ = w.Write([]byte(`console.log("sf");`))
		case "/jetbox.css":
			cssHits.Add(1)
			time.Sleep(30 * time.Millisecond)
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
			_, _ = w.Write([]byte(`body{margin:0}`))
		case "/small.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":1}`))
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><html><head><script>window.__APP_CONFIG__={"csrfToken":null};</script></head><body>ok</body></html>`))
		case "/exa.language_server_pb.LanguageServerService/GetUserStatus":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"u":"ok"}`))
		}
	})
	srv.hooks.OnHTMLRequest = func() { htmlHookCalled.Store(true) }

	// 1. Singleflight for /main.js and /jetbox.css
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest("GET", "http://127.0.0.1:4401/main.js?v=sf1", nil)
			req.Host = "127.0.0.1:4401"
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != 200 {
				t.Errorf("/main.js code=%d", rec.Code)
			}
		}()
		go func() {
			defer wg.Done()
			req := httptest.NewRequest("GET", "http://127.0.0.1:4401/jetbox.css?v=sf1", nil)
			req.Host = "127.0.0.1:4401"
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != 200 {
				t.Errorf("/jetbox.css code=%d", rec.Code)
			}
		}()
	}
	wg.Wait()
	if mainHits.Load() != 1 || cssHits.Load() != 1 {
		t.Fatalf("expected singleflight 1 hit each, got main=%d css=%d", mainHits.Load(), cssHits.Load())
	}

	// 2. Vary: Accept-Encoding on HTML, GetUserStatus JSON, projects, and small compressible Branch E (<512B, !acceptGzip)
	for _, tc := range []struct {
		method string
		path   string
		csrf   bool
	}{
		{"GET", "/", false},
		{"POST", "/exa.language_server_pb.LanguageServerService/GetUserStatus", false},
		{"GET", "/__agy_projects", true},
		{"GET", "/small.json", false},
	} {
		req := httptest.NewRequest(tc.method, "http://127.0.0.1:4401"+tc.path, nil)
		req.Host = "127.0.0.1:4401"
		if tc.csrf {
			req.Header.Set("x-codeium-csrf-token", "test-session-token-123456")
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != 200 || !strings.Contains(strings.ToLower(rec.Header().Get("Vary")), "accept-encoding") {
			t.Fatalf("%s %s expected Vary: Accept-Encoding even without gzip, got code=%d vary=%q", tc.method, tc.path, rec.Code, rec.Header().Values("Vary"))
		}
	}

	// 3. OnHTMLRequest fired asynchronously
	deadline := time.Now().Add(time.Second)
	for !htmlHookCalled.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !htmlHookCalled.Load() {
		t.Fatal("expected Hooks.OnHTMLRequest to be triggered asynchronously on GET 200 HTML")
	}

	// 4. TriggerPrefetch asynchronously warms LocalizedExternalAssets
	var prefetched atomic.Int32
	srv.extProxy.httpClientFn = func(remoteURL string) (*http.Client, error) {
		return &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				prefetched.Add(1)
				ct := "image/png"
				body := []byte("PNG")
				if strings.HasSuffix(req.URL.Path, ".svg") {
					ct = "image/svg+xml"
					body = []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`)
				}
				return &http.Response{
					StatusCode: 200,
					Header:     http.Header{"Content-Type": []string{ct}},
					Body:       io.NopCloser(bytes.NewReader(body)),
				}, nil
			}),
		}, nil
	}
	srv.TriggerPrefetch()
	deadline = time.Now().Add(2 * time.Second)
	for prefetched.Load() < int32(len(LocalizedExternalAssets)) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if prefetched.Load() != int32(len(LocalizedExternalAssets)) {
		t.Fatalf("expected TriggerPrefetch to warm %d assets, got %d", len(LocalizedExternalAssets), prefetched.Load())
	}
}

func TestSingleflightPanicLeaderReturnsErrorNotNil(t *testing.T) {
	var sf sfGroup
	val, err := sf.Do("panic-key", func() (any, error) {
		panic("boom")
	})
	if err == nil || !strings.Contains(err.Error(), "singleflight panic: boom") {
		t.Fatalf("leader must receive panic error, got val=%v err=%v", val, err)
	}
	if val != nil {
		t.Fatalf("expected nil value on panic, got %v", val)
	}
}

func TestSplitHostPortSafeRejectsMalformedPortAndCSPInjection(t *testing.T) {
	if h, p := splitHostPortSafe("localhost:4401;sandbox"); h != "" || p != "" {
		t.Fatalf("expected malformed port with semicolon to be rejected, got host=%q port=%q", h, p)
	}
	if h, p := splitHostPortSafe("localhost:99999"); h != "" || p != "" {
		t.Fatalf("expected out-of-range port to be rejected, got host=%q port=%q", h, p)
	}
	if h, p := splitHostPortSafe("[::1]:4401"); h != "::1" || p != "4401" {
		t.Fatalf("expected IPv6 host:port to parse, got host=%q port=%q", h, p)
	}
	if h, p := splitHostPortSafe("localhost:4401"); h != "localhost" || p != "4401" {
		t.Fatalf("expected localhost:4401 to parse, got host=%q port=%q", h, p)
	}
}

func TestBranchESVGForcesNoSniffAndWaitingPageStaticAssetReturnsJSON(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><circle r="2"/></svg>`))
	}))
	defer up.Close()
	upURL, _ := url.Parse(up.URL)
	_, portStr, _ := net.SplitHostPort(upURL.Host)
	upPort, _ := strconv.Atoi(portStr)

	cfg := config.Default()
	cfg.HubHost = "127.0.0.1"
	cfg.HubPort = upPort
	paths := &config.ResolvedPaths{AssetsCacheDir: t.TempDir()}
	auth := NewAuthStore("127.0.0.1", upPort)
	srv := NewServer(cfg, paths, auth, Hooks{
		ReadinessProvider: func() (string, probe.Status) {
			return "waiting_network", probe.Status{State: "probing", Streak: 1, Required: 3, ElapsedSecs: 4.2}
		},
	})

	// 1. Branch E SVG must always enforce sandbox CSP + nosniff
	req := httptest.NewRequest(http.MethodGet, "/symbols-icons/a.svg", nil)
	req.Host = "127.0.0.1:4401"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("expected 200 for SVG, got %d", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("expected sandbox CSP for SVG, got %q", rec.Header().Get("Content-Security-Policy"))
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected X-Content-Type-Options=nosniff for Branch E SVG, got %q", rec.Header().Get("X-Content-Type-Options"))
	}

	// 2. Waiting page for static .js asset with Accept: */* must return JSON (not HTML) and include elapsed_secs
	recW := httptest.NewRecorder()
	reqW := httptest.NewRequest(http.MethodGet, "/main.js", nil)
	reqW.Host = "127.0.0.1:4401"
	reqW.Header.Set("Accept", "*/*")
	srv.writeWaitingPage(recW, reqW, "127.0.0.1", "4401")
	if recW.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", recW.Code)
	}
	if !strings.Contains(recW.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("expected JSON waiting response for .js path, got %q", recW.Header().Get("Content-Type"))
	}
	var wp map[string]any
	if err := json.Unmarshal(recW.Body.Bytes(), &wp); err != nil {
		t.Fatalf("invalid waiting JSON: %v", err)
	}
	pr, _ := wp["probe"].(map[string]any)
	if pr["elapsed_secs"] != 4.2 {
		t.Fatalf("expected probe.elapsed_secs=4.2, got %#v", pr)
	}
}
