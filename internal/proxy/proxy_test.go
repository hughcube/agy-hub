package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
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
	t.Cleanup(func() { srv.Stop(context.Background()) })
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
	if ent := srv.jsCache.Get("v9.9|/main.js?v=disk1"); ent == nil || string(ent.raw) != string(jsRaw) {
		t.Fatalf("expected disk hit to backfill version-scoped in-memory jsCache LRU")
	}
	// Changing HubVersionProvider must NOT collide with old version's in-memory jsCache entry.
	srv.hooks.HubVersionProvider = func() string { return "v10.0" }
	if ent := srv.jsCache.Get("v10.0|/main.js?v=disk1"); ent != nil {
		t.Fatalf("expected different hub version to isolate in-memory jsCache key")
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

func TestBuiltinEndpointsReferrerPolicyAndGzip(t *testing.T) {
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	})
	// Large SyncStatus response (>= 512 bytes) to trigger gzip compression.
	bigCIDs := map[string]int{}
	for i := 0; i < 40; i++ {
		bigCIDs[fmt.Sprintf("conv-%02d-11111111-2222-3333-4444-555555555555", i)] = i + 1
	}
	srv.hooks.SyncStatusProvider = func(cid string) map[string]any {
		return map[string]any{
			"stale_count": 40,
			"stale_cids":  bigCIDs,
		}
	}
	// Large ReadinessProvider LastError/State or probe to ensure health > 512B when needed,
	// plus standard health check for Referrer-Policy.
	bigMsg := strings.Repeat("probe-detail-", 60)
	srv.hooks.ReadinessProvider = func() (string, probe.Status) {
		return "waiting_network", probe.Status{State: "probing_" + bigMsg, Streak: 1, Required: 3}
	}

	// 1. writePlain sets Referrer-Policy: no-referrer (e.g. 403 Forbidden Host).
	reqPlain := httptest.NewRequest(http.MethodGet, "/__agy_health", nil)
	reqPlain.Host = "evil.attacker.com"
	recPlain := httptest.NewRecorder()
	srv.ServeHTTP(recPlain, reqPlain)
	if recPlain.Code != 403 || recPlain.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("expected 403 + Referrer-Policy: no-referrer on writePlain, got %d rp=%q", recPlain.Code, recPlain.Header().Get("Referrer-Policy"))
	}

	// 2. handleHealth GET + HEAD with Accept-Encoding: gzip (when >= GzipMinBytes).
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req := httptest.NewRequest(method, "http://127.0.0.1:4401/__agy_health", nil)
		req.Host = "127.0.0.1:4401"
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != 503 {
			t.Fatalf("%s /__agy_health code=%d", method, rec.Code)
		}
		if rec.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("%s /__agy_health missing Referrer-Policy: no-referrer", method)
		}
		if rec.Header().Get("Content-Encoding") != "gzip" || !strings.Contains(strings.ToLower(rec.Header().Get("Vary")), "accept-encoding") {
			t.Fatalf("%s /__agy_health expected gzip + Vary, got ce=%q vary=%q", method, rec.Header().Get("Content-Encoding"), rec.Header().Get("Vary"))
		}
		if method == http.MethodHead {
			if rec.Body.Len() != 0 {
				t.Fatalf("HEAD /__agy_health must not emit body")
			}
		} else {
			plain := gunzipBytes(t, rec.Body.Bytes())
			if !strings.Contains(string(plain), "hub_state") {
				t.Fatalf("unexpected gunzipped health JSON: %s", string(plain))
			}
		}
	}

	// 3. handleSyncStatus GET + HEAD with Accept-Encoding: gzip + Referrer-Policy.
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req := httptest.NewRequest(method, "http://127.0.0.1:4401/__agy_sync_status", nil)
		req.Host = "127.0.0.1:4401"
		req.Header.Set("x-codeium-csrf-token", "test-session-token-123456")
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("%s /__agy_sync_status code=%d", method, rec.Code)
		}
		if rec.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("%s /__agy_sync_status missing Referrer-Policy", method)
		}
		if rec.Header().Get("Content-Encoding") != "gzip" || !strings.Contains(strings.ToLower(rec.Header().Get("Vary")), "accept-encoding") {
			t.Fatalf("%s /__agy_sync_status expected gzip + Vary, got ce=%q vary=%q", method, rec.Header().Get("Content-Encoding"), rec.Header().Get("Vary"))
		}
		if method == http.MethodHead {
			if rec.Body.Len() != 0 {
				t.Fatalf("HEAD /__agy_sync_status must not emit body")
			}
		} else {
			plain := gunzipBytes(t, rec.Body.Bytes())
			if !strings.Contains(string(plain), "stale_cids") {
				t.Fatalf("unexpected gunzipped sync_status JSON: %s", string(plain))
			}
		}
	}

	// 4. handleProjects Referrer-Policy + gzip.
	projDir := t.TempDir()
	srv.paths.ProjectsDir = projDir
	for i := 0; i < 15; i++ {
		p := fmt.Sprintf(`{"id":"p-%02d","name":"proj-%02d","uri":"file:///opt/work/proj-%02d-long-name"}`, i, i, i)
		_ = os.WriteFile(filepath.Join(projDir, fmt.Sprintf("p-%02d.json", i)), []byte(p), 0o600)
	}
	reqP := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/__agy_projects", nil)
	reqP.Host = "127.0.0.1:4401"
	reqP.Header.Set("x-codeium-csrf-token", "test-session-token-123456")
	reqP.Header.Set("Accept-Encoding", "gzip")
	recP := httptest.NewRecorder()
	srv.ServeHTTP(recP, reqP)
	if recP.Code != 200 || recP.Header().Get("Referrer-Policy") != "no-referrer" || recP.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("unexpected /__agy_projects headers: code=%d rp=%q ce=%q", recP.Code, recP.Header().Get("Referrer-Policy"), recP.Header().Get("Content-Encoding"))
	}
	_ = gunzipBytes(t, recP.Body.Bytes())
}

func TestCaseInsensitiveViewportFitCover(t *testing.T) {
	rawHTML := `<!doctype html><html><head><META NAME="VIEWPORT" CONTENT="width=device-width, VIEWPORT-FIT = COVER"><script>var s="viewport-fit=cover";window.__APP_CONFIG__={"csrfToken":null};</script></head><body>ok</body></html>`
	out := string(PatchIndexHTML([]byte(rawHTML), "sess-1", "deadbeef1234"))
	if strings.Contains(strings.ToLower(out), "viewport-fit=cover") && !strings.Contains(out, `var s="viewport-fit=cover"`) {
		t.Fatalf("unexpected viewport-fit=cover outside script: %s", out)
	}
	if strings.Contains(out, "VIEWPORT-FIT") || !strings.Contains(out, "viewport-fit=auto") {
		t.Fatalf("expected case-insensitive viewport-fit=cover replacement to viewport-fit=auto, got: %s", out)
	}
	if !strings.Contains(out, `var s="viewport-fit=cover"`) {
		t.Fatalf("script literal must not be altered: %s", out)
	}
}

func TestAbsoluteFormRequestURIHostCrossCheck(t *testing.T) {
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	})

	cases := []struct {
		name     string
		target   string
		host     string
		wantCode int
	}{
		{"mismatched host", "http://evil.attacker.com/__agy_health", "127.0.0.1:4401", 403},
		{"mismatched port", "http://127.0.0.1:9999/__agy_health", "127.0.0.1:4401", 403},
		{"implicit 80 vs explicit 4401", "http://127.0.0.1/__agy_health", "127.0.0.1:4401", 403},
		{"explicit non-default vs empty reqPort", "http://127.0.0.1:9999/__agy_health", "127.0.0.1", 403},
		{"exact match", "http://127.0.0.1:4401/__agy_health", "127.0.0.1:4401", 200},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			req.Host = tc.host
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("%s: got %d, want %d (body=%q)", tc.name, rec.Code, tc.wantCode, rec.Body.String())
			}
		})
	}
}

func TestExternalProxyDiskMimeRevalidationAndUpstreamGzipDecompression(t *testing.T) {
	cacheDir := t.TempDir()
	ext := NewExternalAssetProxy(cacheDir, nil)

	var upHits atomic.Int32
	ext.httpClientFn = func(remoteURL string) (*http.Client, error) {
		return &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				upHits.Add(1)
				switch req.URL.Path {
				case "/poison.png":
					return &http.Response{
						StatusCode: 200,
						Header:     http.Header{"Content-Type": []string{"image/png"}},
						Body:       io.NopCloser(bytes.NewReader([]byte("FRESH_PNG"))),
					}, nil
				case "/gzipped.css":
					css := []byte(`body { background: url("https://www.gstatic.com/antigravity/a.png"); }`)
					return &http.Response{
						StatusCode: 200,
						Header: http.Header{
							"Content-Type":     []string{"text/css"},
							"Content-Encoding": []string{"gzip"},
						},
						Body: io.NopCloser(bytes.NewReader(gzipBytes(css))),
					}, nil
				case "/gzipbomb.css":
					bomb := gzipBytes(bytes.Repeat([]byte("A"), MaxExternalAssetBytes+1024))
					return &http.Response{
						StatusCode: 200,
						Header: http.Header{
							"Content-Type":     []string{"text/css"},
							"Content-Encoding": []string{"gzip"},
						},
						Body: io.NopCloser(bytes.NewReader(bomb)),
					}, nil
				}
				return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(""))}, nil
			}),
		}, nil
	}

	// 1. Poisoned disk cache meta.json ("ct": "text/html") must be rejected as invalid MIME and re-fetched.
	poisonURL := "https://www.gstatic.com/poison.png"
	key := ext.cacheKey(poisonURL)
	ext.putDisk(key, "text/html", []byte("<script>alert(1)</script>"))
	it, err := ext.Fetch("www.gstatic.com", poisonURL)
	if err != nil {
		t.Fatalf("Fetch after poisoned disk cache failed: %v", err)
	}
	if upHits.Load() != 1 || it.ct != "image/png" || string(it.body) != "FRESH_PNG" {
		t.Fatalf("expected poisoned disk cache to be ignored and re-fetched; hits=%d ct=%q body=%q", upHits.Load(), it.ct, string(it.body))
	}

	// 2. Upstream response with Content-Encoding: gzip must be decompressed before sub-asset rewrite & caching.
	gzURL := "https://www.gstatic.com/gzipped.css"
	itGZ, err := ext.Fetch("www.gstatic.com", gzURL)
	if err != nil {
		t.Fatalf("Fetch gzipped external CSS failed: %v", err)
	}
	if bytes.HasPrefix(itGZ.body, []byte{0x1f, 0x8b}) {
		t.Fatalf("external asset body must be stored decompressed, not raw gzip")
	}
	if !strings.Contains(string(itGZ.body), "/__agy_ext_raw/www.gstatic.com/antigravity/a.png") {
		t.Fatalf("sub-asset URL rewrite did not run on decompressed CSS: %s", string(itGZ.body))
	}

	// 3. Decompressed gzip bomb exceeding MaxExternalAssetBytes returns ErrExtTooLarge.
	if _, err := ext.Fetch("www.gstatic.com", "https://www.gstatic.com/gzipbomb.css"); !errors.Is(err, ErrExtTooLarge) {
		t.Fatalf("expected ErrExtTooLarge for external gzip bomb, got %v", err)
	}
}

func TestUpstreamDiskPathQueryVFallbackAndMainJSZeroPatchWarnOnce(t *testing.T) {
	baseDir := t.TempDir()
	cache := NewUpstreamStaticCache(4, 32*1024*1024, baseDir)

	// When ver == "", ?v=<val> yields v_<val> directory; no ?v= yields default.
	p1 := cache.DiskPath("", "/main.js?v=1.2.3")
	if !strings.Contains(p1, filepath.Join("upstream", "v_1.2.3", PatchRev+"__")) {
		t.Fatalf("expected v_1.2.3 bucket when ver is empty, got %s", p1)
	}
	pDef := cache.DiskPath("", "/main.js")
	if !strings.Contains(pDef, filepath.Join("upstream", "default", PatchRev+"__")) {
		t.Fatalf("expected default bucket when both ver and ?v= are empty, got %s", pDef)
	}

	// Saving v_2 removes obsolete v_1 directory automatically.
	cache.SaveDiskGZ("", "/main.js?v=1", gzipBytes([]byte("console.log(1)")))
	cache.SaveDiskGZ("", "/main.js?v=2", gzipBytes([]byte("console.log(2)")))
	if _, err := os.Stat(filepath.Join(baseDir, "upstream", "v_1")); !os.IsNotExist(err) {
		t.Fatalf("expected obsolete v_1 directory to be removed on v_2 save")
	}
	if _, err := os.Stat(filepath.Join(baseDir, "upstream", "v_2")); err != nil {
		t.Fatalf("expected v_2 directory to exist: %v", err)
	}

	// 0-patch warning on /main.js logged once per key.
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write([]byte(`console.log("no google patterns here");`))
	})
	var logBuf bytes.Buffer
	oldLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(oldLogger) })

	for i := 0; i < 2; i++ {
		srv.jsCache = NewUpstreamStaticCache(4, 32*1024*1024, "") // clear cache to force re-patch on 2nd call
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/main.js?v=nopatch", nil)
		req.Host = "127.0.0.1:4401"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("expected 200 on /main.js, got %d", rec.Code)
		}
	}
	warnCount := strings.Count(logBuf.String(), "main.js matched 0 patch patterns")
	if warnCount != 1 {
		t.Fatalf("expected exactly 1 warning for same key, got %d; logs=%s", warnCount, logBuf.String())
	}
}

func TestExternalProxyContentEncodingAndDiskValidation(t *testing.T) {
	cacheDir := t.TempDir()
	ext := NewExternalAssetProxy(cacheDir, nil)

	var hits atomic.Int32
	ext.httpClientFn = func(remoteURL string) (*http.Client, error) {
		return &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				hits.Add(1)
				switch req.URL.Path {
				case "/xgzip.css":
					css := []byte(`body { background: url("https://www.gstatic.com/antigravity/b.png"); }`)
					return &http.Response{
						StatusCode: 200,
						Header: http.Header{
							"Content-Type":     []string{"text/css"},
							"Content-Encoding": []string{"X-Gzip"},
						},
						Body: io.NopCloser(bytes.NewReader(gzipBytes(css))),
					}, nil
				case "/brotli.css":
					return &http.Response{
						StatusCode: 200,
						Header: http.Header{
							"Content-Type":     []string{"text/css"},
							"Content-Encoding": []string{"br"},
						},
						Body: io.NopCloser(bytes.NewReader([]byte{0x0b, 0x00, 0x80, 0x61})),
					}, nil
				case "/oversized.png":
					return &http.Response{
						StatusCode: 200,
						Header:     http.Header{"Content-Type": []string{"image/png"}},
						Body:       io.NopCloser(bytes.NewReader([]byte("FRESH_AFTER_OVERSIZE"))),
					}, nil
				case "/dir.png":
					return &http.Response{
						StatusCode: 200,
						Header:     http.Header{"Content-Type": []string{"image/png"}},
						Body:       io.NopCloser(bytes.NewReader([]byte("FRESH_AFTER_DIR"))),
					}, nil
				case "/symlink.png":
					return &http.Response{
						StatusCode: 200,
						Header:     http.Header{"Content-Type": []string{"image/png"}},
						Body:       io.NopCloser(bytes.NewReader([]byte("FRESH_AFTER_SYMLINK"))),
					}, nil
				}
				return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(""))}, nil
			}),
		}, nil
	}

	// 1. Content-Encoding: X-Gzip is decompressed and rewritten before caching.
	itXGZ, err := ext.Fetch("www.gstatic.com", "https://www.gstatic.com/xgzip.css")
	if err != nil {
		t.Fatalf("Fetch x-gzip external CSS failed: %v", err)
	}
	if !strings.Contains(string(itXGZ.body), "/__agy_ext_raw/www.gstatic.com/antigravity/b.png") {
		t.Fatalf("expected decompressed and rewritten CSS for x-gzip, got: %s", string(itXGZ.body))
	}

	// 2. Content-Encoding: br is rejected and never cached.
	brURL := "https://www.gstatic.com/brotli.css"
	if _, err := ext.Fetch("www.gstatic.com", brURL); err == nil {
		t.Fatal("expected error for unsupported Content-Encoding: br")
	}
	brKey := ext.cacheKey(brURL)
	if ext.getMem(brKey) != nil {
		t.Fatal("rejected br asset must not be stored in memory cache")
	}
	if _, err := os.Stat(filepath.Join(ext.diskDir, brKey+".bin")); !os.IsNotExist(err) {
		t.Fatal("rejected br asset must not be stored in disk cache")
	}

	// 3. Oversized corrupt .bin file on disk is rejected by getDisk and re-fetched.
	overURL := "https://www.gstatic.com/oversized.png"
	overKey := ext.cacheKey(overURL)
	ext.putDisk(overKey, "image/png", []byte("seed"))
	overBin := filepath.Join(ext.diskDir, overKey+".bin")
	if err := os.Truncate(overBin, MaxExternalAssetBytes+1); err != nil {
		t.Fatalf("truncate oversized bin failed: %v", err)
	}
	itOver, err := ext.Fetch("www.gstatic.com", overURL)
	if err != nil {
		t.Fatalf("Fetch after oversized disk cache failed: %v", err)
	}
	if string(itOver.body) != "FRESH_AFTER_OVERSIZE" {
		t.Fatalf("expected re-fetch after oversized disk bin, got %q", string(itOver.body))
	}

	// 4. Non-regular directory at .bin path is rejected by getDisk.
	dirURL := "https://www.gstatic.com/dir.png"
	dirKey := ext.cacheKey(dirURL)
	ext.putDisk(dirKey, "image/png", []byte("seed"))
	dirBin := filepath.Join(ext.diskDir, dirKey+".bin")
	_ = os.Remove(dirBin)
	if err := os.Mkdir(dirBin, 0o700); err != nil {
		t.Fatalf("mkdir dirBin failed: %v", err)
	}
	// getDisk returns nil and Fetch re-fetches (note putDisk rename over dir may fail on Windows, Fetch still returns fresh item).
	itDir, err := ext.Fetch("www.gstatic.com", dirURL)
	if err != nil {
		t.Fatalf("Fetch after dir .bin failed: %v", err)
	}
	if string(itDir.body) != "FRESH_AFTER_DIR" {
		t.Fatalf("expected re-fetch when .bin is directory, got %q", string(itDir.body))
	}

	// 5. Symlink at .bin path is rejected by getDisk.
	t.Run("SymlinkBinRejected", func(t *testing.T) {
		symTarget := filepath.Join(t.TempDir(), "secret.txt")
		if err := os.WriteFile(symTarget, []byte("SECRET_DATA"), 0o600); err != nil {
			t.Fatal(err)
		}
		symURL := "https://www.gstatic.com/symlink.png"
		symKey := ext.cacheKey(symURL)
		ext.putDisk(symKey, "image/png", []byte("seed"))
		symBin := filepath.Join(ext.diskDir, symKey+".bin")
		_ = os.Remove(symBin)
		if err := os.Symlink(symTarget, symBin); err != nil {
			t.Skipf("symlinks unavailable in this environment: %v", err)
		}
		itSym, err := ext.Fetch("www.gstatic.com", symURL)
		if err != nil {
			t.Fatalf("Fetch after symlink .bin failed: %v", err)
		}
		if string(itSym.body) != "FRESH_AFTER_SYMLINK" {
			t.Fatalf("expected symlink .bin to be rejected and re-fetched, got %q", string(itSym.body))
		}
	})
}

func TestNoopAndBlockedTelemetryReferrerPolicy(t *testing.T) {
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("unexpected upstream call for %s", r.URL.Path)
	})

	for _, tc := range []struct {
		name     string
		method   string
		path     string
		wantCode int
	}{
		{"noop", http.MethodGet, "/__agy_assets/noop", http.StatusNoContent},
		{"noop_sub", http.MethodGet, "/__agy_assets/noop/sub.js", http.StatusNoContent},
		{"blocked_record_error", http.MethodPost, "/exa.seat_management_pb.SeatManagementService/RecordError", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "http://127.0.0.1:4401"+tc.path, nil)
			req.Host = "127.0.0.1:4401"
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("%s: got status %d, want %d", tc.name, rec.Code, tc.wantCode)
			}
			if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
				t.Fatalf("%s: expected Referrer-Policy: no-referrer, got %q", tc.name, got)
			}
		})
	}
}

func TestProxyRealTCPKeepAliveSSEDisconnectAndFastStop(t *testing.T) {
	sseCanceled := make(chan struct{}, 2)
	sseStarted := make(chan struct{}, 2)
	wsStarted := make(chan struct{}, 1)

	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ping":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("pong"))
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: hello\n\n"))
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case sseStarted <- struct{}{}:
			default:
			}
			<-r.Context().Done()
			select {
			case sseCanceled <- struct{}{}:
			default:
			}
		case "/ws":
			hj, ok := w.(http.Hijacker)
			if !ok {
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n")
			_ = rw.Flush()
			select {
			case wsStarted <- struct{}{}:
			default:
			}
			buf := make([]byte, 64)
			_, _ = conn.Read(buf)
		}
	}))
	defer upSrv.Close()

	u, _ := url.Parse(upSrv.URL)
	upPort, _ := strconv.Atoi(u.Port())

	cfg := config.Default()
	cfg.HubHost = "127.0.0.1"
	cfg.HubPort = upPort
	cfg.ProxyHost = "127.0.0.1"
	cfg.ProxyPort = 0 // ephemeral port
	paths := &config.ResolvedPaths{AssetsCacheDir: t.TempDir()}
	auth := NewAuthStore(cfg.HubHost, cfg.HubPort)
	auth.SetSessionForTest("sess-real-tcp")

	srv := NewServer(cfg, paths, auth, Hooks{})
	if err := srv.Start(); err != nil {
		t.Fatalf("proxy Start failed: %v", err)
	}
	proxyAddr := srv.ln.Addr().String()

	// 1. Single TCP connection Keep-Alive across multiple requests (built-in + upstream).
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy failed: %v", err)
	}
	br := bufio.NewReader(conn)
	for i, path := range []string{"/__agy_assets/empty.css", "/ping", "/__agy_assets/noop"} {
		_, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", path, proxyAddr)
		if err != nil {
			t.Fatalf("req %d write failed: %v", i, err)
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("req %d read failed: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 && resp.StatusCode != 204 {
			t.Fatalf("req %d (%s) unexpected status %d", i, path, resp.StatusCode)
		}
	}
	_ = conn.Close()

	// 2. SSE client disconnect promptly cancels upstream stream (<2s).
	sseConn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(sseConn, "GET /sse HTTP/1.1\r\nHost: %s\r\n\r\n", proxyAddr)
	select {
	case <-sseStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("SSE upstream did not start")
	}
	_ = sseConn.Close()
	select {
	case <-sseCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("closing SSE client did not cancel upstream stream promptly")
	}

	// 3. Active SSE + active hijacked WebSocket must NOT stall Server.Stop(ctx).
	sseConn2, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sseConn2.Close()
	_, _ = fmt.Fprintf(sseConn2, "GET /sse HTTP/1.1\r\nHost: %s\r\n\r\n", proxyAddr)
	select {
	case <-sseStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("second SSE upstream did not start")
	}

	wsConn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer wsConn.Close()
	_, _ = fmt.Fprintf(wsConn, "GET /ws HTTP/1.1\r\nHost: %s\r\nOrigin: http://%s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", proxyAddr, proxyAddr)
	wsBR := bufio.NewReader(wsConn)
	wsResp, err := http.ReadResponse(wsBR, &http.Request{Method: http.MethodGet})
	if err != nil || wsResp.StatusCode != 101 {
		t.Fatalf("WS handshake failed: err=%v resp=%v", err, wsResp)
	}
	select {
	case <-wsStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("WS upstream did not start")
	}

	t0 := time.Now()
	stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	srv.Stop(stopCtx)
	if elapsed := time.Since(t0); elapsed > 1500*time.Millisecond {
		t.Fatalf("Server.Stop blocked too long with active SSE + WS (%v)", elapsed)
	}
	// Verify hijacked WS client observes closure immediately.
	_ = wsConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 16)
	if n, rerr := wsConn.Read(buf); rerr == nil || n > 0 {
		t.Fatalf("expected hijacked WS connection to be closed by Server.Stop, got n=%d err=%v", n, rerr)
	}
}

func TestProxyProtocolHardeningDoubleSlash405AllowWSNon101AndDeflate(t *testing.T) {
	// 1. Double-slash path rejected 400 + 405 responses carry Allow: POST.
	srv, _, auth := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/deflate-html":
			var zbuf bytes.Buffer
			zw := zlib.NewWriter(&zbuf)
			_, _ = zw.Write([]byte(`<!doctype html><html><head></head><body><script>window.__APP_CONFIG__={"csrfToken":"old"};</script></body></html>`))
			_ = zw.Close()
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Encoding", "deflate")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(zbuf.Bytes())
		case "/ws-204":
			w.WriteHeader(http.StatusNoContent)
		case "/delayed-html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<!doctype html><html><head></head><body><script>window.__APP_CONFIG__={"csrfToken":"old"};</script></body></html>`))
		}
	})

	reqDS := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401//evil.com/path", nil)
	reqDS.Host = "127.0.0.1:4401"
	recDS := httptest.NewRecorder()
	srv.ServeHTTP(recDS, reqDS)
	if recDS.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for // path, got %d", recDS.Code)
	}

	for _, ep := range []string{"/__agy_health/refresh", "/__agy_hub/refresh", "/__agy_takeover/inspect", "/__agy_takeover/execute"} {
		req405 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401"+ep, nil)
		req405.Host = "127.0.0.1:4401"
		rec405 := httptest.NewRecorder()
		srv.ServeHTTP(rec405, req405)
		if rec405.Code != http.StatusMethodNotAllowed || rec405.Header().Get("Allow") != "POST" {
			t.Fatalf("%s: expected 405 with Allow: POST, got code=%d Allow=%q", ep, rec405.Code, rec405.Header().Get("Allow"))
		}
	}

	// 2. Upstream deflate HTML is decoded and patched with CSRF + strict CSP.
	reqDef := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/deflate-html", nil)
	reqDef.Host = "127.0.0.1:4401"
	recDef := httptest.NewRecorder()
	srv.ServeHTTP(recDef, reqDef)
	if recDef.Code != 200 || !strings.Contains(recDef.Body.String(), "test-session-token") {
		t.Fatalf("expected deflate HTML to be decoded and patched with session token, got code=%d body=%q", recDef.Code, recDef.Body.String())
	}

	// 3. rewriteUpstreamLocation preserves non-#t= fragments and percent-encoded paths while blocking tab/backslash open redirects.
	if got := rewriteUpstreamLocation("http://127.0.0.1:4400/c/123?x=1#section-2", 4400); got != "/c/123?x=1#section-2" {
		t.Fatalf("expected non-#t= fragment to be preserved, got %q", got)
	}
	if got := rewriteUpstreamLocation("http://127.0.0.1:4400/files/a%2Fb%3Fc%23d?x=1", 4400); got != "/files/a%2Fb%3Fc%23d?x=1" {
		t.Fatalf("expected percent-encoded path chars to be preserved, got %q", got)
	}
	if got := rewriteUpstreamLocation("/\t/evil.com/phish", 4400); got != "/evil.com/phish" {
		t.Fatalf("expected tab-obfuscated protocol-relative redirect to be collapsed, got %q", got)
	}
	if got := rewriteUpstreamLocation("http://127.0.0.1:4400/c/123#t=secret", 4400); got != "/c/123" {
		t.Fatalf("expected #t= fragment to be stripped, got %q", got)
	}

	// 4. HTML without <head> stops before <body> so head scripts are never injected inside <body>.
	noHeadHTML := []byte(`<!doctype html><html><body><meta charset="utf-8"><div id="app">ok</div></body></html>`)
	patchedNoHead := string(PatchIndexHTML(noHeadHTML, "tok", "abc123456789", "2.43.0"))
	bodyIdx := strings.Index(patchedNoHead, "<body>")
	guardIdx := strings.Index(patchedNoHead, "/__agy_assets/privacy_guard.js")
	if bodyIdx < 0 || guardIdx < 0 || guardIdx > bodyIdx {
		t.Fatalf("expected guard script to be injected before <body> when <head> is missing, got: %s", patchedNoHead)
	}

	// 5. 503 waiting page includes viewport-fit=cover, live status, and sanitized X-Agy-Hub-State.
	_, waitBody := BuildWaitingResponse(true, "waiting_network", probe.Status{Streak: 1, Required: 3, ElapsedSecs: 2.5}, "127.0.0.1", "4401")
	waitStr := string(waitBody)
	if !strings.Contains(waitStr, "viewport-fit=cover") || !strings.Contains(waitStr, "1/3") || !strings.Contains(waitStr, "2.5s") || !strings.Contains(waitStr, "/__agy_health") {
		t.Fatalf("expected unified waiting page with viewport-fit=cover, 1/3 checks, elapsed, and health poller, got: %s", waitStr)
	}
	if got := SanitizeHubStateHeader("soft_restarting\r\nX-Inject: 1"); got != "soft_restartingX-Inject1" {
		t.Fatalf("unexpected sanitized hub state: %q", got)
	}

	// 6. Branch C 1.0s short wait catches async sessionToken arrival even when state is already "running".
	auth.Clear()
	srv.hooks.ReadinessProvider = func() (string, probe.Status) {
		return "running", probe.Status{State: "ready", Streak: 3, Required: 3}
	}
	go func() {
		time.Sleep(150 * time.Millisecond)
		auth.SetSessionForTest("late-arrived-sess")
	}()
	reqWait := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/delayed-html", nil)
	reqWait.Host = "127.0.0.1:4401"
	recWait := httptest.NewRecorder()
	srv.ServeHTTP(recWait, reqWait)
	if recWait.Code != 200 || !strings.Contains(recWait.Body.String(), "late-arrived-sess") {
		t.Fatalf("expected 1s short wait to succeed when session arrives during running state, got code=%d body=%q", recWait.Code, recWait.Body.String())
	}

	// 7. WS non-101 204 response must NOT include Content-Length header.
	srv.cfg.ProxyPort = 0
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		srv.Stop(c)
	}()
	addr := srv.ln.Addr().String()
	wsC, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer wsC.Close()
	_, _ = fmt.Fprintf(wsC, "GET /ws-204 HTTP/1.1\r\nHost: %s\r\nOrigin: http://%s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", addr, addr)
	rawResp, err := io.ReadAll(io.LimitReader(wsC, 4096))
	if err != nil {
		t.Fatal(err)
	}
	respStr := string(rawResp)
	if !strings.HasPrefix(respStr, "HTTP/1.1 204") {
		t.Fatalf("expected 204 from non-101 WS response, got:\n%s", respStr)
	}
	if strings.Contains(strings.ToLower(respStr), "content-length:") {
		t.Fatalf("204 non-101 WS response must NOT contain Content-Length header:\n%s", respStr)
	}
}

func TestExternalProxyLegacyMimeFieldFallback(t *testing.T) {
	dir := t.TempDir()
	ext := NewExternalAssetProxy(dir, nil)
	_ = os.MkdirAll(ext.diskDir, 0o700)
	remoteURL := "https://www.gstatic.com/legacy/icon.png"
	key := ext.cacheKey(remoteURL)
	if err := os.WriteFile(filepath.Join(ext.diskDir, key+".json"), []byte(`{"url":"`+remoteURL+`","mime":"image/png"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ext.diskDir, key+".bin"), []byte("PNGDATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	it := ext.getDisk(key, "www.gstatic.com", remoteURL)
	if it == nil || it.ct != "image/png" || string(it.body) != "PNGDATA" {
		t.Fatalf("expected getDisk to accept legacy Python meta.json with 'mime' field, got %+v", it)
	}
}

func TestProxyHopByHopStrippedAndCanonicalStaticURL(t *testing.T) {
	var seenReqHeaders http.Header
	var seenURI string
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		seenReqHeaders = r.Header.Clone()
		seenURI = r.URL.RequestURI()
		if r.URL.Path == "/main.js" {
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			_, _ = w.Write([]byte(`var c={REPORTING_ENABLED:!0};`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	// 1. Standard proxy request must strip RFC 9110 hop-by-hop headers and Connection-nominated custom headers.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/api/ping", nil)
	req.Host = "127.0.0.1:4401"
	req.Header.Set("Connection", "keep-alive, X-Custom-Hop")
	req.Header.Set("Keep-Alive", "timeout=5")
	req.Header.Set("TE", "trailers")
	req.Header.Set("Upgrade", "h2c")
	req.Header.Set("X-Custom-Hop", "should-not-forward")
	req.Header.Set("X-Safe-Header", "keep-me")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	for _, forbidden := range []string{"X-Custom-Hop", "Keep-Alive", "Te", "Upgrade"} {
		if got := seenReqHeaders.Get(forbidden); got != "" {
			t.Fatalf("hop-by-hop header %s leaked upstream: %q", forbidden, got)
		}
	}
	if seenReqHeaders.Get("X-Safe-Header") != "keep-me" {
		t.Fatalf("expected X-Safe-Header to pass through, got %q", seenReqHeaders.Get("X-Safe-Header"))
	}

	// 2. /main.js singleflight fetch must use canonical escaped ?v= URL (dropping extra query params).
	reqJS := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/main.js?v=a%26b&extra=poison", nil)
	reqJS.Host = "127.0.0.1:4401"
	reqJS.Header.Set("Connection", "X-Hop-Static")
	reqJS.Header.Set("X-Hop-Static", "secret")
	recJS := httptest.NewRecorder()
	srv.ServeHTTP(recJS, reqJS)
	if recJS.Code != 200 {
		t.Fatalf("expected 200 for /main.js, got %d", recJS.Code)
	}
	if seenURI != "/main.js?v=a%26b" {
		t.Fatalf("expected canonical escaped upstream URI /main.js?v=a%%26b, got %q", seenURI)
	}
	if seenReqHeaders.Get("X-Hop-Static") != "" {
		t.Fatalf("expected Connection-nominated header stripped on static fetch")
	}
}

func TestProxyWebSocketBlockedDuringSoftRestartingAnd502WhenRunning(t *testing.T) {
	srv, up, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	hubState := "soft_restarting"
	srv.hooks.ReadinessProvider = func() (string, probe.Status) {
		return hubState, probe.Status{State: "ready", Streak: 3, Required: 3}
	}

	// 1. WebSocket upgrade during soft_restarting must be short-circuited with 503 waiting page.
	wsReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/ws", nil)
	wsReq.Host = "127.0.0.1:4401"
	wsReq.Header.Set("Origin", "http://127.0.0.1:4401")
	wsReq.Header.Set("Connection", "Upgrade")
	wsReq.Header.Set("Upgrade", "websocket")
	wsReq.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	wsReq.Header.Set("Sec-WebSocket-Version", "13")
	wsRec := httptest.NewRecorder()
	srv.ServeHTTP(wsRec, wsReq)
	if wsRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for WS during soft_restarting, got %d", wsRec.Code)
	}

	// 2. When Hub is supposedly running but upstream is closed, proxy must return 502 Bad Gateway (not 503).
	up.Close()
	hubState = "running"
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/api/ping", nil)
	req.Host = "127.0.0.1:4401"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway when running hub is unreachable, got %d", rec.Code)
	}

	// 3. When Hub is in starting transition state and upstream is closed, proxy returns 503 waiting page.
	hubState = "starting"
	rec503 := httptest.NewRecorder()
	srv.ServeHTTP(rec503, req)
	if rec503.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 waiting page when hub is starting, got %d", rec503.Code)
	}
}

func TestProxyHTMLAuthWaitBoundedAndCancelable(t *testing.T) {
	unblockAuth := make(chan struct{})
	t.Cleanup(func() { close(unblockAuth) })
	srv, _, auth := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth" {
			_, _ = io.Copy(io.Discard, r.Body)
			select {
			case <-r.Context().Done():
			case <-unblockAuth:
			case <-time.After(5 * time.Second):
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><meta charset="utf-8"></head><body><script>window.__APP_CONFIG__={"csrfToken":null};</script></body></html>`))
	})
	auth.Clear()
	auth.SetBootstrap("boot-stalled")
	srv.hooks.ReadinessProvider = func() (string, probe.Status) {
		return "starting", probe.Status{State: "ready", Streak: 3, Required: 3}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/", nil).WithContext(ctx)
	req.Host = "127.0.0.1:4401"
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	t0 := time.Now()
	srv.ServeHTTP(rec, req)
	if elapsed := time.Since(t0); elapsed > 1200*time.Millisecond {
		t.Fatalf("HTML auth wait ignored request context / 1s budget (took %v)", elapsed)
	}
}

func TestProxySingleflightDoContextAndTelemetryEchoAndGstaticJS(t *testing.T) {
	// 1. sfGroup.DoContext cancels waiter without aborting peer.
	var sf sfGroup
	release := make(chan struct{})
	started := make(chan struct{})
	peerDone := make(chan string, 1)
	go func() {
		v, err := sf.DoContext(context.Background(), "k1", func() (any, error) {
			close(started)
			<-release
			return "ok-val", nil
		})
		if err == nil {
			peerDone <- v.(string)
		}
	}()
	<-started
	cctx, ccancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer ccancel()
	if _, err := sf.DoContext(cctx, "k1", func() (any, error) { return "never", nil }); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected waiter context deadline exceeded, got %v", err)
	}
	close(release)
	select {
	case got := <-peerDone:
		if got != "ok-val" {
			t.Fatalf("unexpected peer value: %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("peer waiter did not receive shared result after sibling cancel")
	}

	// 2. Telemetry RPC strictly allowlists Content-Type (no arbitrary reflection of text/html).
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("telemetry RPC must never reach upstream")
	})
	reqTel := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4401/exa.language_server_pb.LanguageServerService/RecordError", strings.NewReader("{}"))
	reqTel.Host = "127.0.0.1:4401"
	reqTel.Header.Set("Origin", "http://127.0.0.1:4401")
	reqTel.Header.Set("Content-Type", "application/connect+proto; charset=utf-8")
	recTel := httptest.NewRecorder()
	srv.ServeHTTP(recTel, reqTel)
	if recTel.Code != 200 || recTel.Header().Get("Content-Type") != "application/connect+proto" {
		t.Fatalf("expected 200 canonical application/connect+proto, got %d ct=%q", recTel.Code, recTel.Header().Get("Content-Type"))
	}
	reqEvilCT := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4401/exa.language_server_pb.LanguageServerService/RecordError", strings.NewReader("{}"))
	reqEvilCT.Host = "127.0.0.1:4401"
	reqEvilCT.Header.Set("Origin", "http://127.0.0.1:4401")
	reqEvilCT.Header.Set("Content-Type", "text/html; foo=connect+")
	recEvilCT := httptest.NewRecorder()
	srv.ServeHTTP(recEvilCT, reqEvilCT)
	if recEvilCT.Code != 200 || recEvilCT.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("expected non-allowlisted Content-Type to fall back to application/json, got %d ct=%q", recEvilCT.Code, recEvilCT.Header().Get("Content-Type"))
	}

	// 3. www.gstatic.com JS MIME must be restricted strictly to /charts/ and /external_hosted/.
	for _, bad := range []string{"/arbitrary/gadget.js", "/images/a.js", "/vertexaisearch/x.js", "/charts/../evil.js"} {
		if _, ok := normalizeAndCheckExtMime("www.gstatic.com", "application/javascript", bad); ok {
			t.Fatalf("expected JS path %q on www.gstatic.com to be rejected", bad)
		}
	}
	if _, ok := normalizeAndCheckExtMime("www.gstatic.com", "application/javascript", "/charts/loader.js"); !ok {
		t.Fatalf("expected /charts/loader.js on www.gstatic.com to be allowed")
	}

	// 4. Deeply multi-encoded traversal (4x & 8x) must fail closed in both PassthroughStaticCacheControl and ParseExtRawTarget.
	if cc := PassthroughStaticCacheControl("/symbols-icons/%2525255c..%2525255csecret.svg", "", 200, "1.0"); cc != "" {
		t.Fatalf("expected empty Cache-Control on 4x-encoded backslash traversal, got %q", cc)
	}
	if cc := PassthroughStaticCacheControl("/symbols-icons/%252525252525255csecret.svg", "", 200, "1.0"); cc != "" {
		t.Fatalf("expected empty Cache-Control on 8x-encoded backslash traversal, got %q", cc)
	}
	if _, _, _, ok := ParseExtRawTarget("/__agy_ext_raw/www.gstatic.com/%2525252e%2525252e/secret.png", ""); ok {
		t.Fatalf("expected 4x-encoded dot-dot in ParseExtRawTarget to be rejected")
	}
	if _, _, _, ok := ParseExtRawTarget("/__agy_ext_raw/www.gstatic.com/images/a%ZZ.png", ""); ok {
		t.Fatalf("expected malformed %%ZZ in ParseExtRawTarget path to be rejected")
	}
	if _, _, _, ok := ParseExtRawTarget("/__agy_ext_raw/www.gstatic.com/images/a.png", "x=%ZZ"); ok {
		t.Fatalf("expected malformed %%ZZ in ParseExtRawTarget query to be rejected")
	}
	if _, _, ok := IsCacheableUpstreamStaticPath("/i18n/en#frag.json", "v=1"); ok {
		t.Fatalf("expected '#' in IsCacheableUpstreamStaticPath to be rejected")
	}

	// 5. Pre-canceled ctx in AuthStore.EnsureSessionTokenCtx(ctx, true, true) must NEVER poison lastForceRefresh cooldown.
	var authCalls atomic.Int32
	_, _, authStore := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth" {
			n := authCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"sessionToken":"tok-%d"}`, n)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	authStore.SetBootstrap("boot-r2")
	authStore.SetSessionForTest("stale-tok")
	for i := 0; i < 50; i++ {
		cctx, ccancel := context.WithCancel(context.Background())
		ccancel()
		if got := authStore.EnsureSessionTokenCtx(cctx, true, true); got != "" {
			t.Fatalf("expected empty token on pre-canceled forceRefresh, got %q", got)
		}
	}
	if got := authStore.EnsureSessionTokenCtx(context.Background(), true, true); got != "tok-1" {
		t.Fatalf("pre-canceled forceRefresh poisoned cooldown: expected tok-1, got %q", got)
	}
}

func TestProxyWebSocketForwardsUpgradeHeaderStrictRFC6455(t *testing.T) {
	// Strict mock upstream that rejects WebSocket upgrade unless BOTH Connection: Upgrade AND Upgrade: websocket arrive.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		conn, err := upLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") || !headerHasToken(req.Header.Values("Connection"), "upgrade") {
			_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 15\r\nConnection: close\r\n\r\nMissing Upgrade"))
			return
		}
		_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"))
		buf := make([]byte, 4)
		if _, err := io.ReadFull(br, buf); err == nil {
			_, _ = conn.Write([]byte("PONG"))
		}
	}()

	cfg := config.Default()
	cfg.HubHost = "127.0.0.1"
	cfg.HubPort = upLn.Addr().(*net.TCPAddr).Port
	cfg.ProxyHost = "127.0.0.1"
	cfg.ProxyPort = 0
	paths := &config.ResolvedPaths{AssetsCacheDir: t.TempDir()}
	auth := NewAuthStore(cfg.HubHost, cfg.HubPort)
	srv := NewServer(cfg, paths, auth, Hooks{})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop(context.Background())

	addr := srv.ln.Addr().String()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = fmt.Fprintf(c, "GET /ws HTTP/1.1\r\nHost: %s\r\nOrigin: http://%s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", addr, addr)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("failed reading WS handshake response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 101 Switching Protocols, got %d body=%q", resp.StatusCode, string(b))
	}
	_, _ = c.Write([]byte("PING"))
	reply := make([]byte, 4)
	if _, err := io.ReadFull(br, reply); err != nil || string(reply) != "PONG" {
		t.Fatalf("expected PONG over upgraded WS, got %q err=%v", string(reply), err)
	}
}

func TestProxyAuditRegressions405AllowHealthProbeAndStaticCap(t *testing.T) {
	srv, _, auth := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// 1. All GET built-in endpoints return 405 with Allow: GET, HEAD on non-GET/HEAD methods.
	for _, ep := range []string{
		"/__agy_health",
		"/__agy_projects",
		"/__agy_sync_status",
		"/__agy_assets/privacy_guard.js",
		"/__agy_assets/empty.css",
		"/__agy_ext_raw/www.gstatic.com/images/a.png",
	} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4401"+ep, nil)
		req.Host = "127.0.0.1:4401"
		req.Header.Set("Origin", "http://127.0.0.1:4401")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
			t.Fatalf("%s: expected 405 with Allow: GET, HEAD, got %d Allow=%q", ep, rec.Code, rec.Header().Get("Allow"))
		}
	}

	// 2. /__agy_health returns empty probe map when hub port is up but session token is still authenticating.
	auth.Clear()
	reqH := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/__agy_health", nil)
	reqH.Host = "127.0.0.1:4401"
	recH := httptest.NewRecorder()
	srv.ServeHTTP(recH, reqH)
	var hp map[string]any
	if err := json.Unmarshal(recH.Body.Bytes(), &hp); err != nil {
		t.Fatalf("decode health JSON: %v", err)
	}
	if hp["hub_state"] != "authenticating" {
		t.Fatalf("expected hub_state=authenticating, got %v", hp["hub_state"])
	}
	if pm, ok := hp["probe"].(map[string]any); !ok || len(pm) != 0 {
		t.Fatalf("expected empty probe map while authenticating, got %v", hp["probe"])
	}

	// 3. UpstreamStaticCache.SetMaxEntryBytes prevents one oversized entry from evicting other cached files.
	cache := NewUpstreamStaticCache(4, 1000, "")
	cache.SetMaxEntryBytes(500)
	cache.Put("small", "text/css", make([]byte, 100), nil)
	cache.Put("huge", "text/css", make([]byte, 700), nil)
	if cache.Get("small") == nil {
		t.Fatal("expected small entry to survive oversized Put")
	}
	if cache.Get("huge") != nil {
		t.Fatal("expected oversized entry not to be admitted to memory LRU")
	}

	// 4. Built-in 413 drains up to 64KB before replying when Expect != 100-continue.
	bigBody := bytes.NewReader(bytes.Repeat([]byte("a"), 8192))
	req413 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4401/__agy_health/refresh", bigBody)
	req413.Host = "127.0.0.1:4401"
	req413.Header.Set("Origin", "http://127.0.0.1:4401")
	rec413 := httptest.NewRecorder()
	srv.ServeHTTP(rec413, req413)
	if rec413.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", rec413.Code)
	}
	if bigBody.Len() != 0 {
		t.Fatalf("expected 413 handler to drain <=64KB body to prevent TCP RST, remaining=%d", bigBody.Len())
	}
}

func TestStaticCacheKeyIncludesHubVersionAndStripsSetCookie(t *testing.T) {
	var ver atomic.Value
	ver.Store("2.43.0")
	var cssHits atomic.Int32

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "internal_sid=secret; Path=/")
		if r.URL.Path == "/jetbox.css" {
			n := cssHits.Add(1)
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
			fmt.Fprintf(w, "body { content: 'hit-%d-ver-%s'; }", n, ver.Load().(string))
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	}))
	defer up.Close()

	u, _ := url.Parse(up.URL)
	_, portStr, _ := net.SplitHostPort(u.Host)
	hubPort, _ := strconv.Atoi(portStr)

	cfg := config.Default()
	cfg.HubHost = "127.0.0.1"
	cfg.HubPort = hubPort
	cfg.ProxyHost = "127.0.0.1"
	cfg.ProxyPort = 4401
	paths := config.ResolvePaths(cfg, t.TempDir(), filepath.Join(t.TempDir(), "config.json"), config.Overrides{})
	auth := NewAuthStore("127.0.0.1", hubPort)
	srv := NewServer(cfg, paths, auth, Hooks{
		HubVersionProvider: func() string { return ver.Load().(string) },
	})
	defer srv.Stop(context.Background())

	doReq := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401"+path, nil)
		req.Host = "127.0.0.1:4401"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// 1. First fetch under v2.43.0 populates staticCache and must strip Set-Cookie.
	r1 := doReq("/jetbox.css?v=same")
	if r1.Code != 200 || !strings.Contains(r1.Body.String(), "2.43.0") {
		t.Fatalf("unexpected r1: code=%d body=%q", r1.Code, r1.Body.String())
	}
	if r1.Header().Get("Set-Cookie") != "" {
		t.Fatalf("expected Set-Cookie to be stripped on cached static response, got %q", r1.Header().Get("Set-Cookie"))
	}

	// 2. Second fetch under same hub version must hit staticCache.
	r2 := doReq("/jetbox.css?v=same")
	if r2.Code != 200 || cssHits.Load() != 1 {
		t.Fatalf("expected cache hit under same version, code=%d hits=%d", r2.Code, cssHits.Load())
	}

	// 3. After Hub upgrade to v2.44.0, same ?v= must miss old staticCache entry and fetch new version.
	ver.Store("2.44.0")
	r3 := doReq("/jetbox.css?v=same")
	if r3.Code != 200 || cssHits.Load() != 2 || !strings.Contains(r3.Body.String(), "2.44.0") {
		t.Fatalf("expected hub version switch to bust staticCache, code=%d hits=%d body=%q", r3.Code, cssHits.Load(), r3.Body.String())
	}

	// 4. General passthrough response must also strip Set-Cookie.
	r4 := doReq("/plain")
	if r4.Code != 200 || r4.Header().Get("Set-Cookie") != "" {
		t.Fatalf("expected Set-Cookie stripped on passthrough, code=%d set-cookie=%q", r4.Code, r4.Header().Get("Set-Cookie"))
	}
}

func TestUnversionedMainJSAlwaysPatchedAndNoStore(t *testing.T) {
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/main.js" || r.URL.Path == "/prism_bundle.js" {
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`const x={REPORTING_ENABLED:!0,u:"https://csp.withgoogle.com/csp/lcreport/foo"};`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	for _, p := range []string{"/main.js", "/prism_bundle.js", "/main.js?v="} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401"+p, nil)
		req.Host = "127.0.0.1:4401"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: expected 200, got %d", p, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "REPORTING_ENABLED:!0") || strings.Contains(rec.Body.String(), "csp.withgoogle.com") {
			t.Fatalf("%s: unversioned JS bypassed PatchMainJS: %s", p, rec.Body.String())
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: expected Cache-Control=no-store, got %q", p, rec.Header().Get("Cache-Control"))
		}
	}
}

func TestBranchEGzipWeakensETagForRevalidation(t *testing.T) {
	payload := strings.Repeat("svg-revalidation-content-", 80)
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("ETag", `"tier3-etag-1"`)
		_, _ = w.Write([]byte(payload))
	})
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/symbols-icons/test.svg", nil)
	req.Host = "127.0.0.1:4401"
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip response, got %q", rec.Header().Get("Content-Encoding"))
	}
	if got := rec.Header().Get("ETag"); got != `W/"tier3-etag-1"` {
		t.Fatalf("expected weak ETag W/\"tier3-etag-1\" to preserve edge 304 revalidation, got %q", got)
	}
}

func TestHandleProjectsVerifiesCSRFBeforeAuthExchange(t *testing.T) {
	var authCalls atomic.Int32
	srv, _, auth := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth" {
			authCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]string{"sessionToken": "secret-sess"})
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	auth.SetBootstrap("boot-only")
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/__agy_projects", nil)
	req.Host = "127.0.0.1:4401"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", rec.Code)
	}
	if authCalls.Load() != 0 {
		t.Fatalf("unauthenticated /__agy_projects must not trigger POST /auth, got %d calls", authCalls.Load())
	}
}

func TestAuthStoreRollbackCooldownOnUpstream500(t *testing.T) {
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]string{"sessionToken": "tok-1"})
			return
		}
		if n == 2 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"sessionToken": "tok-2"})
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	port, _ := strconv.Atoi(u.Port())

	auth := NewAuthStore("127.0.0.1", port)
	auth.SetBootstrap("boot-1")
	if got := auth.EnsureSessionToken(false); got != "tok-1" {
		t.Fatalf("expected initial tok-1, got %q", got)
	}
	// Force refresh hits 500 -> must roll back cooldown so an immediate retry succeeds.
	if got := auth.EnsureSessionTokenCtx(context.Background(), true, true); got != "" {
		t.Fatalf("expected empty token on 500, got %q", got)
	}
	if got := auth.EnsureSessionTokenCtx(context.Background(), true, true); got != "tok-2" {
		t.Fatalf("expected cooldown rollback to allow immediate retry and return tok-2, got %q", got)
	}
}

func TestHardeningRegressions_ArtifactHTML_NoFallbackCSRF_VaryGzip_MethodOverride(t *testing.T) {
	var seenOverride atomic.Bool
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-HTTP-Method-Override") != "" || r.Header.Get("X-Method-Override") != "" {
			seenOverride.Store(true)
		}
		switch r.URL.Path {
		case "/static/artifacts/report.html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<html><head></head><body><script>window.__APP_CONFIG__={"csrfToken":"old"};</script></body></html>`))
		case "/plain-no-config":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<html><head></head><body>{"csrfToken":"literal"}</body></html>`))
		case "/symbols-icons/a.svg":
			w.Header().Set("Content-Type", "image/svg+xml")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(assets.GzipBest([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><circle r="10"/></svg>`)))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	port, _ := strconv.Atoi(u.Port())

	cfg := config.Default()
	cfg.HubHost = "127.0.0.1"
	cfg.HubPort = port
	auth := NewAuthStore("127.0.0.1", port)
	auth.SetSessionForTest("super-secret-session-tok")
	srv := NewServer(cfg, &config.ResolvedPaths{}, auth, Hooks{})

	// 1. /static/artifacts/*.html (including dot-segment / duplicate-slash / mixed-case variants)
	// must NOT receive sessionToken and MUST get strict sandbox CSP.
	for _, artPath := range []string{
		"/static/artifacts/report.html",
		"/./static/artifacts/report.html",
		"/static//artifacts/report.html",
		"/Static/Artifacts/report.html",
	} {
		if !IsArtifactPath(artPath) {
			t.Fatalf("IsArtifactPath(%q) = false, want true", artPath)
		}
	}
	reqArt := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/static/artifacts/report.html", nil)
	reqArt.Host = "127.0.0.1:4401"
	reqArt.Header.Set("X-HTTP-Method-Override", "POST")
	recArt := httptest.NewRecorder()
	srv.ServeHTTP(recArt, reqArt)
	if recArt.Code != 200 {
		t.Fatalf("expected 200 for artifact HTML, got %d", recArt.Code)
	}
	if strings.Contains(recArt.Body.String(), "super-secret-session-tok") {
		t.Fatal("sessionToken leaked into /static/artifacts/ HTML")
	}
	if gotCSP := recArt.Header().Get("Content-Security-Policy"); !strings.Contains(gotCSP, "sandbox") {
		t.Fatalf("expected sandbox CSP for artifact HTML, got %q", gotCSP)
	}
	if seenOverride.Load() {
		t.Fatal("expected X-HTTP-Method-Override to be stripped before reaching upstream")
	}

	// 2. HTML without window.__APP_CONFIG__ must never fall back to global csrfToken injection.
	reqPlain := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/plain-no-config", nil)
	reqPlain.Host = "127.0.0.1:4401"
	recPlain := httptest.NewRecorder()
	srv.ServeHTTP(recPlain, reqPlain)
	if strings.Contains(recPlain.Body.String(), "super-secret-session-tok") {
		t.Fatal("sessionToken leaked via global fallback into HTML without window.__APP_CONFIG__")
	}

	// 3. Upstream-gzipped cacheable static asset must carry Vary: Accept-Encoding.
	reqSvg := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/symbols-icons/a.svg", nil)
	reqSvg.Host = "127.0.0.1:4401"
	reqSvg.Header.Set("Accept-Encoding", "gzip")
	recSvg := httptest.NewRecorder()
	srv.ServeHTTP(recSvg, reqSvg)
	if recSvg.Code != 200 || !strings.Contains(strings.ToLower(recSvg.Header().Get("Vary")), "accept-encoding") {
		t.Fatalf("expected Vary: Accept-Encoding on upstream-gzipped static asset, got code=%d vary=%q", recSvg.Code, recSvg.Header().Get("Vary"))
	}
}

func TestHandleWebSocketReturns503WhenShuttingDown(t *testing.T) {
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	// Simulate proxy shutdown so registerWSConn rejects new WebSocket connections.
	srv.wsMu.Lock()
	srv.wsStopped = true
	srv.wsMu.Unlock()

	ts := httptest.NewServer(srv)
	defer ts.Close()

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "127.0.0.1:4401"
	req.Header.Set("Origin", "http://127.0.0.1:4401")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when WebSocket registration fails, got %d", resp.StatusCode)
	}
}

func TestProbeSkipEndpointGatesAndWaitingPageButton(t *testing.T) {
	srv, _, _ := newTestProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	var skipAllowed atomic.Bool
	skipAllowed.Store(true)
	var skipCalls atomic.Int32
	srv.hooks.SkipNetworkProbe = func() (bool, string) {
		skipCalls.Add(1)
		if skipAllowed.Load() {
			return true, "starting"
		}
		return false, "running"
	}

	// 1. GET must be rejected with 405 Method Not Allowed.
	reqGet := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/__agy_probe/skip", nil)
	reqGet.Host = "127.0.0.1:4401"
	recGet := httptest.NewRecorder()
	srv.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET /__agy_probe/skip, got %d", recGet.Code)
	}

	// 2. Missing Origin must be rejected with 403 Forbidden.
	reqNoOrigin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4401/__agy_probe/skip", nil)
	reqNoOrigin.Host = "127.0.0.1:4401"
	reqNoOrigin.Header.Set("X-Agy-Action", "skip-probe")
	recNoOrigin := httptest.NewRecorder()
	srv.ServeHTTP(recNoOrigin, reqNoOrigin)
	if recNoOrigin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without Origin, got %d", recNoOrigin.Code)
	}

	// 3. Cross-site Sec-Fetch-Site must be rejected with 403 Forbidden.
	reqCross := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4401/__agy_probe/skip", nil)
	reqCross.Host = "127.0.0.1:4401"
	reqCross.Header.Set("Origin", "http://127.0.0.1:4401")
	reqCross.Header.Set("Sec-Fetch-Site", "cross-site")
	reqCross.Header.Set("X-Agy-Action", "skip-probe")
	recCross := httptest.NewRecorder()
	srv.ServeHTTP(recCross, reqCross)
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Sec-Fetch-Site: cross-site, got %d", recCross.Code)
	}

	// 4. Missing X-Agy-Action header must be rejected with 403 Forbidden.
	reqNoAct := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4401/__agy_probe/skip", nil)
	reqNoAct.Host = "127.0.0.1:4401"
	reqNoAct.Header.Set("Origin", "http://127.0.0.1:4401")
	recNoAct := httptest.NewRecorder()
	srv.ServeHTTP(recNoAct, reqNoAct)
	if recNoAct.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without X-Agy-Action, got %d", recNoAct.Code)
	}
	if skipCalls.Load() != 0 {
		t.Fatalf("rejected requests must never invoke SkipNetworkProbe, got %d calls", skipCalls.Load())
	}

	// 5. Valid same-origin POST with X-Agy-Action: skip-probe succeeds with 202 Accepted.
	reqOK := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4401/__agy_probe/skip", nil)
	reqOK.Host = "127.0.0.1:4401"
	reqOK.Header.Set("Origin", "http://127.0.0.1:4401")
	reqOK.Header.Set("Sec-Fetch-Site", "same-origin")
	reqOK.Header.Set("X-Agy-Action", "skip-probe")
	recOK := httptest.NewRecorder()
	srv.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted on valid probe skip, got %d body=%s", recOK.Code, recOK.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(recOK.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["ok"] != true || payload["skipped"] != true || payload["hub_state"] != "starting" {
		t.Fatalf("unexpected probe skip response: %+v", payload)
	}

	// 6. When not in probing state, returns 409 Conflict without disturbing running hub.
	skipAllowed.Store(false)
	reqConflict := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4401/__agy_probe/skip", nil)
	reqConflict.Host = "127.0.0.1:4401"
	reqConflict.Header.Set("Origin", "http://127.0.0.1:4401")
	reqConflict.Header.Set("X-Agy-Action", "skip-probe")
	recConflict := httptest.NewRecorder()
	srv.ServeHTTP(recConflict, reqConflict)
	if recConflict.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when hub already running, got %d body=%s", recConflict.Code, recConflict.Body.String())
	}

	// 7. Waiting page exposes visible Start Now button during waiting_network and hides it during host_offline.
	_, waitNet := BuildWaitingResponse(true, "waiting_network", probe.Status{Streak: 4, Required: 41}, "127.0.0.1", "4401")
	waitNetStr := string(waitNet)
	if !strings.Contains(waitNetStr, `id="btnStart">立即启动</button>`) || !strings.Contains(waitNetStr, "/__agy_probe/skip") {
		t.Fatalf("expected visible btnStart and /__agy_probe/skip in waiting_network HTML")
	}
	_, waitOff := BuildWaitingResponse(true, "host_offline", probe.Status{}, "127.0.0.1", "4401")
	if !strings.Contains(string(waitOff), `id="btnStart" hidden`) {
		t.Fatalf("expected btnStart to be hidden in host_offline HTML")
	}
}
