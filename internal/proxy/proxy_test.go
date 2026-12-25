package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hughcube/agy-hub/internal/config"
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
