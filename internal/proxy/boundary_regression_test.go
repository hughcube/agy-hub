package proxy

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hughcube/agy-hub/internal/config"
)

func TestServeHTTPRejectsDotSegmentsAndBackslash(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("upstream:" + r.URL.Path))
	}))
	defer upstream.Close()

	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(upstream.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	upPort, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.HubHost = "127.0.0.1"
	cfg.HubPort = upPort
	cfg.ProxyHost = "127.0.0.1"
	cfg.ProxyPort = 0
	paths := config.ResolvePaths(cfg, t.TempDir(), "", config.Overrides{})
	auth := NewAuthStore(cfg.HubHost, cfg.HubPort)
	srv := NewServer(cfg, paths, auth, Hooks{})

	ts := httptest.NewServer(srv)
	defer ts.Close()
	addr := strings.TrimPrefix(ts.URL, "http://")

	sendRawGET := func(rawTarget string) int {
		t.Helper()
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		req := "GET " + rawTarget + " HTTP/1.1\r\nHost: " + addr + "\r\nConnection: close\r\n\r\n"
		if _, err := c.Write([]byte(req)); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	badTargets := []string{
		"/./main.js",
		"/foo/../main.js",
		"/./__agy_health",
		"/main.js/.",
		"/..",
		"/a\\b",
		"/foo//main.js",
		"/%2e/main.js",
		"/%2e%2e/main.js",
		"/%5cmain.js",
	}
	for _, target := range badTargets {
		if code := sendRawGET(target); code != http.StatusBadRequest {
			t.Fatalf("raw target %q: expected 400 Bad Request, got %d", target, code)
		}
	}

	for _, okTarget := range []string{"/.well-known/openid-configuration", "/v1.2.3/main.js"} {
		if code := sendRawGET(okTarget); code != http.StatusOK {
			t.Fatalf("valid target %q: expected 200 OK from upstream, got %d", okTarget, code)
		}
	}
}

func TestWebSocket101StripsCORSAndCustomHopHeaders(t *testing.T) {
	// Spin up a raw TCP server returning a 101 response with CORS, standard hop-by-hop,
	// and adversarial Connection header values listing Sec-WebSocket-Accept and X-Custom-Hop.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		resp := "HTTP/1.1 101 Switching Protocols\r\n" +
			"Upgrade: websocket\r\n" +
			"Connection: Upgrade, Sec-WebSocket-Accept, X-Custom-Hop\r\n" +
			"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n" +
			"Access-Control-Allow-Origin: *\r\n" +
			"X-Powered-By: upstream-secret\r\n" +
			"X-Custom-Hop: leak\r\n" +
			"Keep-Alive: timeout=5\r\n" +
			"Proxy-Authenticate: Basic\r\n" +
			"Proxy-Authorization: Basic secret\r\n" +
			"\r\n"
		_, _ = conn.Write([]byte(resp))
	}()

	cfg := config.Default()
	cfg.HubHost = "127.0.0.1"
	cfg.HubPort = ln.Addr().(*net.TCPAddr).Port
	cfg.ProxyHost = "127.0.0.1"
	cfg.ProxyPort = 0
	paths := config.ResolvePaths(cfg, t.TempDir(), "", config.Overrides{})
	auth := NewAuthStore(cfg.HubHost, cfg.HubPort)
	srv := NewServer(cfg, paths, auth, Hooks{})

	ts := httptest.NewServer(srv)
	defer ts.Close()
	addr := strings.TrimPrefix(ts.URL, "http://")

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	req := "GET /ws HTTP/1.1\r\n" +
		"Host: " + addr + "\r\n" +
		"Origin: http://" + addr + "\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: websocket\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"\r\n"
	if _, err := c.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}

	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101, got %d", resp.StatusCode)
	}
	for _, forbidden := range []string{
		"Access-Control-Allow-Origin",
		"X-Powered-By",
		"X-Custom-Hop",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
	} {
		if v := resp.Header.Get(forbidden); v != "" {
			t.Fatalf("expected header %s to be stripped on 101, got %q", forbidden, v)
		}
	}
	if got := resp.Header.Get("Connection"); got != "Upgrade" {
		t.Fatalf("expected normalized Connection: Upgrade, got %q", got)
	}
	if resp.Header.Get("Sec-WebSocket-Accept") == "" {
		t.Fatalf("expected Sec-WebSocket-Accept to be preserved even when listed in Connection")
	}
}

func TestOnHTMLRequestPanicRecoveryAndStopDrains(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><html><head></head><body>ok</body></html>"))
	}))
	defer upstream.Close()
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(upstream.URL, "http://"))
	upPort, _ := strconv.Atoi(portStr)

	cfg := config.Default()
	cfg.HubHost = "127.0.0.1"
	cfg.HubPort = upPort
	paths := config.ResolvePaths(cfg, t.TempDir(), "", config.Overrides{})
	auth := NewAuthStore(cfg.HubHost, cfg.HubPort)
	auth.SetSessionForTest("sess-test-123")

	started := make(chan struct{}, 2)
	release := make(chan struct{})
	var calls atomic.Int32
	srv := NewServer(cfg, paths, auth, Hooks{
		OnHTMLRequest: func() {
			n := calls.Add(1)
			started <- struct{}{}
			if n == 1 {
				panic("simulated hook panic")
			}
			<-release
		},
	})

	// 1. First HTML request triggers a panicking OnHTMLRequest; server must recover cleanly.
	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/", nil)
	req1.Host = "127.0.0.1:4401"
	srv.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200 on first HTML request, got %d", rec1.Code)
	}
	<-started

	// 2. Second HTML request blocks inside OnHTMLRequest; Stop() must wait until it exits.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/", nil)
	req2.Host = "127.0.0.1:4401"
	srv.ServeHTTP(rec2, req2)
	<-started

	stopDone := make(chan struct{})
	go func() {
		srv.Stop(context.Background())
		close(stopDone)
	}()
	select {
	case <-stopDone:
		t.Fatal("expected Stop() to wait for in-flight OnHTMLRequest goroutine")
	case <-time.After(80 * time.Millisecond):
	}
	close(release)
	select {
	case <-stopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop() did not finish after releasing OnHTMLRequest")
	}

	// 3. After Stop(), new HTML requests must not launch OnHTMLRequest again.
	before := calls.Load()
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/", nil)
	req3.Host = "127.0.0.1:4401"
	srv.ServeHTTP(rec3, req3)
	time.Sleep(50 * time.Millisecond)
	if calls.Load() != before {
		t.Fatalf("expected no OnHTMLRequest after Stop(), before=%d after=%d", before, calls.Load())
	}
}

func TestProjectsCacheAndDiskCacheRejectSymlinks(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.Sync.DBPath = filepath.Join(tmp, "state.db")
	paths := config.ResolvePaths(cfg, tmp, "", config.Overrides{})

	// 1. Symlinked project JSON file must be ignored by loadProjectsCached.
	projDir := filepath.Join(tmp, "projects")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}
	realProj := filepath.Join(tmp, "outside.json")
	if err := os.WriteFile(realProj, []byte(`{"id":"secret-proj","name":"Leaked"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	symProj := filepath.Join(projDir, "sym.json")
	if err := os.Symlink(realProj, symProj); err != nil {
		t.Skipf("symlink creation not permitted in this environment: %v", err)
	}
	auth := NewAuthStore(cfg.HubHost, cfg.HubPort)
	srv := NewServer(cfg, paths, auth, Hooks{})
	defer srv.Stop(context.Background())
	raw, _ := srv.loadProjectsCached()
	if strings.Contains(string(raw), "secret-proj") {
		t.Fatalf("loadProjectsCached followed symlinked project file: %s", string(raw))
	}

	// 2. Symlinked static cache file must be rejected by UpstreamStaticCache.LoadDiskGZ.
	sc := NewUpstreamStaticCache(16, 1<<20, filepath.Join(tmp, "static_cache"))
	verDir := filepath.Join(tmp, "static_cache", "v1")
	if err := os.MkdirAll(verDir, 0o700); err != nil {
		t.Fatal(err)
	}
	realGZ := filepath.Join(tmp, "outside.gz")
	if err := os.WriteFile(realGZ, []byte("not-allowed"), 0o600); err != nil {
		t.Fatal(err)
	}
	targetGZ := sc.DiskPath("v1", "/main.js")
	if err := os.Symlink(realGZ, targetGZ); err != nil {
		t.Skipf("symlink creation not permitted in this environment: %v", err)
	}
	if got := sc.LoadDiskGZ("v1", "/main.js"); got != nil {
		t.Fatalf("expected LoadDiskGZ to reject symlinked cache file, got %q", string(got))
	}
}

func TestArtifactXMLReceivesSandboxCSP(t *testing.T) {
	for _, ct := range []string{"application/xml; charset=utf-8", "application/mathml+xml", "application/atom+xml", "image/svg+xml"} {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", ct)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<x xmlns="http://www.w3.org/1999/xhtml"><script>alert(1)</script></x>`))
		}))
		u, _ := url.Parse(up.URL)
		port, _ := strconv.Atoi(u.Port())

		cfg := config.Default()
		cfg.HubHost = u.Hostname()
		cfg.HubPort = port
		auth := NewAuthStore(cfg.HubHost, cfg.HubPort)
		auth.SetSessionForTest("sess-xml-test")
		srv := NewServer(cfg, nil, auth, Hooks{})

		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/static/artifacts/payload.xml", nil)
		req.Host = "127.0.0.1:4401"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		srv.Stop(context.Background())
		up.Close()

		if rec.Code != http.StatusOK {
			t.Fatalf("ct=%s: expected 200, got %d", ct, rec.Code)
		}
		if csp := rec.Header().Get("Content-Security-Policy"); csp != "sandbox; default-src 'none'" {
			t.Fatalf("ct=%s: expected sandbox CSP for artifact, got %q", ct, csp)
		}
		if nosniff := rec.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
			t.Fatalf("ct=%s: expected nosniff for artifact, got %q", ct, nosniff)
		}
		if xfo := rec.Header().Get("X-Frame-Options"); xfo != "DENY" {
			t.Fatalf("ct=%s: expected X-Frame-Options DENY for artifact, got %q", ct, xfo)
		}
	}
}
