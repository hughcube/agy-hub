package proxy

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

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
