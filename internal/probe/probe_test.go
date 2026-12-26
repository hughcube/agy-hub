package probe

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hughcube/agy-hub/internal/config"
)

func stubSystemProxy(t *testing.T, fn func(string) string) {
	t.Helper()
	prev := systemProxyLookup
	systemProxyLookup = fn
	t.Cleanup(func() {
		systemProxyLookup = prev
	})
}

func TestProxyEnvResolutionAndNoProxy(t *testing.T) {
	stubSystemProxy(t, func(string) string { return "http://sysproxy.invalid:9999" })

	// Explicit empty https_proxy must NOT fall back to all_proxy or system proxy
	env := map[string]string{
		"HTTPS_PROXY": "",
		"ALL_PROXY":   "http://127.0.0.1:7890",
	}
	if got := ResolveEffectiveProxy("https://example.com/", env); got != "" {
		t.Fatalf("expected direct connection when HTTPS_PROXY='', got %q", got)
	}

	// Lowercase wins over uppercase
	env2 := map[string]string{
		"HTTPS_PROXY": "http://upper:8080",
		"https_proxy": "http://lower:8080",
	}
	if got := ResolveEffectiveProxy("https://example.com/", env2); got != "http://lower:8080" {
		t.Fatalf("expected lowercase proxy precedence, got %q", got)
	}

	// CIDR and domain suffix no_proxy
	env3 := map[string]string{
		"https_proxy": "http://127.0.0.1:7890",
		"no_proxy":    "10.0.0.0/8, .internal.local, api.example.com:443",
	}
	if !IsBypassedByNoProxy("https://10.2.3.4/", env3) {
		t.Fatal("expected CIDR bypass")
	}
	if !IsBypassedByNoProxy("https://sub.internal.local/", env3) {
		t.Fatal("expected domain suffix bypass")
	}
	if !IsBypassedByNoProxy("https://api.example.com/", env3) {
		t.Fatal("expected default port 443 match bypass")
	}
	if IsBypassedByNoProxy("https://api.example.com:8443/", env3) {
		t.Fatal("port 8443 should NOT match :443 no_proxy rule")
	}
}

func TestProberConsecutiveSuccessesAndReset(t *testing.T) {
	stubSystemProxy(t, func(string) string { return "" })
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		// 1st call: 404 (pass), 2nd call: 503 (fail -> resets streak), 3rd & 4th: 404 (2/2 ready!)
		if calls == 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cfg := config.NetworkProbeConfig{
		Enabled:              true,
		URL:                  srv.URL,
		Method:               "HEAD",
		TimeoutSecs:          2.0,
		ConsecutiveSuccesses: 2,
		SuccessIntervalSecs:  0.01,
		FailIntervalSecs:     0.01,
		MaxWaitSecs:          5.0,
		OnTimeout:            "abort",
	}
	p := NewProber(cfg)
	ok := p.WaitUntilStable(context.Background(), map[string]string{}, nil)
	if !ok {
		t.Fatal("expected prober to succeed after reset")
	}
	snap := p.Snapshot()
	if snap.State != "ready" || snap.Attempts != 4 || snap.Streak != 2 {
		t.Fatalf("unexpected probe snapshot: %+v", snap)
	}
}

func TestProberInterruptible(t *testing.T) {
	stubSystemProxy(t, func(string) string { return "" })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	cfg := config.NetworkProbeConfig{
		Enabled:              true,
		URL:                  srv.URL,
		Method:               "HEAD",
		TimeoutSecs:          2.0,
		ConsecutiveSuccesses: 3,
		SuccessIntervalSecs:  10.0,
		FailIntervalSecs:     10.0,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	ok := NewProber(cfg).WaitUntilStable(ctx, map[string]string{}, nil)
	if ok {
		t.Fatal("expected canceled prober to return false")
	}
	if time.Since(t0) > 2*time.Second {
		t.Fatal("prober did not abort promptly on context cancel")
	}
}

func TestProberResetsStateAndSetsStoppedOnCancel(t *testing.T) {
	stubSystemProxy(t, func(string) string { return "" })
	failMode := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failMode {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cfg := config.NetworkProbeConfig{
		Enabled:              true,
		URL:                  srv.URL,
		Method:               "HEAD",
		TimeoutSecs:          2.0,
		ConsecutiveSuccesses: 1,
		SuccessIntervalSecs:  0.01,
		FailIntervalSecs:     0.01,
	}
	p := NewProber(cfg)
	if !p.WaitUntilStable(context.Background(), map[string]string{}, nil) {
		t.Fatal("first run expected success")
	}
	s1 := p.Snapshot()
	if s1.StartedAt == nil || s1.ReadyAt == nil || s1.Attempts != 1 || s1.Streak != 1 {
		t.Fatalf("unexpected first snapshot: %+v", s1)
	}

	// Second run starts by resetting all fields; when canceled while waiting, State becomes "stopped".
	failMode = true
	p.cfg.ConsecutiveSuccesses = 2
	p.cfg.FailIntervalSecs = 10.0

	var firstUpdate Status
	seenFirst := false
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ok := p.WaitUntilStable(ctx, map[string]string{}, func(st Status) {
		if !seenFirst {
			firstUpdate = st
			seenFirst = true
			return
		}
		if st.Attempts == 1 && st.LastError != "" {
			cancel()
		}
	})
	if ok {
		t.Fatal("expected second run to return false on cancel")
	}
	if firstUpdate.Attempts != 0 || firstUpdate.Streak != 0 || firstUpdate.LastStatus != nil ||
		firstUpdate.LastLatencyMs != nil || firstUpdate.LastCheckedAt != nil ||
		firstUpdate.ReadyAt != nil || firstUpdate.StartedAt == nil ||
		firstUpdate.ElapsedSecs != 0 || firstUpdate.LastError != "" {
		t.Fatalf("expected full reset on initial WaitUntilStable update, got %+v", firstUpdate)
	}
	s2 := p.Snapshot()
	if s2.State != "stopped" {
		t.Fatalf("expected State='stopped' after context cancel, got %q", s2.State)
	}
}

func TestProberBusyLoopGuardOnZeroFailInterval(t *testing.T) {
	stubSystemProxy(t, func(string) string { return "" })
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	cfg := config.NetworkProbeConfig{
		Enabled:              true,
		URL:                  srv.URL,
		Method:               "HEAD",
		TimeoutSecs:          1.0,
		ConsecutiveSuccesses: 1,
		FailIntervalSecs:     0,
		MaxWaitSecs:          0.35,
		OnTimeout:            "abort",
	}
	t0 := time.Now()
	ok := NewProber(cfg).WaitUntilStable(context.Background(), map[string]string{}, nil)
	if ok {
		t.Fatal("expected timeout abort")
	}
	// With 500ms guard on failInt <= 0 and MaxWaitSecs=0.35s, 1 failure waits until the 350ms deadline (1 call, not hundreds).
	if time.Since(t0) < 300*time.Millisecond || calls > 2 {
		t.Fatalf("busy loop guard failed: calls=%d elapsed=%v", calls, time.Since(t0))
	}
}

func TestWindowsRegistryProxyParsingAndOverrides(t *testing.T) {
	// Single-server format
	if got := parseWindowsRegistryProxy("https://example.com/", "127.0.0.1:7890", ""); got != "http://127.0.0.1:7890" {
		t.Fatalf("single server mismatch: got %q", got)
	}
	if got := parseWindowsRegistryProxy("https://example.com/", "socks5://127.0.0.1:1080", ""); got != "socks5://127.0.0.1:1080" {
		t.Fatalf("single server with scheme mismatch: got %q", got)
	}

	// Per-scheme format
	perScheme := "http=127.0.0.1:8080;https=127.0.0.1:8443;socks=127.0.0.1:1080"
	if got := parseWindowsRegistryProxy("http://example.com/", perScheme, ""); got != "http://127.0.0.1:8080" {
		t.Fatalf("per-scheme http mismatch: got %q", got)
	}
	if got := parseWindowsRegistryProxy("https://example.com/", perScheme, ""); got != "http://127.0.0.1:8443" {
		t.Fatalf("per-scheme https mismatch: got %q", got)
	}
	if got := parseWindowsRegistryProxy("https://example.com/", "http=127.0.0.1:8080;socks=127.0.0.1:1080", ""); got != "socks5h://127.0.0.1:1080" {
		t.Fatalf("per-scheme socks fallback mismatch: got %q", got)
	}
	if got := parseWindowsRegistryProxy("https://example.com/", "http=127.0.0.1:8080", ""); got != "" {
		t.Fatalf("expected empty when https missing and no socks fallback, got %q", got)
	}

	// ProxyOverride patterns
	override := "<local>;*.corp.internal;192.168.1.*;api.example.com:8443;10.0.0.0/8;.suffix.net"
	for _, bypassed := range []string{
		"http://localhost:8080/",
		"http://intranet/",
		"http://127.0.0.1:4400/",
		"http://[::1]:4400/",
		"https://svc.corp.internal/",
		"https://192.168.1.42/",
		"https://api.example.com:8443/",
		"https://10.1.2.3/",
		"https://a.suffix.net/",
	} {
		if got := parseWindowsRegistryProxy(bypassed, "127.0.0.1:7890", override); got != "" {
			t.Fatalf("expected %s to be bypassed by ProxyOverride, got %q", bypassed, got)
		}
	}
	for _, proxied := range []string{
		"https://api.example.com/",
		"https://example.org/",
		"https://192.168.2.1/",
	} {
		if got := parseWindowsRegistryProxy(proxied, "127.0.0.1:7890", override); got != "http://127.0.0.1:7890" {
			t.Fatalf("expected %s NOT to be bypassed, got %q", proxied, got)
		}
	}

	// ResolveEffectiveProxy wiring: falls back only when NO explicit proxy env key exists.
	stubSystemProxy(t, func(target string) string {
		return parseWindowsRegistryProxy(target, "127.0.0.1:7890", "<local>")
	})
	if got := ResolveEffectiveProxy("https://example.com/", map[string]string{"PATH": "/bin"}); got != "http://127.0.0.1:7890" {
		t.Fatalf("expected fallback to system proxy when no explicit proxy env set, got %q", got)
	}
	if got := ResolveEffectiveProxy("https://example.com/", nil); got != "http://127.0.0.1:7890" {
		t.Fatalf("expected fallback to system proxy when env is nil, got %q", got)
	}
	for _, key := range []string{"HTTP_PROXY", "https_proxy", "ALL_PROXY", "socks_proxy", "SOCKS5H_PROXY", "socks5_proxy", "socks4a_proxy", "socks4_proxy"} {
		if got := ResolveEffectiveProxy("https://example.com/", map[string]string{key: ""}); got != "" {
			t.Fatalf("explicit empty %s must NOT fall back to system proxy, got %q", key, got)
		}
	}
	if got := ResolveEffectiveProxy("https://example.com/", map[string]string{"no_proxy": "example.com"}); got != "" {
		t.Fatalf("expected no_proxy bypass to skip system proxy, got %q", got)
	}
}

type socks4Record struct {
	is4a       bool
	dstIP      net.IP
	dstPort    uint16
	userID     string
	remoteHost string
}

func startMockSOCKS4Server(t *testing.T, targetAddr string, reject bool, holdDelay time.Duration) (string, *[]socks4Record, *sync.Mutex) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	var recs []socks4Record

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if holdDelay > 0 {
					time.Sleep(holdDelay)
					return
				}
				r := bufio.NewReader(conn)
				var hdr [8]byte
				if _, err := io.ReadFull(r, hdr[:]); err != nil {
					return
				}
				if hdr[0] != 0x04 || hdr[1] != 0x01 {
					return
				}
				dstPort := binary.BigEndian.Uint16(hdr[2:4])
				dstIP := net.IPv4(hdr[4], hdr[5], hdr[6], hdr[7])
				uidBytes, err := r.ReadBytes(0x00)
				if err != nil {
					return
				}
				uid := string(uidBytes[:len(uidBytes)-1])
				is4a := hdr[4] == 0 && hdr[5] == 0 && hdr[6] == 0 && hdr[7] != 0
				remoteHost := ""
				if is4a {
					hBytes, err := r.ReadBytes(0x00)
					if err != nil {
						return
					}
					remoteHost = string(hBytes[:len(hBytes)-1])
				}

				mu.Lock()
				recs = append(recs, socks4Record{
					is4a:       is4a,
					dstIP:      dstIP,
					dstPort:    dstPort,
					userID:     uid,
					remoteHost: remoteHost,
				})
				mu.Unlock()

				if reject {
					_, _ = conn.Write([]byte{0x00, 0x5B, 0, 0, 0, 0, 0, 0})
					return
				}

				dialTarget := targetAddr
				if dialTarget == "" {
					if is4a {
						dialTarget = net.JoinHostPort(remoteHost, fmt.Sprintf("%d", dstPort))
					} else {
						dialTarget = net.JoinHostPort(dstIP.String(), fmt.Sprintf("%d", dstPort))
					}
				}
				up, err := net.DialTimeout("tcp", dialTarget, 2*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{0x00, 0x5B, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()

				if _, err := conn.Write([]byte{0x00, 0x5A, 0, 0, 0, 0, 0, 0}); err != nil {
					return
				}
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(up, r)
					if tc, ok := up.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				go func() {
					defer wg.Done()
					_, _ = io.Copy(conn, up)
					if tc, ok := conn.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				wg.Wait()
			}(c)
		}
	}()
	return ln.Addr().String(), &recs, &mu
}

func TestSOCKS4AndSOCKS4A(t *testing.T) {
	stubSystemProxy(t, func(string) string { return "" })

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello-socks4:" + r.URL.Path))
	}))
	defer backend.Close()
	backendAddr := strings.TrimPrefix(backend.URL, "http://")
	_, backendPortStr, _ := net.SplitHostPort(backendAddr)

	proxyAddr, recs, mu := startMockSOCKS4Server(t, backendAddr, false, 0)

	// 1. socks4:// with IPv4 target + userinfo
	client4, eff4, err := BuildExternalHTTPClient(backend.URL, map[string]string{
		"all_proxy": "socks4://alice@" + proxyAddr,
	}, 3*time.Second, false)
	if err != nil {
		t.Fatalf("BuildExternalHTTPClient socks4 failed: %v", err)
	}
	if eff4 != "socks4://alice@"+proxyAddr {
		t.Fatalf("unexpected effective proxy: %q", eff4)
	}
	resp, err := client4.Get(backend.URL + "/v4")
	if err != nil {
		t.Fatalf("HTTP GET via socks4 failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello-socks4:/v4" {
		t.Fatalf("unexpected socks4 response: %d %q", resp.StatusCode, string(body))
	}

	// 2. socks4a:// with remote hostname + userinfo
	remoteURL := "http://remote.internal:" + backendPortStr + "/v4a"
	client4a, _, err := BuildExternalHTTPClient(remoteURL, map[string]string{
		"all_proxy": "socks4a://bob@" + proxyAddr,
	}, 3*time.Second, false)
	if err != nil {
		t.Fatalf("BuildExternalHTTPClient socks4a failed: %v", err)
	}
	resp2, err := client4a.Get(remoteURL)
	if err != nil {
		t.Fatalf("HTTP GET via socks4a failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != 200 || string(body2) != "hello-socks4:/v4a" {
		t.Fatalf("unexpected socks4a response: %d %q", resp2.StatusCode, string(body2))
	}

	// 3. socks4:// with non-IPv4 hostname also uses remote hostname resolution
	remoteURL4 := "http://host-via-4.internal:" + backendPortStr + "/v4host"
	client4Host, _, err := BuildExternalHTTPClient(remoteURL4, map[string]string{
		"socks4_proxy": proxyAddr,
	}, 3*time.Second, false)
	if err != nil {
		t.Fatalf("BuildExternalHTTPClient socks4 hostname failed: %v", err)
	}
	resp3, err := client4Host.Get(remoteURL4)
	if err != nil {
		t.Fatalf("HTTP GET via socks4 hostname failed: %v", err)
	}
	body3, _ := io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	if resp3.StatusCode != 200 || string(body3) != "hello-socks4:/v4host" {
		t.Fatalf("unexpected socks4 hostname response: %d %q", resp3.StatusCode, string(body3))
	}

	mu.Lock()
	defer mu.Unlock()
	if len(*recs) != 3 {
		t.Fatalf("expected 3 SOCKS4 connections, got %d", len(*recs))
	}
	if (*recs)[0].is4a || (*recs)[0].userID != "alice" || !(*recs)[0].dstIP.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("unexpected record 0: %+v", (*recs)[0])
	}
	if !(*recs)[1].is4a || (*recs)[1].userID != "bob" || (*recs)[1].remoteHost != "remote.internal" {
		t.Fatalf("unexpected record 1: %+v", (*recs)[1])
	}
	if !(*recs)[2].is4a || (*recs)[2].remoteHost != "host-via-4.internal" {
		t.Fatalf("unexpected record 2: %+v", (*recs)[2])
	}
}

func TestSOCKS4RejectionAndContextCancel(t *testing.T) {
	stubSystemProxy(t, func(string) string { return "" })

	rejProxy, _, _ := startMockSOCKS4Server(t, "", true, 0)
	sd := &socks4Dialer{proxyAddr: rejProxy, forward: &net.Dialer{Timeout: time.Second}}
	if _, err := sd.DialContext(context.Background(), "tcp", "127.0.0.1:80"); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("expected SOCKS4 rejection error, got: %v", err)
	}

	slowProxy, _, _ := startMockSOCKS4Server(t, "", false, 2*time.Second)
	sdSlow := &socks4Dialer{proxyAddr: slowProxy, socks4a: true, forward: &net.Dialer{Timeout: time.Second}}
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	if _, err := sdSlow.DialContext(ctx, "tcp", "example.com:80"); err == nil {
		t.Fatal("expected deadline error on slow SOCKS4 server")
	}
	if time.Since(t0) > time.Second {
		t.Fatal("SOCKS4 dialer did not respect context deadline promptly")
	}
}

func TestProberTimeoutSetsLastError(t *testing.T) {
	stubSystemProxy(t, func(string) string { return "" })

	// Case 1: timeout after a failed attempt preserves previous error in LastError.
	srvFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srvFail.Close()

	p1 := NewProber(config.NetworkProbeConfig{
		Enabled:              true,
		URL:                  srvFail.URL,
		Method:               "HEAD",
		TimeoutSecs:          1.0,
		ConsecutiveSuccesses: 1,
		FailIntervalSecs:     0.2,
		MaxWaitSecs:          0.15,
		OnTimeout:            "abort",
	})
	if ok := p1.WaitUntilStable(context.Background(), map[string]string{}, nil); ok {
		t.Fatal("expected abort on timeout")
	}
	s1 := p1.Snapshot()
	if s1.State != "timeout" || !strings.Contains(s1.LastError, "exceeded max_wait_secs") || !strings.Contains(s1.LastError, "502") {
		t.Fatalf("expected timeout LastError with prior HTTP 502, got state=%q last_error=%q", s1.State, s1.LastError)
	}

	// Case 2: timeout when LastError was empty still populates descriptive timeout message.
	srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srvOK.Close()

	p2 := NewProber(config.NetworkProbeConfig{
		Enabled:              true,
		URL:                  srvOK.URL,
		Method:               "HEAD",
		TimeoutSecs:          1.0,
		ConsecutiveSuccesses: 2,
		SuccessIntervalSecs:  0.2,
		MaxWaitSecs:          0.12,
		OnTimeout:            "proceed",
	})
	if ok := p2.WaitUntilStable(context.Background(), map[string]string{}, nil); !ok {
		t.Fatal("expected proceed on timeout")
	}
	s2 := p2.Snapshot()
	if s2.State != "timeout" || !strings.Contains(s2.LastError, "exceeded max_wait_secs") {
		t.Fatalf("expected descriptive timeout LastError, got state=%q last_error=%q", s2.State, s2.LastError)
	}
}

func TestBuildExternalHTTPClientRedactsInvalidProxyPassword(t *testing.T) {
	stubSystemProxy(t, func(string) string { return "" })

	_, _, err := BuildExternalHTTPClient("https://example.com/", map[string]string{
		"https_proxy": "http://user:supersecret@127.0.0.1:badport",
	}, time.Second, false)
	if err == nil {
		t.Fatal("expected invalid proxy URL error")
	}
	if strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("BuildExternalHTTPClient error leaked proxy password: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected redacted proxy URL in error, got: %v", err)
	}
}

func TestWindowsRegistryProxyCredentialsAndWhitespace(t *testing.T) {
	// Single proxy URL containing '=' in credentials after '://' must not be split on '='.
	if got := parseWindowsRegistryProxy("https://example.com/", "http://user:abc=@127.0.0.1:8080", ""); got != "http://user:abc=@127.0.0.1:8080" {
		t.Fatalf("single proxy URL with '=' in password mismatch: got %q", got)
	}

	// Space-separated per-scheme ProxyServer string.
	spaceSeparated := "http=127.0.0.1:8080 https=127.0.0.1:8443"
	if got := parseWindowsRegistryProxy("http://example.com/", spaceSeparated, ""); got != "http://127.0.0.1:8080" {
		t.Fatalf("space-separated http mismatch: got %q", got)
	}
	if got := parseWindowsRegistryProxy("https://example.com/", spaceSeparated, ""); got != "http://127.0.0.1:8443" {
		t.Fatalf("space-separated https mismatch: got %q", got)
	}

	// Per-scheme entry whose value itself is a URL with '=' in credentials.
	perSchemeCreds := "http=http://user:abc=@127.0.0.1:8080 https=https://user:xyz=@127.0.0.1:8443"
	if got := parseWindowsRegistryProxy("https://example.com/", perSchemeCreds, ""); got != "https://user:xyz=@127.0.0.1:8443" {
		t.Fatalf("per-scheme URL with '=' mismatch: got %q", got)
	}

	// Single-protocol key=scheme://host:port must NOT short-circuit as a bare URL.
	if got := parseWindowsRegistryProxy("https://example.com/", "socks=socks5://127.0.0.1:1080", ""); got != "socks5://127.0.0.1:1080" {
		t.Fatalf("single socks=socks5:// mismatch: got %q", got)
	}
	if got := parseWindowsRegistryProxy("https://example.com/", "https=http://127.0.0.1:8080", ""); got != "http://127.0.0.1:8080" {
		t.Fatalf("single https=http:// mismatch: got %q", got)
	}
	if got := parseWindowsRegistryProxy("http://example.com/", "https=http://127.0.0.1:8080", ""); got != "" {
		t.Fatalf("mismatched single https= entry must not match http://, got %q", got)
	}
}

func TestSOCKS4RejectsOverlongUserIDAndHost(t *testing.T) {
	sdUser := &socks4Dialer{
		proxyAddr: "127.0.0.1:1080",
		userID:    strings.Repeat("u", 256),
		socks4a:   true,
	}
	if _, err := sdUser.DialContext(context.Background(), "tcp", "example.com:80"); err == nil || !strings.Contains(err.Error(), "255 bytes") {
		t.Fatalf("expected >255 byte userID rejection, got: %v", err)
	}

	sdHost := &socks4Dialer{
		proxyAddr: "127.0.0.1:1080",
		userID:    "alice",
		socks4a:   true,
	}
	longHost := strings.Repeat("a", 256) + ":80"
	if _, err := sdHost.DialContext(context.Background(), "tcp", longHost); err == nil || !strings.Contains(err.Error(), "255 bytes") {
		t.Fatalf("expected >255 byte host rejection, got: %v", err)
	}
}

func TestNoProxyWildcardDotAndMaxWaitDeadline(t *testing.T) {
	env := map[string]string{
		"NO_PROXY": "*.example.com, internal.local",
	}
	if !IsBypassedByNoProxy("https://api.example.com/v1", env) {
		t.Fatal("expected *.example.com to match api.example.com")
	}
	if !IsBypassedByNoProxy("https://example.com/v1", env) {
		t.Fatal("expected *.example.com to match apex example.com")
	}
	if IsBypassedByNoProxy("https://notexample.com/v1", env) {
		t.Fatal("must not match notexample.com")
	}
	// Malformed tokens "*.", ".", "[]" must not match trailing-dot FQDNs.
	if IsBypassedByNoProxy("https://api.example.com./v1", map[string]string{"NO_PROXY": "*.,.,[]"}) {
		t.Fatal("malformed NO_PROXY tokens must not bypass trailing-dot FQDN")
	}

	// Slow server taking 3s per request; WaitUntilStable with max_wait_secs=0.35 must bound total wait and record Attempts >= 1.
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(3 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer slowSrv.Close()

	pcfg := config.NetworkProbeConfig{
		Enabled:              true,
		URL:                  slowSrv.URL,
		Method:               "HEAD",
		TimeoutSecs:          5.0,
		ConsecutiveSuccesses: 1,
		SuccessIntervalSecs:  0.1,
		FailIntervalSecs:     3.0,
		MaxWaitSecs:          0.35,
		OnTimeout:            "abort",
	}
	p := NewProber(pcfg)
	t0 := time.Now()
	ok := p.WaitUntilStable(context.Background(), map[string]string{}, nil)
	elapsed := time.Since(t0)
	if ok {
		t.Fatal("expected WaitUntilStable to abort on timeout")
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("WaitUntilStable exceeded max_wait_secs bound: elapsed=%v", elapsed)
	}
	if snap := p.Snapshot(); snap.Attempts < 1 || snap.State != "timeout" {
		t.Fatalf("expected Attempts>=1 and State=timeout, got %+v", snap)
	}

	// Fast-failing target with long FailIntervalSecs (3s) must also honor max_wait_secs (0.3s) during sleep.
	fastFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer fastFail.Close()
	pcfg2 := pcfg
	pcfg2.URL = fastFail.URL
	pcfg2.MaxWaitSecs = 0.3
	p2 := NewProber(pcfg2)
	t1 := time.Now()
	ok2 := p2.WaitUntilStable(context.Background(), map[string]string{}, nil)
	elapsed2 := time.Since(t1)
	if ok2 || elapsed2 > 1200*time.Millisecond {
		t.Fatalf("expected fast-fail sleep to be bounded by max_wait_secs, ok=%v elapsed=%v", ok2, elapsed2)
	}
}

func TestResolveEffectiveProxyEmptyAllProxyAndSocks5DefaultPort(t *testing.T) {
	got := ResolveEffectiveProxy("https://example.com/", map[string]string{
		"all_proxy":   "",
		"socks_proxy": "socks5://127.0.0.1:1080",
	})
	if got != "" {
		t.Fatalf("explicit empty all_proxy must short-circuit to direct, got %q", got)
	}
	cli, eff, err := BuildExternalHTTPClient("https://example.com/", map[string]string{
		"all_proxy": "socks5://127.0.0.1",
	}, 2*time.Second, false)
	if err != nil || cli == nil || eff != "socks5://127.0.0.1" {
		t.Fatalf("expected socks5 URL without explicit port to default to 1080, eff=%q err=%v", eff, err)
	}
}
