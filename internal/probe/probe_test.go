package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hughcube/agy-hub/internal/config"
)

func TestProxyEnvResolutionAndNoProxy(t *testing.T) {
	// Explicit empty https_proxy must NOT fall back to all_proxy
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
	// With 500ms guard on failInt <= 0, 1 failure sleeps >= 450ms (1 call, not hundreds).
	if time.Since(t0) < 400*time.Millisecond || calls > 2 {
		t.Fatalf("busy loop guard failed: calls=%d elapsed=%v", calls, time.Since(t0))
	}
}

func TestBuildExternalHTTPClientRejectsSOCKS4ClearError(t *testing.T) {
	for _, scheme := range []string{"socks4://127.0.0.1:1080", "socks4a://127.0.0.1:1080"} {
		_, _, err := BuildExternalHTTPClient("https://example.com/", map[string]string{"all_proxy": scheme}, time.Second, false)
		if err == nil {
			t.Fatalf("expected error for %s", scheme)
		}
		msg := err.Error()
		if !strings.Contains(msg, "HTTP/HTTPS/SOCKS5/SOCKS5H") || !strings.Contains(msg, "SOCKS4") {
			t.Fatalf("expected clear error message for %s, got: %s", scheme, msg)
		}
	}
}
