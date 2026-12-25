package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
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
