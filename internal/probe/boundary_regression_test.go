package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hughcube/agy-hub/internal/config"
)

func TestWindowsProxyOverrideLocalDoesNotBypassPublicIPv6(t *testing.T) {
	mustURL := func(raw string) *url.URL {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	if isBypassedByWindowsProxyOverride(mustURL("https://[2607:f8b0:4005:80b::200e]/"), "<local>") {
		t.Fatalf("<local> must not bypass public IPv6 literal addresses")
	}
	if !isBypassedByWindowsProxyOverride(mustURL("http://[::1]:4401/"), "<local>") {
		t.Fatalf("<local> must still bypass IPv6 loopback [::1]")
	}
	if !isBypassedByWindowsProxyOverride(mustURL("http://intranet/"), "<local>") {
		t.Fatalf("<local> must still bypass dotless hostnames")
	}
	if !isBypassedByWindowsProxyOverride(mustURL("http://127.0.0.1:4401/"), "<local>") {
		t.Fatalf("<local> must still bypass IPv4 loopback")
	}
}

func TestWithProbeProxyEnvDirectAndExplicitIsolation(t *testing.T) {
	orig := map[string]string{
		"HTTPS_PROXY": "http://127.0.0.1:9999",
		"NO_PROXY":    "example.com",
		"CUSTOM_KEY":  "keep",
	}

	directEnv := WithProbeProxyEnv(orig, "direct")
	if got := ResolveEffectiveProxy("https://daily-cloudcode-pa.googleapis.com/", directEnv); got != "" {
		t.Fatalf("expected direct probe env to suppress proxy, got %q", got)
	}
	if directEnv["CUSTOM_KEY"] != "keep" {
		t.Fatalf("expected unrelated env key preserved")
	}
	if orig["HTTPS_PROXY"] != "http://127.0.0.1:9999" {
		t.Fatalf("WithProbeProxyEnv must not mutate caller map")
	}

	expEnv := WithProbeProxyEnv(orig, "socks5h://127.0.0.1:7891")
	if got := ResolveEffectiveProxy("https://daily-cloudcode-pa.googleapis.com/", expEnv); got != "socks5h://127.0.0.1:7891" {
		t.Fatalf("expected explicit probe proxy socks5h://127.0.0.1:7891, got %q", got)
	}
	if orig["HTTPS_PROXY"] != "http://127.0.0.1:9999" {
		t.Fatalf("WithProbeProxyEnv mutated caller map on explicit proxy")
	}
}

func TestWaitUntilStableWarmFastEscalationAndStrictMode(t *testing.T) {
	var hits atomic.Int32
	var failFirst atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if failFirst.Load() && n == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNotFound) // <500 counts as reachable
	}))
	defer srv.Close()

	baseCfg := config.NetworkProbeConfig{
		Enabled:              true,
		URL:                  srv.URL,
		Method:               "HEAD",
		Proxy:                "direct",
		TimeoutSecs:          2.0,
		ConsecutiveSuccesses: 4,
		SuccessIntervalSecs:  0.01,
		FailIntervalSecs:     0.01,
		MaxWaitSecs:          5.0,
		OnTimeout:            "abort",
	}

	// 1. Warm manual start with healthy network -> passes in 1 attempt (warm_fast).
	hits.Store(0)
	failFirst.Store(false)
	p1 := NewProber(baseCfg)
	if !p1.WaitUntilStableWithMode(context.Background(), map[string]string{"HTTPS_PROXY": "http://127.0.0.1:1"}, true, nil) {
		t.Fatal("expected warm_fast probe to succeed on healthy server")
	}
	s1 := p1.Snapshot()
	if s1.Mode != "warm_fast" || s1.Required != 1 || s1.Attempts != 1 || s1.EffectiveProxy != "direct" {
		t.Fatalf("unexpected warm_fast snapshot: %+v", s1)
	}

	// 2. Warm manual start where 1st probe fails -> auto-escalates to escalated_strict (4 consecutive successes).
	hits.Store(0)
	failFirst.Store(true)
	p2 := NewProber(baseCfg)
	if !p2.WaitUntilStableWithMode(context.Background(), nil, true, nil) {
		t.Fatal("expected escalated_strict probe to succeed after initial transient failure")
	}
	s2 := p2.Snapshot()
	if s2.Mode != "escalated_strict" || s2.Required != 4 || s2.Streak != 4 || s2.Attempts != 5 {
		t.Fatalf("unexpected escalated_strict snapshot: %+v", s2)
	}

	// 3. OS autostart / strict mode (warmFast=false) -> enforces full 4 consecutive successes immediately.
	hits.Store(0)
	failFirst.Store(false)
	p3 := NewProber(baseCfg)
	if !p3.WaitUntilStableWithMode(context.Background(), nil, false, nil) {
		t.Fatal("expected strict probe to succeed")
	}
	s3 := p3.Snapshot()
	if s3.Mode != "strict" || s3.Required != 4 || s3.Attempts != 4 {
		t.Fatalf("unexpected strict snapshot: %+v", s3)
	}

	// 4. Verify EffectiveProxy structurally redacts proxy credentials in status snapshot.
	credCfg := baseCfg
	credCfg.Proxy = "http://alice:proxy_fixture_pw@127.0.0.1:1"
	credCfg.MaxWaitSecs = 0.05
	p4 := NewProber(credCfg)
	_ = p4.WaitUntilStableWithMode(context.Background(), nil, true, nil)
	s4 := p4.Snapshot()
	if strings.Contains(s4.EffectiveProxy, "proxy_fixture_pw") {
		t.Fatalf("EffectiveProxy leaked proxy credentials: %q", s4.EffectiveProxy)
	}
}
