package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	xproxy "golang.org/x/net/proxy"

	"github.com/hughcube/agy-hub/internal/config"
)

// DefaultExternalUA is a neutral browser User-Agent for outbound probes & asset proxy fetches.
const DefaultExternalUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// Status represents a thread-safe snapshot of the network stability prober.
type Status struct {
	Enabled        bool     `json:"enabled"`
	State          string   `json:"state"`
	Mode           string   `json:"mode,omitempty"`
	URL            string   `json:"url"`
	Method         string   `json:"method"`
	Streak         int      `json:"streak"`
	Required       int      `json:"required"`
	Attempts       int      `json:"attempts"`
	LastStatus     *int     `json:"last_status"`
	LastLatencyMs  *float64 `json:"last_latency_ms"`
	LastError      string   `json:"last_error"`
	LastCheckedAt  *float64 `json:"last_checked_at"`
	StartedAt      *float64 `json:"started_at,omitempty"`
	ReadyAt        *float64 `json:"ready_at"`
	ElapsedSecs    float64  `json:"elapsed_secs,omitempty"`
	EffectiveProxy string   `json:"effective_proxy,omitempty"`
}

func lowerEnvPreferLower(env map[string]string) map[string]string {
	out := make(map[string]string, len(env))
	for k, v := range env {
		lk := strings.ToLower(k)
		if k != lk {
			out[lk] = v
		}
	}
	for k, v := range env {
		if k == strings.ToLower(k) {
			out[k] = v
		}
	}
	return out
}

func normalizeProxyScheme(raw, defaultScheme string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.Contains(s, "://") {
		return s
	}
	return defaultScheme + "://" + s
}

func isSOCKSProxy(u string) bool {
	low := strings.ToLower(strings.TrimSpace(u))
	return strings.HasPrefix(low, "socks://") ||
		strings.HasPrefix(low, "socks4://") ||
		strings.HasPrefix(low, "socks4a://") ||
		strings.HasPrefix(low, "socks5://") ||
		strings.HasPrefix(low, "socks5h://")
}

// IsBypassedByNoProxy evaluates NO_PROXY / no_proxy (CIDR, IP, port, wildcard, suffix).
func IsBypassedByNoProxy(rawURL string, env map[string]string) bool {
	if len(env) == 0 {
		return false
	}
	lowered := lowerEnvPreferLower(env)
	noProxy := strings.TrimSpace(lowered["no_proxy"])
	if noProxy == "" {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	urlPort := 443
	if scheme == "http" {
		urlPort = 80
	}
	if p := u.Port(); p != "" {
		if pn, err := strconv.Atoi(p); err == nil {
			urlPort = pn
		}
	}
	hostIP := net.ParseIP(host)

	for _, entry := range strings.Split(noProxy, ",") {
		tok := strings.ToLower(strings.TrimSpace(entry))
		if tok == "" {
			continue
		}
		if tok == "*" {
			return true
		}
		entryPort := -1
		if strings.HasPrefix(tok, "[") {
			if idx := strings.IndexByte(tok, ']'); idx != -1 {
				rest := tok[idx+1:]
				tok = tok[1:idx]
				if strings.HasPrefix(rest, ":") {
					if pn, err := strconv.Atoi(rest[1:]); err == nil {
						entryPort = pn
					}
				}
			}
		} else if !strings.Contains(tok, "/") && strings.Count(tok, ":") == 1 {
			parts := strings.SplitN(tok, ":", 2)
			if pn, err := strconv.Atoi(parts[1]); err == nil {
				tok = parts[0]
				entryPort = pn
			}
		}
		if entryPort != -1 && entryPort != urlPort {
			continue
		}
		if strings.Contains(tok, "/") && hostIP != nil {
			if _, ipNet, err := net.ParseCIDR(tok); err == nil && ipNet.Contains(hostIP) {
				return true
			}
			continue
		}
		if hostIP != nil {
			if ip := net.ParseIP(tok); ip != nil && ip.Equal(hostIP) {
				return true
			}
			continue
		}
		if strings.HasPrefix(tok, "*.") {
			tok = tok[1:]
		}
		if tok == "" || tok == "." {
			continue
		}
		if strings.HasPrefix(tok, ".") {
			if host == tok[1:] || strings.HasSuffix(host, tok) {
				return true
			}
		} else if host == tok || strings.HasSuffix(host, "."+tok) {
			return true
		}
	}
	return false
}

var explicitProxyEnvKeys = []string{
	"http_proxy",
	"https_proxy",
	"all_proxy",
	"socks_proxy",
	"socks5h_proxy",
	"socks5_proxy",
	"socks4a_proxy",
	"socks4_proxy",
}

func hasExplicitProxyEnv(lowered map[string]string) bool {
	for _, k := range explicitProxyEnvKeys {
		if _, present := lowered[k]; present {
			return true
		}
	}
	return false
}

// ResolveEffectiveProxy determines the effective proxy URL for targetURL given env.
// If any explicit proxy env key is set (even to ""), env rules are strictly obeyed
// without falling back to the OS system proxy.
func ResolveEffectiveProxy(targetURL string, env map[string]string) string {
	if IsBypassedByNoProxy(targetURL, env) {
		return ""
	}
	var lowered map[string]string
	if env != nil {
		lowered = lowerEnvPreferLower(env)
		u, err := url.Parse(targetURL)
		if err != nil {
			return ""
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme == "" {
			scheme = "https"
		}
		schemeKey := scheme + "_proxy"
		if val, present := lowered[schemeKey]; present {
			trimmed := strings.TrimSpace(val)
			if trimmed == "" {
				return ""
			}
			return normalizeProxyScheme(trimmed, "http")
		}
		if val, present := lowered["all_proxy"]; present {
			ap := strings.TrimSpace(val)
			if ap == "" {
				return ""
			}
			return normalizeProxyScheme(ap, "http")
		}
		for _, sk := range []string{"socks_proxy", "socks5h_proxy", "socks5_proxy", "socks4a_proxy", "socks4_proxy"} {
			if sv := strings.TrimSpace(lowered[sk]); sv != "" {
				def := "socks5h"
				if strings.HasPrefix(sk, "socks4") {
					def = "socks4a"
				}
				return normalizeProxyScheme(sv, def)
			}
		}
		if hasExplicitProxyEnv(lowered) {
			return ""
		}
	}
	return resolveSystemProxy(targetURL)
}

// BuildExternalHTTPClient creates an HTTP client strictly respecting env/system proxies
// (HTTP, HTTPS, SOCKS4, SOCKS4A, SOCKS5, SOCKS5H) with configurable redirect handling.
func BuildExternalHTTPClient(targetURL string, env map[string]string, timeout time.Duration, allowRedirects bool) (*http.Client, string, error) {
	effProxy := ResolveEffectiveProxy(targetURL, env)
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     false,
	}

	if effProxy != "" {
		pu, err := url.Parse(effProxy)
		if err != nil {
			return nil, effProxy, fmt.Errorf("invalid proxy URL %s: %s", config.RedactSecrets(effProxy), config.RedactSecrets(err.Error()))
		}
		if isSOCKSProxy(effProxy) {
			schemeLow := strings.ToLower(pu.Scheme)
			if schemeLow == "socks4" || schemeLow == "socks4a" {
				proxyHost := pu.Hostname()
				if proxyHost == "" {
					return nil, effProxy, fmt.Errorf("invalid SOCKS4 proxy URL %s: missing host", config.RedactSecrets(effProxy))
				}
				proxyPort := pu.Port()
				if proxyPort == "" {
					proxyPort = "1080"
				}
				var userID string
				if pu.User != nil {
					userID = pu.User.Username()
				}
				sd := &socks4Dialer{
					proxyAddr: net.JoinHostPort(proxyHost, proxyPort),
					userID:    userID,
					socks4a:   schemeLow == "socks4a",
					forward:   dialer,
				}
				tr.DialContext = sd.DialContext
			} else {
				// Normalize socks5h:// or socks:// to socks5:// for golang.org/x/net/proxy (which sends hostname to proxy).
				puCopy := *pu
				if schemeLow == "socks" || schemeLow == "socks5h" {
					puCopy.Scheme = "socks5"
				}
				if puCopy.Port() == "" && puCopy.Hostname() != "" {
					puCopy.Host = net.JoinHostPort(puCopy.Hostname(), "1080")
				}
				d, err := xproxy.FromURL(&puCopy, dialer)
				if err != nil {
					return nil, effProxy, fmt.Errorf("failed to build SOCKS dialer: %w", err)
				}
				tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					if cd, ok := d.(xproxy.ContextDialer); ok {
						return cd.DialContext(ctx, network, addr)
					}
					type res struct {
						c   net.Conn
						err error
					}
					ch := make(chan res)
					go func() {
						c, err := d.Dial(network, addr)
						select {
						case ch <- res{c, err}:
						case <-ctx.Done():
							if c != nil {
								_ = c.Close()
							}
						}
					}()
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case r := <-ch:
						return r.c, r.err
					}
				}
			}
		} else {
			tr.Proxy = http.ProxyURL(pu)
		}
	} else {
		// Explicitly disable reading process os.Environ proxies when env is provided.
		tr.Proxy = nil
	}

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
	if !allowRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return client, effProxy, nil
}

// Once performs a single interruptible HTTPS/HTTP probe.
func Once(ctx context.Context, targetURL, method string, timeout time.Duration, env map[string]string) (ok bool, statusCode int, latencyMs float64, errMsg string) {
	t0 := time.Now()
	if ctx.Err() != nil {
		return false, 0, 0, "Stopped"
	}
	client, _, err := BuildExternalHTTPClient(targetURL, env, timeout, false)
	if err != nil {
		return false, 0, float64(time.Since(t0).Milliseconds()), config.RedactSecrets(err.Error())
	}
	defer client.CloseIdleConnections()

	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(pctx, strings.ToUpper(method), targetURL, nil)
	if err != nil {
		return false, 0, float64(time.Since(t0).Milliseconds()), config.RedactSecrets(err.Error())
	}
	req.Header.Set("User-Agent", DefaultExternalUA)
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Connection", "close")

	resp, err := client.Do(req)
	lat := float64(time.Since(t0).Microseconds()) / 1000.0
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return false, 0, lat, "Stopped"
		}
		return false, 0, lat, config.RedactSecrets(err.Error())
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	// Any HTTP status < 500 (except 407 Proxy Auth Required) proves DNS + TCP + TLS + HTTP roundtrip succeeded.
	if resp.StatusCode >= 100 && resp.StatusCode < 500 && resp.StatusCode != 407 {
		return true, resp.StatusCode, lat, ""
	}
	return false, resp.StatusCode, lat, fmt.Sprintf("HTTP %d", resp.StatusCode)
}

// Prober manages consecutive stability gating before starting `agy --hub`.
type Prober struct {
	cfg    config.NetworkProbeConfig
	mu     sync.Mutex
	status Status
}

func NewProber(cfg config.NetworkProbeConfig) *Prober {
	state := "disabled"
	if cfg.Enabled {
		state = "idle"
	}
	return &Prober{
		cfg: cfg,
		status: Status{
			Enabled:  cfg.Enabled,
			State:    state,
			URL:      config.RedactSecrets(cfg.URL),
			Method:   cfg.Method,
			Required: cfg.ConsecutiveSuccesses,
		},
	}
}

func (p *Prober) Snapshot() Status {
	p.mu.Lock()
	defer p.mu.Unlock()
	cp := p.status
	return cp
}

// MarkSkipped records that pre-flight stability probing was explicitly bypassed by the operator.
func (p *Prober) MarkSkipped() Status {
	now := float64(time.Now().UnixNano()) / 1e9
	p.mu.Lock()
	p.status.State = "skipped"
	p.status.ReadyAt = &now
	p.status.LastError = ""
	if p.status.StartedAt != nil && *p.status.StartedAt > 0 {
		if el := now - *p.status.StartedAt; el >= 0 {
			p.status.ElapsedSecs = el
		}
	}
	snap := p.status
	p.mu.Unlock()
	return snap
}

// WithProbeProxyEnv returns an isolated env map applying an explicit network_probe.proxy override
// ("direct" or proxy URL) without mutating the caller's map or leaking proxy vars into `agy --hub`.
func WithProbeProxyEnv(env map[string]string, probeProxy string) map[string]string {
	trimmed := strings.TrimSpace(probeProxy)
	if trimmed == "" {
		return env
	}
	out := make(map[string]string, len(env)+3)
	for k, v := range env {
		lk := strings.ToLower(k)
		if lk == "no_proxy" {
			continue
		}
		skip := false
		for _, pk := range explicitProxyEnvKeys {
			if lk == pk {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		out[k] = v
	}
	if strings.EqualFold(trimmed, "direct") {
		// Setting explicit empty proxy keys suppresses OS system proxy fallback in ResolveEffectiveProxy.
		out["http_proxy"] = ""
		out["https_proxy"] = ""
		out["all_proxy"] = ""
		return out
	}
	out["http_proxy"] = trimmed
	out["https_proxy"] = trimmed
	out["all_proxy"] = trimmed
	return out
}

// WaitUntilStable blocks until consecutive_successes are achieved, timeout expires, or ctx is canceled.
func (p *Prober) WaitUntilStable(ctx context.Context, env map[string]string, onUpdate func(Status)) bool {
	return p.WaitUntilStableWithMode(ctx, env, false, onUpdate)
}

// WaitUntilStableWithMode runs the pre-flight stability probe. When warmFast is true (manual start/restart/upgrade),
// a single immediate success passes in ~1s; on the first failure it automatically escalates to full
// consecutive_successes strict gating so unstable networks or restarting proxies are safely absorbed.
func (p *Prober) WaitUntilStableWithMode(ctx context.Context, env map[string]string, warmFast bool, onUpdate func(Status)) bool {
	if !p.cfg.Enabled {
		p.mu.Lock()
		p.status.State = "disabled"
		p.status.Mode = ""
		snap := p.status
		p.mu.Unlock()
		if onUpdate != nil {
			onUpdate(snap)
		}
		return true
	}

	effEnv := WithProbeProxyEnv(env, p.cfg.Proxy)
	displayProxy := func() string {
		if strings.EqualFold(strings.TrimSpace(p.cfg.Proxy), "direct") {
			return "direct"
		}
		return config.RedactProxyURL(ResolveEffectiveProxy(p.cfg.URL, effEnv))
	}

	startWall := float64(time.Now().UnixNano()) / 1e9
	startMono := time.Now()
	strictReq := p.cfg.ConsecutiveSuccesses
	if strictReq < 1 {
		strictReq = 1
	}
	reqStreak := strictReq
	mode := "strict"
	if warmFast && strictReq > 1 {
		reqStreak = 1
		mode = "warm_fast"
	}

	effProxy := displayProxy()
	p.mu.Lock()
	p.status.Enabled = p.cfg.Enabled
	p.status.URL = config.RedactSecrets(p.cfg.URL)
	p.status.Method = p.cfg.Method
	p.status.Mode = mode
	p.status.Required = reqStreak
	p.status.State = "probing"
	p.status.Attempts = 0
	p.status.Streak = 0
	p.status.LastStatus = nil
	p.status.LastLatencyMs = nil
	p.status.LastCheckedAt = nil
	p.status.ReadyAt = nil
	p.status.StartedAt = &startWall
	p.status.ElapsedSecs = 0
	p.status.LastError = ""
	p.status.EffectiveProxy = effProxy
	snap := p.status
	p.mu.Unlock()
	if onUpdate != nil {
		onUpdate(snap)
	}

	markStopped := func() {
		p.mu.Lock()
		p.status.State = "stopped"
		p.status.ElapsedSecs = time.Since(startMono).Seconds()
		s := p.status
		p.mu.Unlock()
		if onUpdate != nil {
			onUpdate(s)
		}
	}

	var deadline time.Time
	waitCtx := ctx
	var waitCancel context.CancelFunc
	if p.cfg.MaxWaitSecs > 0 {
		deadline = startMono.Add(time.Duration(p.cfg.MaxWaitSecs * float64(time.Second)))
		waitCtx, waitCancel = context.WithDeadline(ctx, deadline)
		defer waitCancel()
	}
	timeout := time.Duration(p.cfg.TimeoutSecs * float64(time.Second))
	succInt := time.Duration(p.cfg.SuccessIntervalSecs * float64(time.Second))
	failInt := time.Duration(p.cfg.FailIntervalSecs * float64(time.Second))

	consecutiveFails := 0
	lastLoggedErr := ""

	for {
		if ctx.Err() != nil {
			markStopped()
			return false
		}
		if !deadline.IsZero() && (time.Now().After(deadline) || waitCtx.Err() != nil) {
			p.mu.Lock()
			p.status.State = "timeout"
			p.status.ElapsedSecs = time.Since(startMono).Seconds()
			if p.status.LastError != "" {
				p.status.LastError = fmt.Sprintf("exceeded max_wait_secs (%.1fs): %s", p.cfg.MaxWaitSecs, p.status.LastError)
			} else {
				p.status.LastError = fmt.Sprintf("exceeded max_wait_secs (%.1fs)", p.cfg.MaxWaitSecs)
			}
			snap = p.status
			p.mu.Unlock()
			if onUpdate != nil {
				onUpdate(snap)
			}
			slog.Warn("network stability probe timed out", "url", config.RedactSecrets(p.cfg.URL), "mode", mode, "on_timeout", p.cfg.OnTimeout)
			return p.cfg.OnTimeout == "proceed"
		}

		ok, code, lat, errMsg := Once(waitCtx, p.cfg.URL, p.cfg.Method, timeout, effEnv)
		if ctx.Err() != nil {
			markStopped()
			return false
		}
		now := float64(time.Now().UnixNano()) / 1e9
		curProxy := displayProxy()

		escalated := false
		if !ok && mode == "warm_fast" {
			mode = "escalated_strict"
			reqStreak = strictReq
			escalated = true
		}

		p.mu.Lock()
		p.status.Attempts++
		p.status.LastCheckedAt = &now
		p.status.LastLatencyMs = &lat
		p.status.ElapsedSecs = time.Since(startMono).Seconds()
		p.status.EffectiveProxy = curProxy
		p.status.Mode = mode
		p.status.Required = reqStreak
		if code > 0 {
			c := code
			p.status.LastStatus = &c
		} else {
			p.status.LastStatus = nil
		}
		prevStreak := p.status.Streak
		if ok {
			p.status.Streak++
			p.status.LastError = ""
		} else {
			p.status.Streak = 0
			p.status.LastError = errMsg
		}
		streak := p.status.Streak
		if streak >= reqStreak {
			p.status.State = "ready"
			p.status.ReadyAt = &now
		}
		snap = p.status
		p.mu.Unlock()

		if escalated {
			slog.Info("warm fast probe failed; escalating to strict stability mode", "required", reqStreak, "error", errMsg)
		}

		if onUpdate != nil {
			onUpdate(snap)
		}

		if ok {
			consecutiveFails = 0
			lastLoggedErr = ""
			slog.Info("network probe ok", "mode", mode, "streak", fmt.Sprintf("%d/%d", streak, reqStreak), "status", code, "latency_ms", fmt.Sprintf("%.0f", lat))
			if streak >= reqStreak {
				return true
			}
			if !sleepCtx(waitCtx, succInt) {
				if ctx.Err() != nil {
					markStopped()
					return false
				}
				continue
			}
		} else {
			consecutiveFails++
			if !deadline.IsZero() && (time.Now().After(deadline) || waitCtx.Err() != nil) {
				continue
			}
			waitDur := failInt
			if waitDur <= 0 {
				// Prevent tight CPU busy-loop when fail_interval_secs is 0.
				waitDur = 500 * time.Millisecond
			}
			if prevStreak > 0 || consecutiveFails == 1 || errMsg != lastLoggedErr || consecutiveFails%5 == 0 {
				slog.Warn("network probe failed", "mode", mode, "error", errMsg, "consecutive_fails", consecutiveFails, "retry_in", waitDur.String())
				lastLoggedErr = errMsg
			} else {
				slog.Debug("network probe failed", "mode", mode, "error", errMsg, "consecutive_fails", consecutiveFails, "retry_in", waitDur.String())
			}
			if !sleepCtx(waitCtx, waitDur) {
				if ctx.Err() != nil {
					markStopped()
					return false
				}
				continue
			}
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
