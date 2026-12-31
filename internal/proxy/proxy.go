package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hughcube/agy-hub/internal/assets"
	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/fsguard"
	"github.com/hughcube/agy-hub/internal/probe"
)

var (
	blockedTelemetrySuffixes = []string{
		"/RecordError",
		"/RecordObservabilityData",
		"/RecordAnalyticsEvent",
		"/RecordAnalytics",
		"/LogClientError",
	}

	strippedUpstreamReqHeaders = map[string]bool{
		"host":                true,
		"origin":              true,
		"referer":             true,
		"cookie":              true,
		"accept-language":     true,
		"x-forwarded-for":     true,
		"x-forwarded-host":    true,
		"x-forwarded-proto":   true,
		"x-forwarded-port":    true,
		"x-forwarded-server":  true,
		"x-real-ip":           true,
		"x-client-ip":         true,
		"forwarded":           true,
		"via":                 true,
		"cf-connecting-ip":    true,
		"true-client-ip":      true,
		"fastly-client-ip":    true,
		"proxy-authenticate":  true,
		"proxy-authorization": true,
		"proxy-connection":    true,
		"connection":          true,
		"keep-alive":          true,
		"te":                  true,
		"trailers":            true,
		"upgrade":                true,
		"expect":                 true,
		"x-agy-req-encoding":     true,
		"x-http-method-override": true,
		"x-method-override":      true,
	}

	strippedRespHeaders = map[string]bool{
		"report-to":                           true,
		"reporting-endpoints":                 true,
		"nel":                                 true,
		"content-security-policy-report-only": true,
		"set-cookie":                          true,
		"connection":                          true,
		"keep-alive":                          true,
		"proxy-authenticate":                  true,
		"proxy-authorization":                 true,
		"proxy-connection":                    true,
		"te":                                  true,
		"trailers":                            true,
		"transfer-encoding":                   true,
		"upgrade":                             true,
	}

	safeAssetNameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	safeSyncCIDRe   = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// Hooks wires ProxyServer to HubSupervisor, SummarySyncSupervisor, and TakeoverCoordinator.
type Hooks struct {
	ReadinessProvider  func() (string, probe.Status)
	SkipNetworkProbe   func() (bool, string)
	HubVersionProvider func() string
	SyncStatusProvider func(cid string) map[string]any
	HubRefreshHandler  func(ctx context.Context, force, reloadAnyway, confirmRestart bool) (int, map[string]any)
	TakeoverInspect    func(ctx context.Context, cid string) (int, map[string]any)
	TakeoverExecute    func(ctx context.Context, cid, confirmToken string, allowCancelRunning, forceHubRestart bool) (int, map[string]any)
	PushStatus         func(endpoint string) (int, map[string]any)
	PushSubscribe      func(endpoint, p256dh, auth, userAgent string) (int, map[string]any)
	PushUnsubscribe    func(endpoint string) (int, map[string]any)
	PushTest           func(ctx context.Context) (int, map[string]any)
	PushPresence       func(cid string, visible bool)
	ExternalEnvFn      func() map[string]string
	OnHTMLRequest      func()
}

type projectsCache struct {
	mu        sync.Mutex
	refreshMu sync.Mutex
	expires   time.Time
	raw       []byte
	gz        []byte
}

// Server is the local high-performance transparent reverse proxy in front of `agy --hub`.
type Server struct {
	cfg           *config.Config
	paths         *config.ResolvedPaths
	auth          *AuthStore
	hooks         Hooks
	allowedHosts  map[string]bool
	publicScheme  string
	guardCache    *assets.PrivacyGuardCache
	extProxy      *ExternalAssetProxy
	jsCache       *UpstreamStaticCache
	staticCache   *UpstreamStaticCache
	jsSF          sfGroup
	staticSF      sfGroup
	faviconRaw    []byte
	faviconGZ     []byte
	manifestRaw   []byte
	manifestGZ    []byte
	projects      projectsCache
	upstreamTr    *http.Transport
	upstreamCli   *http.Client

	probeMu        sync.Mutex
	probeCacheAt   time.Time
	probeCacheOK   bool
	probeTimeMu    sync.Mutex
	probeStartedAt time.Time
	prefetchOnce   sync.Once
	warnedMainJS   sync.Map

	httpSrv       *http.Server
	ln            net.Listener
	stopCtx       context.Context
	stopCancel    context.CancelFunc
	wsMu          sync.Mutex
	wsStopped     bool
	wsSlots       int
	activeWS      map[net.Conn]struct{}
	prefetchWG    sync.WaitGroup
	reqGzipSem    chan struct{}
	mainJSSem     chan struct{}
	respGzipSem   chan struct{}
}

const (
	maxActiveWSConns    = 128 // max concurrent bidirectional WebSocket sessions
	maxInflightReqGzip  = 8
	maxInflightMainJS   = 4
	maxInflightRespGzip = 8
)

func NewServer(cfg *config.Config, paths *config.ResolvedPaths, auth *AuthStore, hooks Hooks) *Server {
	pubScheme := ""
	if cfg.PublicURL != "" {
		if u, err := url.Parse(cfg.PublicURL); err == nil {
			pubScheme = strings.ToLower(u.Scheme)
		}
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy: nil, // Strict loopback, never send local hub traffic through system proxy
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dialer.DialContext(ctx, network, addr)
			if err == nil {
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.SetNoDelay(true)
				}
			}
			return c, err
		},
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       60 * time.Second,
		ResponseHeaderTimeout: 3600 * time.Second,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
	}

	assetsCacheDir := ""
	guardOverride := ""
	if paths != nil {
		assetsCacheDir = paths.AssetsCacheDir
		guardOverride = paths.PrivacyGuardFile
	}

	favRaw, _ := assets.FaviconSVG()
	manRaw, _ := assets.ManifestJSON()

	stopCtx, stopCancel := context.WithCancel(context.Background())
	s := &Server{
		cfg:          cfg,
		paths:        paths,
		auth:         auth,
		hooks:        hooks,
		allowedHosts: cfg.AllowedHostnames(),
		publicScheme: pubScheme,
		guardCache:   assets.NewPrivacyGuardCache(AllowedExternalHosts, BlockedExternalHosts, guardOverride),
		extProxy:     NewExternalAssetProxy(assetsCacheDir, hooks.ExternalEnvFn),
		jsCache:      NewUpstreamStaticCache(4, 64*1024*1024, assetsCacheDir),
		staticCache:  NewUpstreamStaticCache(32, 16*1024*1024, ""),
		faviconRaw:   favRaw,
		faviconGZ:    assets.GzipBest(favRaw),
		manifestRaw:  manRaw,
		manifestGZ:   assets.GzipBest(manRaw),
		upstreamTr:   tr,
		upstreamCli: &http.Client{
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		stopCtx:    stopCtx,
		stopCancel: stopCancel,
		activeWS:   make(map[net.Conn]struct{}),
		reqGzipSem:  make(chan struct{}, maxInflightReqGzip),
		mainJSSem:   make(chan struct{}, maxInflightMainJS),
		respGzipSem: make(chan struct{}, maxInflightRespGzip),
	}
	s.jsCache.SetMaxEntryBytes(48 * 1024 * 1024)
	s.staticCache.SetMaxEntryBytes(8 * 1024 * 1024)
	s.extProxy.SetBaseContext(stopCtx)
	return s
}

// drainBodyFor413 drains up to 64KB before sending 413 on non-Expect-100-continue requests
// so Windows TCP stacks do not emit RST and discard the 413 JSON response.
func drainBodyFor413(r *http.Request) {
	if r == nil || r.Body == nil {
		return
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Expect")), "100-continue") {
		return
	}
	_, _ = io.CopyN(io.Discard, r.Body, 64*1024)
}

func isCleanASCIIHeaderVal(v string) bool {
	if strings.TrimSpace(v) == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] >= 0x7F {
			return false
		}
	}
	return true
}

func (s *Server) acquireWSSlot() bool {
	s.wsMu.Lock()
	defer s.wsMu.Unlock()
	if s.wsStopped || s.wsSlots >= maxActiveWSConns {
		return false
	}
	s.wsSlots++
	return true
}

func (s *Server) releaseWSSlot() {
	s.wsMu.Lock()
	if s.wsSlots > 0 {
		s.wsSlots--
	}
	s.wsMu.Unlock()
}

func (s *Server) registerWSConn(c net.Conn) bool {
	if c == nil {
		return false
	}
	s.wsMu.Lock()
	if s.wsStopped {
		s.wsMu.Unlock()
		_ = c.Close()
		return false
	}
	if s.activeWS != nil {
		s.activeWS[c] = struct{}{}
	}
	s.wsMu.Unlock()
	return true
}

func (s *Server) unregisterWSConn(c net.Conn) {
	if c == nil {
		return
	}
	s.wsMu.Lock()
	delete(s.activeWS, c)
	s.wsMu.Unlock()
}

func (s *Server) closeAllWS() {
	s.wsMu.Lock()
	s.wsStopped = true
	conns := make([]net.Conn, 0, len(s.activeWS))
	for c := range s.activeWS {
		conns = append(conns, c)
	}
	s.activeWS = make(map[net.Conn]struct{})
	s.wsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// TriggerPrefetch asynchronously pre-warms localized external assets once.
func (s *Server) TriggerPrefetch() {
	s.prefetchOnce.Do(func() {
		s.wsMu.Lock()
		if s.wsStopped {
			s.wsMu.Unlock()
			return
		}
		s.prefetchWG.Add(1)
		s.wsMu.Unlock()
		go func() {
			defer s.prefetchWG.Done()
			for _, remote := range LocalizedExternalAssets {
				if s.stopCtx != nil && s.stopCtx.Err() != nil {
					return
				}
				u, err := url.Parse(remote)
				if err != nil || u.Hostname() == "" {
					continue
				}
				_, _ = s.extProxy.Fetch(strings.ToLower(u.Hostname()), remote)
			}
		}()
	})
}

type tcpNoDelayListener struct {
	*net.TCPListener
}

func (l tcpNoDelayListener) Accept() (net.Conn, error) {
	tc, err := l.AcceptTCP()
	if err != nil {
		return nil, err
	}
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(30 * time.Second)
	return tc, nil
}

func (s *Server) Start() error {
	addr := config.FormatHostPort(s.cfg.ProxyHost, s.cfg.ProxyPort)
	rawLn, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen proxy on %s: %w", addr, err)
	}
	if tl, ok := rawLn.(*net.TCPListener); ok {
		s.ln = tcpNoDelayListener{tl}
	} else {
		s.ln = rawLn
	}
	s.httpSrv = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		BaseContext: func(net.Listener) context.Context {
			return s.stopCtx
		},
	}
	go func() {
		if err := s.httpSrv.Serve(s.ln); err != nil && err != http.ErrServerClosed {
			slog.Warn("proxy server stopped with error", "error", err)
		}
	}()
	slog.Info("local reverse proxy listening", "addr", addr, "upstream", config.FormatHostPort(s.cfg.HubHost, s.cfg.HubPort))
	return nil
}

func (s *Server) Stop(ctx context.Context) {
	// Cancel BaseContext first so long-lived SSE upstream requests unblock immediately,
	// and close all hijacked WebSocket connections which http.Server.Shutdown does not track.
	if s.stopCancel != nil {
		s.stopCancel()
	}
	s.closeAllWS()
	if s.httpSrv != nil {
		if err := s.httpSrv.Shutdown(ctx); err != nil {
			_ = s.httpSrv.Close()
		}
	}
	if s.upstreamTr != nil {
		s.upstreamTr.CloseIdleConnections()
	}
	s.prefetchWG.Wait()
	if s.extProxy != nil {
		s.extProxy.Close()
	}
}

func (s *Server) invalidateHubProbeCache() {
	s.probeMu.Lock()
	s.probeCacheAt = time.Time{}
	s.probeCacheOK = false
	s.probeMu.Unlock()
}

func (s *Server) isHubPortUp() bool {
	s.probeMu.Lock()
	if !s.probeCacheAt.IsZero() && time.Since(s.probeCacheAt) < 300*time.Millisecond {
		ok := s.probeCacheOK
		s.probeMu.Unlock()
		return ok
	}
	s.probeMu.Unlock()

	addr := config.FormatHostPort(config.DialHost(s.cfg.HubHost), s.cfg.HubPort)
	c, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
	ok := err == nil
	if c != nil {
		_ = c.Close()
	}
	s.probeMu.Lock()
	s.probeCacheAt = time.Now()
	s.probeCacheOK = ok
	s.probeMu.Unlock()
	return ok
}

func isValidPortStr(p string) bool {
	if len(p) == 0 || len(p) > 5 {
		return false
	}
	n := 0
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
		n = n*10 + int(p[i]-'0')
	}
	return n >= 1 && n <= 65535
}

func splitHostPortSafe(hostport string) (host, port string) {
	h := strings.TrimSpace(hostport)
	if h == "" {
		return "", ""
	}
	if strings.HasPrefix(h, "[") {
		if idx := strings.IndexByte(h, ']'); idx != -1 {
			host = strings.ToLower(h[1:idx])
			rest := h[idx+1:]
			if rest == "" {
				return host, ""
			}
			if strings.HasPrefix(rest, ":") {
				p := rest[1:]
				if !isValidPortStr(p) {
					return "", ""
				}
				return host, p
			}
			return "", ""
		}
		return "", ""
	}
	if strings.Count(h, ":") == 1 {
		i := strings.IndexByte(h, ':')
		p := h[i+1:]
		if !isValidPortStr(p) {
			return "", ""
		}
		return strings.ToLower(h[:i]), p
	}
	if strings.ContainsAny(h, "; \t\r\n") {
		return "", ""
	}
	return strings.ToLower(h), ""
}

func (s *Server) isOriginAllowed(r *http.Request, reqHost, reqPort string, requireOrigin bool) bool {
	origins := r.Header.Values("Origin")
	if len(origins) > 1 {
		return false
	}
	if len(origins) == 0 || strings.TrimSpace(origins[0]) == "" {
		return !requireOrigin
	}
	orig := strings.TrimSpace(origins[0])
	if strings.EqualFold(orig, "null") {
		return false
	}
	u, err := url.Parse(orig)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	if u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(orig, "?#") || (u.Path != "" && u.Path != "/") {
		return false
	}
	oh := strings.ToLower(u.Hostname())
	op := u.Port()
	if oh == "" || oh != reqHost {
		return false
	}
	effPort := func(scheme, p string) string {
		if p != "" {
			return p
		}
		if scheme == "https" {
			return "443"
		}
		return "80"
	}
	if reqPort != "" {
		if op != reqPort && effPort(u.Scheme, op) != reqPort {
			return false
		}
	} else if op != "" {
		if (strings.EqualFold(u.Scheme, "http") && op != "80") || (strings.EqualFold(u.Scheme, "https") && op != "443") {
			return false
		}
	}
	// If public_url is configured and host matches public host, enforce scheme match too.
	if s.publicScheme != "" && s.cfg.PublicURL != "" {
		if pu, err := url.Parse(s.cfg.PublicURL); err == nil && strings.EqualFold(pu.Hostname(), reqHost) {
			if !strings.EqualFold(u.Scheme, s.publicScheme) {
				return false
			}
		}
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func writePlain(w http.ResponseWriter, status int, msg string) {
	b := []byte(msg)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func headerHasToken(vals []string, target string) bool {
	for _, v := range vals {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), target) {
				return true
			}
		}
	}
	return false
}

func hasWebSocketUpgradeIntent(r *http.Request) bool {
	return headerHasToken(r.Header.Values("Upgrade"), "websocket") &&
		headerHasToken(r.Header.Values("Connection"), "upgrade")
}

func isWebSocketRequest(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if !headerHasToken(r.Header.Values("Connection"), "upgrade") {
		return false
	}
	var upgradeTokens []string
	for _, v := range r.Header.Values("Upgrade") {
		for _, tok := range strings.Split(v, ",") {
			t := strings.ToLower(strings.TrimSpace(tok))
			if t != "" {
				upgradeTokens = append(upgradeTokens, t)
			}
		}
	}
	if len(upgradeTokens) == 0 {
		return false
	}
	for _, t := range upgradeTokens {
		if t != "websocket" {
			return false
		}
	}
	return strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) != "" &&
		strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != ""
}

func isBlockedTelemetryPath(p string) bool {
	for _, suf := range blockedTelemetrySuffixes {
		if strings.HasSuffix(p, suf) {
			return true
		}
	}
	return false
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		writePlain(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	if strings.HasPrefix(r.URL.Path, "//") || strings.HasPrefix(r.URL.Path, `/\`) || hasUnsafePathSegments(r.URL.Path) {
		writePlain(w, http.StatusBadRequest, "Invalid Request Path")
		return
	}
	if len(r.Header.Values("Origin")) > 1 {
		writePlain(w, http.StatusBadRequest, "Duplicate Origin Header")
		return
	}
	reqHost, reqPort := splitHostPortSafe(r.Host)
	if reqHost == "" || !s.allowedHosts[reqHost] {
		writePlain(w, http.StatusForbidden, "Forbidden Host")
		return
	}
	if r.URL.IsAbs() {
		urlHost := strings.ToLower(r.URL.Hostname())
		urlPort := r.URL.Port()
		if urlHost == "" || !strings.EqualFold(urlHost, reqHost) {
			writePlain(w, http.StatusForbidden, "Forbidden Host")
			return
		}
		if urlPort != "" && reqPort != "" {
			if urlPort != reqPort {
				writePlain(w, http.StatusForbidden, "Forbidden Host")
				return
			}
		} else if urlPort != reqPort {
			defPort := "80"
			if strings.EqualFold(r.URL.Scheme, "https") {
				defPort = "443"
			}
			effURLPort := urlPort
			if effURLPort == "" {
				effURLPort = defPort
			}
			if (reqPort != "" && effURLPort != reqPort) || (reqPort == "" && urlPort != "" && urlPort != defPort) {
				writePlain(w, http.StatusForbidden, "Forbidden Host")
				return
			}
		}
	}

	isWrite := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
	if hasWebSocketUpgradeIntent(r) {
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusMethodNotAllowed, "WebSocket Upgrade Requires GET")
			return
		}
		if !isWebSocketRequest(r) {
			writePlain(w, http.StatusBadRequest, "Malformed WebSocket upgrade headers")
			return
		}
		if len(r.TransferEncoding) > 0 || r.ContentLength > 0 {
			writePlain(w, http.StatusBadRequest, "WebSocket Upgrade Must Not Carry Body")
			return
		}
		if !s.isOriginAllowed(r, reqHost, reqPort, true) {
			writePlain(w, http.StatusForbidden, "Forbidden Origin")
			return
		}
		s.handleWebSocket(w, r)
		return
	}
	if isWrite {
		requireOrigin := r.URL.Path == "/__agy_health/refresh" ||
			r.URL.Path == "/__agy_probe/skip" ||
			r.URL.Path == "/__agy_hub/refresh" ||
			r.URL.Path == "/__agy_takeover/inspect" ||
			r.URL.Path == "/__agy_takeover/execute" ||
			r.URL.Path == "/__agy_push/status" ||
			r.URL.Path == "/__agy_push/subscribe" ||
			r.URL.Path == "/__agy_push/unsubscribe" ||
			r.URL.Path == "/__agy_push/test" ||
			r.URL.Path == "/__agy_push/presence"
		if !s.isOriginAllowed(r, reqHost, reqPort, requireOrigin) {
			writePlain(w, http.StatusForbidden, "Forbidden Origin")
			return
		}
	}

	p := r.URL.Path
	switch {
	case p == "/favicon.ico" || p == "/apple-touch-icon.png" || p == "/apple-touch-icon-precomposed.png":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writePlain(w, http.StatusMethodNotAllowed, "Method Not Allowed")
			return
		}
		b, _ := assets.AppleTouchPNG()
		s.serveStaticBytes(w, r, "image/png", "public, max-age=604800", b, nil, false)
		return
	case p == "/favicon.svg":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writePlain(w, http.StatusMethodNotAllowed, "Method Not Allowed")
			return
		}
		s.serveStaticBytes(w, r, "image/svg+xml", "public, max-age=604800", s.faviconRaw, s.faviconGZ, true)
		return
	case p == "/__agy_assets/noop" || strings.HasPrefix(p, "/__agy_assets/noop/"):
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.WriteHeader(http.StatusNoContent)
		return
	case p == "/__agy_assets/privacy_guard.js":
		s.handlePrivacyGuardJS(w, r)
		return
	case strings.HasPrefix(p, "/__agy_assets/"):
		s.handleBuiltinAsset(w, r)
		return
	case strings.HasPrefix(p, "/__agy_ext_raw/"):
		s.handleExtRaw(w, r)
		return
	case p == "/__agy_health":
		s.handleHealth(w, r, reqHost, reqPort, false)
		return
	case p == "/__agy_health/refresh":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writePlain(w, http.StatusMethodNotAllowed, "Method Not Allowed")
			return
		}
		if _, status, errCode := ReadBoundedBody(r, MaxBuiltinJSONBytes, MaxBuiltinJSONBytes); status != 0 {
			if status == http.StatusRequestEntityTooLarge {
				drainBodyFor413(r)
			}
			writeJSON(w, status, map[string]any{"error": errCode})
			return
		}
		s.handleHealth(w, r, reqHost, reqPort, true)
		return
	case p == "/__agy_probe/skip":
		s.handleProbeSkip(w, r)
		return
	case p == "/__agy_projects":
		s.handleProjects(w, r)
		return
	case p == "/__agy_sync_status":
		s.handleSyncStatus(w, r)
		return
	case p == "/__agy_hub/refresh":
		s.handleHubRefresh(w, r)
		return
	case p == "/__agy_takeover/inspect":
		s.handleTakeoverInspect(w, r)
		return
	case p == "/__agy_takeover/execute":
		s.handleTakeoverExecute(w, r)
		return
	case p == "/__agy_sw.js":
		s.handleServiceWorker(w, r)
		return
	case p == "/__agy_push/status":
		s.handlePushStatus(w, r)
		return
	case p == "/__agy_push/subscribe":
		s.handlePushSubscribe(w, r)
		return
	case p == "/__agy_push/unsubscribe":
		s.handlePushUnsubscribe(w, r)
		return
	case p == "/__agy_push/test":
		s.handlePushTest(w, r)
		return
	case p == "/__agy_push/presence":
		s.handlePushPresence(w, r)
		return
	case isBlockedTelemetryPath(p):
		s.handleBlockedTelemetryRPC(w, r)
		return
	}

	s.proxyToHub(w, r, reqHost, reqPort)
}

func (s *Server) serveStaticBytes(w http.ResponseWriter, r *http.Request, ct, cc string, raw, gz []byte, isSVG bool) {
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", cc)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if isSVG {
		w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	}
	payload := raw
	if len(gz) > 0 && ClientAcceptsGzip(r.Header.Get("Accept-Encoding")) {
		w.Header().Set("Content-Encoding", "gzip")
		appendVaryHeader(w.Header(), "Accept-Encoding")
		payload = gz
	} else if len(gz) > 0 || IsCompressibleContentType(ct) {
		appendVaryHeader(w.Header(), "Accept-Encoding")
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(payload)
	}
}

func (s *Server) handlePrivacyGuardJS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writePlain(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	raw, gz, sha12 := s.guardCache.Get()
	etag := fmt.Sprintf(`W/"%s"`, sha12)
	qs := r.URL.Query()
	cc := "no-store"
	if r.URL.RawQuery == "" {
		cc = "no-cache"
	} else if len(qs) == 1 && len(qs["v"]) == 1 && qs.Get("v") == sha12 {
		cc = "public, max-age=31536000, immutable"
	}

	w.Header().Set("ETag", etag)
	w.Header().Set("Vary", "Accept-Encoding")
	w.Header().Set("Cache-Control", cc)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")

	if inm := r.Header.Get("If-None-Match"); inm != "" {
		for _, tok := range strings.Split(inm, ",") {
			t := strings.TrimSpace(tok)
			if t == "*" || t == etag || t == `"`+sha12+`"` {
				// RFC 9112 §6.3: 304 Not Modified omits Content-Length and body.
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
	}

	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	payload := raw
	if len(gz) > 0 && ClientAcceptsGzip(r.Header.Get("Accept-Encoding")) {
		w.Header().Set("Content-Encoding", "gzip")
		payload = gz
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(payload)
	}
}

func (s *Server) handleBuiltinAsset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writePlain(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/__agy_assets/")
	if name == "" || strings.Contains(name, "..") || !safeAssetNameRe.MatchString(name) {
		writePlain(w, http.StatusNotFound, "Not Found")
		return
	}
	switch {
	case strings.HasPrefix(name, "empty.css"):
		s.serveStaticBytes(w, r, "text/css; charset=utf-8", "public, max-age=604800", []byte("/* localized */"), nil, false)
	case name == "noop.js":
		s.serveStaticBytes(w, r, "text/javascript; charset=utf-8", "no-store", []byte("/* blocked */"), nil, false)
	case name == "noop.html":
		s.serveStaticBytes(w, r, "text/html; charset=utf-8", "no-store", []byte("<!doctype html><title></title>"), nil, false)
	case name == "manifest.webmanifest":
		s.serveStaticBytes(w, r, "application/manifest+json; charset=utf-8", "public, max-age=604800", s.manifestRaw, s.manifestGZ, false)
	case name == "favicon.svg":
		s.serveStaticBytes(w, r, "image/svg+xml", "public, max-age=604800", s.faviconRaw, s.faviconGZ, true)
	case name == "apple-touch-icon.png":
		b, _ := assets.AppleTouchPNG()
		s.serveStaticBytes(w, r, "image/png", "public, max-age=604800", b, nil, false)
	case name == "antigravity-logo.png":
		b, _ := assets.LogoPNG()
		s.serveStaticBytes(w, r, "image/png", "public, max-age=604800", b, nil, false)
	default:
		if remote, ok := LocalizedExternalAssets[name]; ok {
			u, _ := url.Parse(remote)
			host := ""
			if u != nil {
				host = strings.ToLower(u.Hostname())
			}
			it, err := s.extProxy.FetchContext(r.Context(), host, remote)
			if err != nil {
				s.serveStaticBytes(w, r, "image/svg+xml", "no-store", []byte(assets.FallbackIconSVG), nil, true)
				return
			}
			s.serveStaticBytes(w, r, it.ct, "public, max-age=2592000, immutable", it.body, it.gz, it.ct == "image/svg+xml")
			return
		}
		writePlain(w, http.StatusNotFound, "Not Found")
	}
}

func (s *Server) handleExtRaw(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writePlain(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	host, remoteURL, isImage, ok := ParseExtRawTarget(r.URL.EscapedPath(), r.URL.RawQuery)
	if !ok {
		writePlain(w, http.StatusForbidden, "Forbidden External Target")
		return
	}
	it, err := s.extProxy.FetchContext(r.Context(), host, remoteURL)
	if err != nil {
		if errors.Is(err, ErrInvalidExtMIME) || errors.Is(err, ErrExtTooLarge) || errors.Is(err, ErrExtEmptyBody) {
			writePlain(w, http.StatusBadGateway, "Bad Gateway")
			return
		}
		if isImage {
			s.serveStaticBytes(w, r, "image/svg+xml", "no-store", []byte(assets.FallbackIconSVG), nil, true)
			return
		}
		writePlain(w, http.StatusBadGateway, "Bad Gateway")
		return
	}
	cc := "public, max-age=2592000, immutable"
	if strings.HasPrefix(host, "lh") {
		cc = "public, max-age=86400"
	}
	s.serveStaticBytes(w, r, it.ct, cc, it.body, it.gz, it.ct == "image/svg+xml")
}

func (s *Server) probeElapsedSecs(ps probe.Status) float64 {
	if ps.ElapsedSecs > 0 {
		return math.Round(ps.ElapsedSecs*10) / 10
	}
	if ps.StartedAt != nil && *ps.StartedAt > 0 {
		now := float64(time.Now().UnixNano()) / 1e9
		if elapsed := now - *ps.StartedAt; elapsed >= 0 {
			return math.Round(elapsed*10) / 10
		}
	}
	s.probeTimeMu.Lock()
	defer s.probeTimeMu.Unlock()
	if ps.State == "disabled" {
		s.probeStartedAt = time.Time{}
		return 0
	}
	if ps.State == "probing" || ps.State == "idle" || ps.State == "timeout" {
		if s.probeStartedAt.IsZero() {
			s.probeStartedAt = time.Now()
		}
		return math.Round(time.Since(s.probeStartedAt).Seconds()*10) / 10
	}
	if !s.probeStartedAt.IsZero() {
		return math.Round(time.Since(s.probeStartedAt).Seconds()*10) / 10
	}
	return 0
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request, reqHost, reqPort string, forcePostRefresh bool) {
	if !forcePostRefresh && r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writePlain(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	wantRefresh := forcePostRefresh
	if !wantRefresh && r.Method == http.MethodGet {
		rv := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("refresh")))
		if (rv == "1" || rv == "true") && s.isOriginAllowed(r, reqHost, reqPort, true) {
			wantRefresh = true
		}
	}

	hubState := "running"
	var ps probe.Status
	if s.hooks.ReadinessProvider != nil {
		hubState, ps = s.hooks.ReadinessProvider()
	}

	var hubUp bool
	if hubState == "soft_restarting" || hubState == "waiting_network" || hubState == "probe_timeout" {
		if hubState == "soft_restarting" {
			s.invalidateHubProbeCache()
		}
		hubUp = false
	} else {
		hubUp = s.isHubPortUp()
		// Re-check ReadinessProvider after TCP probe to prevent stale cache writes during transition.
		if s.hooks.ReadinessProvider != nil {
			curState, curPS := s.hooks.ReadinessProvider()
			if curState == "soft_restarting" || curState == "waiting_network" || curState == "probe_timeout" {
				if curState == "soft_restarting" {
					s.invalidateHubProbeCache()
				}
				hubUp = false
				hubState = curState
				ps = curPS
			}
		}
	}

	var sess string
	if hubUp {
		if wantRefresh {
			sess = s.auth.EnsureSessionTokenCtx(r.Context(), true, true)
		} else {
			sess = s.auth.GetSession()
			if sess == "" {
				sess = s.auth.EnsureSessionTokenCtx(r.Context(), false, true)
			}
		}
	}

	csrfHash := ""
	if sess != "" {
		sum := sha256.Sum256([]byte(sess))
		csrfHash = hex.EncodeToString(sum[:])[:8]
	}

	ok := hubUp && sess != ""
	effectiveState := hubState
	if ok {
		effectiveState = "running"
	} else if hubUp && sess == "" {
		effectiveState = "authenticating"
	}

	probeMap := map[string]any{}
	if !hubUp {
		probeMap = map[string]any{
			"state":          ps.State,
			"consecutive_ok": ps.Streak,
			"required_ok":    ps.Required,
			"elapsed_secs":   s.probeElapsedSecs(ps),
		}
		if ps.URL != "" {
			probeMap["url"] = config.RedactSecrets(ps.URL)
		}
		if ps.LastError != "" {
			probeMap["last_error"] = config.RedactSecrets(ps.LastError)
		}
	}
	status := http.StatusServiceUnavailable
	if ok {
		status = http.StatusOK
	}
	payload := map[string]any{
		"ok":            ok,
		"hub_state":     effectiveState,
		"session_ready": sess != "",
		"csrf_hash":     csrfHash,
		"probe":         probeMap,
	}
	b, _ := json.Marshal(payload)
	bodyOut, compressed := MaybeGzipResponseBody(b, "application/json; charset=utf-8", ClientAcceptsGzip(r.Header.Get("Accept-Encoding")))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	appendVaryHeader(w.Header(), "Accept-Encoding")
	if compressed {
		w.Header().Set("Content-Encoding", "gzip")
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(bodyOut)))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(bodyOut)
	}
}

func (s *Server) handleProjects(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writePlain(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	// Verify CSRF before any upstream work so unauthenticated callers cannot trigger /auth exchanges.
	if !s.auth.VerifyCSRF(r.Header.Get("X-Codeium-Csrf-Token")) {
		writePlain(w, http.StatusForbidden, "Forbidden")
		return
	}

	raw, gz := s.loadProjectsCached()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	appendVaryHeader(w.Header(), "Accept-Encoding")
	payload := raw
	if len(gz) > 0 && ClientAcceptsGzip(r.Header.Get("Accept-Encoding")) {
		w.Header().Set("Content-Encoding", "gzip")
		payload = gz
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(payload)
	}
}

var winDriveURIPathRe = regexp.MustCompile(`^/[A-Za-z]:`)

// folderURIToPath converts a file:// URI (including percent-encoded Windows drive letters
// such as file:///c%3A/Users/...) into a local display path while preserving POSIX paths.
func folderURIToPath(uri string) string {
	u, err := url.Parse(uri)
	if err != nil {
		return uri
	}
	raw := uri
	if strings.EqualFold(u.Scheme, "file") {
		raw = u.Path
		if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
			raw = "//" + u.Host + raw
		}
	}
	if winDriveURIPathRe.MatchString(raw) {
		return strings.ReplaceAll(raw[1:], "/", `\`)
	}
	return raw
}

// extractProjectURI extracts the primary folderUri from projectResources.resources
// (falling back to gitFolder.folderUri or top-level uri).
func extractProjectURI(raw map[string]any) string {
	if pr, ok := raw["projectResources"].(map[string]any); ok {
		if resources, ok := pr["resources"].([]any); ok {
			for _, item := range resources {
				res, ok := item.(map[string]any)
				if !ok {
					continue
				}
				if u, ok := res["folderUri"].(string); ok && strings.TrimSpace(u) != "" {
					return strings.TrimSpace(u)
				}
				if gf, ok := res["gitFolder"].(map[string]any); ok {
					if u, ok := gf["folderUri"].(string); ok && strings.TrimSpace(u) != "" {
						return strings.TrimSpace(u)
					}
				}
			}
		}
	}
	if u, ok := raw["uri"].(string); ok && strings.TrimSpace(u) != "" {
		return strings.TrimSpace(u)
	}
	return ""
}

func (s *Server) loadProjectsCached() ([]byte, []byte) {
	s.projects.mu.Lock()
	if s.projects.raw != nil && time.Now().Before(s.projects.expires) {
		raw, gz := s.projects.raw, s.projects.gz
		s.projects.mu.Unlock()
		return raw, gz
	}
	s.projects.mu.Unlock()

	s.projects.refreshMu.Lock()
	defer s.projects.refreshMu.Unlock()

	s.projects.mu.Lock()
	if s.projects.raw != nil && time.Now().Before(s.projects.expires) {
		raw, gz := s.projects.raw, s.projects.gz
		s.projects.mu.Unlock()
		return raw, gz
	}
	s.projects.mu.Unlock()

	projDir := ""
	if s.paths != nil && s.paths.ProjectsDir != "" {
		projDir = s.paths.ProjectsDir
	} else {
		home, _ := os.UserHomeDir()
		projDir = filepath.Join(home, ".gemini", "config", "projects")
	}
	out := map[string]map[string]string{}
	if entries, err := os.ReadDir(projDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			b, err := fsguard.ReadRegularFileNoFollow(filepath.Join(projDir, e.Name()), 1<<20)
			if err != nil {
				continue
			}
			var raw map[string]any
			if json.Unmarshal(b, &raw) != nil {
				continue
			}
			id := strings.TrimSuffix(e.Name(), ".json")
			if v, ok := raw["id"].(string); ok && strings.TrimSpace(v) != "" {
				id = strings.TrimSpace(v)
			}
			name, _ := raw["name"].(string)
			uri := extractProjectURI(raw)
			pth := ""
			if uri != "" {
				pth = folderURIToPath(uri)
			} else if v, ok := raw["path"].(string); ok {
				pth = v
			}
			if name == "" && pth != "" {
				clean := strings.TrimRight(strings.ReplaceAll(pth, `\`, "/"), "/")
				if idx := strings.LastIndex(clean, "/"); idx >= 0 && idx+1 < len(clean) {
					name = clean[idx+1:]
				} else {
					name = clean
				}
			}
			out[id] = map[string]string{"name": name, "path": pth, "uri": uri}
		}
	}
	rawBytes, _ := json.Marshal(out)
	var gzBytes []byte
	if len(rawBytes) >= GzipMinBytes {
		gzBytes = assets.GzipBest(rawBytes)
	}
	s.projects.mu.Lock()
	s.projects.raw = rawBytes
	s.projects.gz = gzBytes
	s.projects.expires = time.Now().Add(3 * time.Second)
	s.projects.mu.Unlock()
	return rawBytes, gzBytes
}

func (s *Server) handleSyncStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writePlain(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	// Strictly memory-only CSRF verification (zero IO, no auto-exchange).
	if !s.auth.VerifyCSRF(r.Header.Get("X-Codeium-Csrf-Token")) {
		writePlain(w, http.StatusForbidden, "Forbidden")
		return
	}
	cid := strings.TrimSpace(r.URL.Query().Get("cid"))
	if len(cid) > 128 || !safeSyncCIDRe.MatchString(cid) {
		cid = ""
	}
	res := map[string]any{
		"stale_count":             0,
		"current_stale_steps":     0,
		"other_stale_count":       0,
		"hub_busy_count":          0,
		"stale_cids":              map[string]int{},
		"locked_cids":             []string{},
		"current_locked":          false,
		"reloading":               false,
		"cooldown_remaining_secs": 0.0,
	}
	if s.hooks.SyncStatusProvider != nil {
		for k, v := range s.hooks.SyncStatusProvider(cid) {
			res[k] = v
		}
	}
	b, _ := json.Marshal(res)
	bodyOut, compressed := MaybeGzipResponseBody(b, "application/json; charset=utf-8", ClientAcceptsGzip(r.Header.Get("Accept-Encoding")))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	appendVaryHeader(w.Header(), "Accept-Encoding")
	if compressed {
		w.Header().Set("Content-Encoding", "gzip")
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(bodyOut)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(bodyOut)
	}
}

func (s *Server) checkFiveGateJSON(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePlain(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return nil, false
	}
	// Gate 1 (Host) & Gate 2 (Origin) already enforced in ServeHTTP.
	// Gate 3: Constant-time CSRF
	if !s.auth.VerifyCSRF(r.Header.Get("X-Codeium-Csrf-Token")) {
		writePlain(w, http.StatusForbidden, "Forbidden")
		return nil, false
	}
	// Gate 4: Strict Content-Type == application/json
	if primaryMime(r.Header.Get("Content-Type")) != "application/json" {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]any{"error": "content_type_must_be_json"})
		return nil, false
	}
	// Gate 5: Strict <= 4KB body limit (wire + decompressed)
	body, status, errCode := ReadBoundedBody(r, MaxBuiltinJSONBytes, MaxBuiltinJSONBytes)
	if status != 0 {
		if status == http.StatusRequestEntityTooLarge {
			drainBodyFor413(r)
		}
		writeJSON(w, status, map[string]any{"error": errCode})
		return nil, false
	}
	return body, true
}

func (s *Server) handleProbeSkip(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePlain(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	// Gate 1 (Host) & Gate 2 (strict same-origin Origin/Referer) already enforced in ServeHTTP.
	// Gate 3: Fetch Metadata guard when browser sends Sec-Fetch-Site.
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
		writePlain(w, http.StatusForbidden, "Forbidden Cross-Site Request")
		return
	}
	// Gate 4: Explicit custom action header (non-simple CORS preflight barrier; sessionToken does not exist yet during probe).
	if strings.TrimSpace(r.Header.Get("X-Agy-Action")) != "skip-probe" {
		writePlain(w, http.StatusForbidden, "Forbidden")
		return
	}
	// Gate 5: Strict <= 4KB body limit (wire + decompressed).
	if _, status, errCode := ReadBoundedBody(r, MaxBuiltinJSONBytes, MaxBuiltinJSONBytes); status != 0 {
		if status == http.StatusRequestEntityTooLarge {
			drainBodyFor413(r)
		}
		writeJSON(w, status, map[string]any{"error": errCode})
		return
	}
	if s.hooks.SkipNetworkProbe == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"ok": false, "error": "probe_skip_not_configured"})
		return
	}
	accepted, reason := s.hooks.SkipNetworkProbe()
	if !accepted {
		writeJSON(w, http.StatusConflict, map[string]any{
			"ok":        false,
			"skipped":   false,
			"reason":    reason,
			"hub_state": reason,
		})
		return
	}
	s.invalidateHubProbeCache()
	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok":        true,
		"skipped":   true,
		"reason":    reason,
		"hub_state": "starting",
	})
}

func (s *Server) handleHubRefresh(w http.ResponseWriter, r *http.Request) {
	body, ok := s.checkFiveGateJSON(w, r)
	if !ok {
		return
	}
	if s.hooks.HubRefreshHandler == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "refresh_not_configured"})
		return
	}
	var force, reloadAnyway, confirmRestart bool
	if len(bytes.TrimSpace(body)) > 0 {
		var raw map[string]any
		if err := json.Unmarshal(body, &raw); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json_body"})
			return
		}
		for k, v := range raw {
			b, isBool := v.(bool)
			if !isBool {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json_body"})
				return
			}
			switch k {
			case "force":
				force = b
			case "reload_anyway":
				reloadAnyway = b
			case "confirm_restart":
				confirmRestart = b
			default:
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json_body"})
				return
			}
		}
	}
	status, payload := s.hooks.HubRefreshHandler(r.Context(), force, reloadAnyway, confirmRestart)
	if status == http.StatusAccepted {
		s.invalidateHubProbeCache()
	}
	if status == http.StatusTooManyRequests {
		if cd, ok := payload["cooldown_remaining_secs"].(float64); ok {
			ra := int(cd + 0.5)
			if ra < 1 {
				ra = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(ra))
		}
	}
	writeJSON(w, status, payload)
}

func (s *Server) handleTakeoverInspect(w http.ResponseWriter, r *http.Request) {
	body, ok := s.checkFiveGateJSON(w, r)
	if !ok {
		return
	}
	if s.hooks.TakeoverInspect == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "takeover_not_configured"})
		return
	}
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil || len(raw) != 1 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_takeover_payload"})
		return
	}
	cidRaw, isStr := raw["cid"].(string)
	cid := strings.TrimSpace(cidRaw)
	if !isStr || len(cid) == 0 || len(cid) > 128 || !safeSyncCIDRe.MatchString(cid) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_takeover_payload"})
		return
	}
	status, payload := s.hooks.TakeoverInspect(r.Context(), cid)
	if status == http.StatusTooManyRequests {
		ra := 1
		if cd, ok := payload["cooldown_remaining_secs"].(float64); ok && cd > 0 {
			if r := int(cd + 0.5); r > ra {
				ra = r
			}
		}
		w.Header().Set("Retry-After", strconv.Itoa(ra))
	}
	writeJSON(w, status, payload)
}

func (s *Server) handleTakeoverExecute(w http.ResponseWriter, r *http.Request) {
	body, ok := s.checkFiveGateJSON(w, r)
	if !ok {
		return
	}
	if s.hooks.TakeoverExecute == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "takeover_not_configured"})
		return
	}
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_takeover_payload"})
		return
	}
	var cid, confirmToken string
	var allowCancel, forceRestart bool
	for k, v := range raw {
		switch k {
		case "cid":
			sVal, ok := v.(string)
			if !ok {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_takeover_payload"})
				return
			}
			cid = strings.TrimSpace(sVal)
		case "confirm_token":
			sVal, ok := v.(string)
			if !ok {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_takeover_payload"})
				return
			}
			confirmToken = sVal
		case "allow_cancel_running":
			bVal, ok := v.(bool)
			if !ok {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_takeover_payload"})
				return
			}
			allowCancel = bVal
		case "force_hub_restart":
			bVal, ok := v.(bool)
			if !ok {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_takeover_payload"})
				return
			}
			forceRestart = bVal
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_takeover_payload"})
			return
		}
	}
	if cid == "" || len(cid) > 128 || !safeSyncCIDRe.MatchString(cid) || strings.TrimSpace(confirmToken) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_takeover_payload"})
		return
	}
	status, payload := s.hooks.TakeoverExecute(r.Context(), cid, strings.TrimSpace(confirmToken), allowCancel, forceRestart)
	if status == http.StatusAccepted {
		s.invalidateHubProbeCache()
	}
	if status == http.StatusTooManyRequests {
		if cd, ok := payload["cooldown_remaining_secs"].(float64); ok {
			ra := int(cd + 0.5)
			if ra < 1 {
				ra = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(ra))
		}
	}
	writeJSON(w, status, payload)
}

func (s *Server) handleBlockedTelemetryRPC(w http.ResponseWriter, r *http.Request) {
	if RequestHasBody(r) {
		n, _ := io.Copy(io.Discard, io.LimitReader(r.Body, 256*1024+1))
		if n > 256*1024 {
			writePlain(w, http.StatusRequestEntityTooLarge, "Payload Too Large")
			return
		}
	}
	pm := primaryMime(r.Header.Get("Content-Type"))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	var ct string
	var body []byte
	switch pm {
	case "application/connect+proto":
		ct = "application/connect+proto"
		body = []byte{2, 0, 0, 0, 2, 123, 125}
	case "application/connect+json":
		ct = "application/connect+json"
		body = []byte{2, 0, 0, 0, 2, 123, 125}
	case "application/proto", "application/grpc", "application/grpc-web+proto":
		ct = pm
		body = nil
	default:
		ct = "application/json; charset=utf-8"
		body = []byte("{}")
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead && len(body) > 0 {
		_, _ = w.Write(body)
	}
}

func isStaticAssetWaitingPath(p string) bool {
	ext := strings.ToLower(path.Ext(p))
	switch ext {
	case ".js", ".mjs", ".css", ".json", ".map", ".svg", ".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".wav", ".wasm":
		return true
	}
	return false
}

func (s *Server) writeWaitingPage(w http.ResponseWriter, r *http.Request, reqHost, reqPort string) {
	hubState := "starting"
	var ps probe.Status
	if s.hooks.ReadinessProvider != nil {
		hubState, ps = s.hooks.ReadinessProvider()
	}
	if ps.ElapsedSecs <= 0 {
		ps.ElapsedSecs = s.probeElapsedSecs(ps)
	}
	accept := strings.ToLower(strings.TrimSpace(r.Header.Get("Accept")))
	wantHTML := (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		!isStaticAssetWaitingPath(r.URL.Path) &&
		(accept == "" || strings.Contains(accept, "text/html") || strings.Contains(accept, "*/*"))
	ct, body := BuildWaitingResponse(wantHTML, hubState, ps, reqHost, reqPort)
	bodyOut, compressed := MaybeGzipResponseBody(body, ct, ClientAcceptsGzip(r.Header.Get("Accept-Encoding")))
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", "3")
	w.Header().Set("X-Agy-Hub-State", SanitizeHubStateHeader(hubState))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	appendVaryHeader(w.Header(), "Accept-Encoding")
	if wantHTML {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", BuildStrictCSP(reqHost, reqPort))
	}
	if compressed {
		w.Header().Set("Content-Encoding", "gzip")
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(bodyOut)))
	w.WriteHeader(http.StatusServiceUnavailable)
	if r.Method != http.MethodHead {
		_, _ = w.Write(bodyOut)
	}
}

const wsIdleTimeout = 3600 * time.Second

func isHubTransitionState(st string) bool {
	switch st {
	case "waiting_network", "starting", "probe_timeout", "init", "restarting", "soft_restarting", "error":
		return true
	}
	return false
}

// writeUpstreamErrorOrWaiting returns 503 waiting page when Hub is in a known startup/restart/network transition state,
// and 502 Bad Gateway when Hub is supposedly running (or no ReadinessProvider is configured) to preserve proxy semantics.
func (s *Server) writeUpstreamErrorOrWaiting(w http.ResponseWriter, r *http.Request, reqHost, reqPort string) {
	if s.hooks.ReadinessProvider != nil {
		st, _ := s.hooks.ReadinessProvider()
		if isHubTransitionState(st) {
			s.writeWaitingPage(w, r, reqHost, reqPort)
			return
		}
	}
	writePlain(w, http.StatusBadGateway, "agy --hub upstream unavailable\n")
}

func (s *Server) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	reqHost, reqPort := splitHostPortSafe(r.Host)
	// Enforce the same pre-connect soft_restarting / network gate as HTTP requests so WebSocket
	// upgrades cannot penetrate into a dying Hub during its graceful shutdown window.
	if s.hooks.ReadinessProvider != nil {
		if st, _ := s.hooks.ReadinessProvider(); st == "soft_restarting" || st == "waiting_network" || st == "probe_timeout" {
			if st == "soft_restarting" {
				s.invalidateHubProbeCache()
			}
			s.writeWaitingPage(w, r, reqHost, reqPort)
			return
		}
	}
	if !s.acquireWSSlot() {
		writePlain(w, http.StatusServiceUnavailable, "Too Many WebSocket Connections")
		return
	}
	defer s.releaseWSSlot()
	hj, ok := w.(http.Hijacker)
	if !ok {
		writePlain(w, http.StatusInternalServerError, "WebSocket hijack unsupported")
		return
	}
	upAddr := config.FormatHostPort(config.DialHost(s.cfg.HubHost), s.cfg.HubPort)
	wsDialer := &net.Dialer{Timeout: 5 * time.Second}
	upConn, err := wsDialer.DialContext(r.Context(), "tcp", upAddr)
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		s.writeUpstreamErrorOrWaiting(w, r, reqHost, reqPort)
		return
	}
	if tc, ok := upConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	if !s.registerWSConn(upConn) {
		_ = upConn.Close()
		writePlain(w, http.StatusServiceUnavailable, "WebSocket capacity reached or proxy shutting down")
		return
	}
	defer func() {
		s.unregisterWSConn(upConn)
		_ = upConn.Close()
	}()

	clientConn, clientRW, err := hj.Hijack()
	if err != nil {
		writePlain(w, http.StatusInternalServerError, "WebSocket hijack failed")
		return
	}
	if !s.registerWSConn(clientConn) {
		return
	}
	defer func() {
		s.unregisterWSConn(clientConn)
		_ = clientConn.Close()
	}()
	if tc, ok := clientConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	// Build cleaned HTTP/1.1 WebSocket upgrade request preserving Sec-WebSocket-Extensions (permessage-deflate).
	reqConnTokens := parseConnectionTokens(r.Header)
	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "%s %s HTTP/1.1\r\n", r.Method, r.URL.RequestURI())
	fmt.Fprintf(&reqBuf, "Host: localhost:%d\r\n", s.cfg.HubPort)
	fmt.Fprintf(&reqBuf, "Origin: http://localhost:%d\r\n", s.cfg.HubPort)
	reqBuf.WriteString("Accept-Language: en-US,en;q=0.9\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	reqBuf.WriteString("Upgrade: websocket\r\n")
	for k, vals := range r.Header {
		lk := strings.ToLower(k)
		if strippedUpstreamReqHeaders[lk] || lk == "content-length" || lk == "transfer-encoding" || lk == "connection" || lk == "keep-alive" || lk == "upgrade" {
			continue
		}
		if reqConnTokens[lk] {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&reqBuf, "%s: %s\r\n", k, v)
		}
	}
	reqBuf.WriteString("\r\n")
	_ = upConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := upConn.Write(reqBuf.Bytes()); err != nil {
		return
	}
	_ = upConn.SetWriteDeadline(time.Time{})

	// Read and validate upstream handshake response with 30s timeout.
	_ = upConn.SetReadDeadline(time.Now().Add(30 * time.Second))
	upBR := bufio.NewReader(upConn)
	upResp, err := http.ReadResponse(upBR, r)
	if err != nil {
		writeRawHTTPPlain(clientConn, http.StatusBadGateway, "Bad Gateway")
		return
	}
	_ = upConn.SetReadDeadline(time.Time{})

	if upResp.StatusCode != http.StatusSwitchingProtocols {
		defer upResp.Body.Close()
		_ = upConn.SetReadDeadline(time.Now().Add(10 * time.Second))
		wsBody, rerr := io.ReadAll(io.LimitReader(upResp.Body, 1024*1024+1))
		_ = upConn.SetReadDeadline(time.Time{})
		if rerr != nil || len(wsBody) > 1024*1024 {
			writeRawHTTPPlain(clientConn, http.StatusBadGateway, "Bad Gateway")
			return
		}
		ct := NormalizeContentType(upResp.Header.Get("Content-Type"))
		pm := primaryMime(ct)
		wsIsHTML := pm == "text/html" || pm == "application/xhtml+xml"
		wsIsSVG := pm == "image/svg+xml"

		outHdr := make(http.Header)
		copySanitizedHeaders(outHdr, upResp.Header, wsIsHTML, wsIsSVG, s.cfg.HubPort)
		if ct != "" {
			outHdr.Set("Content-Type", ct)
		}
		if wsIsHTML {
			outHdr.Set("Content-Security-Policy", BuildStrictCSP(reqHost, reqPort))
			outHdr.Set("X-Frame-Options", "DENY")
			outHdr.Set("X-Content-Type-Options", "nosniff")
			outHdr.Set("Referrer-Policy", "no-referrer")
			outHdr.Set("Cache-Control", "no-store, no-cache, must-revalidate")
		} else if wsIsSVG {
			outHdr.Set("Content-Security-Policy", "sandbox; default-src 'none'")
			outHdr.Set("X-Content-Type-Options", "nosniff")
		}
		if upResp.StatusCode >= 200 && upResp.StatusCode != http.StatusNoContent && upResp.StatusCode != http.StatusNotModified {
			outHdr.Set("Content-Length", strconv.Itoa(len(wsBody)))
		} else {
			outHdr.Del("Content-Length")
			wsBody = nil
		}
		outHdr.Set("Connection", "close")

		statusText := upResp.Status
		if statusText == "" {
			statusText = fmt.Sprintf("%d %s", upResp.StatusCode, http.StatusText(upResp.StatusCode))
		}
		var respBuf bytes.Buffer
		fmt.Fprintf(&respBuf, "HTTP/1.1 %s\r\n", statusText)
		_ = outHdr.Write(&respBuf)
		respBuf.WriteString("\r\n")
		_ = clientConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		_, _ = clientConn.Write(respBuf.Bytes())
		if len(wsBody) > 0 {
			_, _ = clientConn.Write(wsBody)
		}
		_ = clientConn.SetWriteDeadline(time.Time{})
		return
	}

	// 101 Switching Protocols: strip telemetry, CORS, and hop-by-hop headers (preserving Upgrade/Connection/Sec-WebSocket-*),
	// normalize Connection to Upgrade, forward HTTP/1.1 101, drain buffered bytes, then relay.
	statusText := upResp.Status
	if statusText == "" {
		statusText = "101 Switching Protocols"
	}
	wsHopHeaders := map[string]bool{}
	for _, connVal := range upResp.Header.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			t := strings.ToLower(strings.TrimSpace(tok))
			if t == "" || t == "upgrade" || t == "connection" ||
				t == "sec-websocket-accept" || t == "sec-websocket-protocol" || t == "sec-websocket-extensions" {
				continue
			}
			wsHopHeaders[t] = true
		}
	}
	var respBuf bytes.Buffer
	fmt.Fprintf(&respBuf, "HTTP/1.1 %s\r\n", statusText)
	for k, vals := range upResp.Header {
		lk := strings.ToLower(k)
		if lk == "report-to" || lk == "reporting-endpoints" || lk == "nel" ||
			lk == "content-security-policy-report-only" || lk == "set-cookie" ||
			lk == "content-length" || lk == "transfer-encoding" || lk == "proxy-connection" ||
			lk == "proxy-authenticate" || lk == "proxy-authorization" || lk == "keep-alive" ||
			lk == "te" || lk == "trailers" || lk == "x-powered-by" ||
			strings.HasPrefix(lk, "access-control-") || wsHopHeaders[lk] {
			continue
		}
		if lk == "connection" {
			respBuf.WriteString("Connection: Upgrade\r\n")
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&respBuf, "%s: %s\r\n", k, v)
		}
	}
	respBuf.WriteString("\r\n")
	_ = clientConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := clientConn.Write(respBuf.Bytes()); err != nil {
		return
	}

	if n := upBR.Buffered(); n > 0 {
		_ = clientConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.CopyN(clientConn, upBR, int64(n)); err != nil {
			return
		}
	}
	_ = clientConn.SetWriteDeadline(time.Time{})
	if n := clientRW.Reader.Buffered(); n > 0 {
		_ = upConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.CopyN(upConn, clientRW.Reader, int64(n)); err != nil {
			return
		}
		_ = upConn.SetWriteDeadline(time.Time{})
	}

	relaySide := func(dst net.Conn, src net.Conn) {
		buf := make([]byte, 32*1024)
		for {
			_ = src.SetReadDeadline(time.Now().Add(wsIdleTimeout))
			n, err := src.Read(buf)
			if n > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(30 * time.Second))
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}

	done := make(chan struct{}, 2)
	go func() {
		relaySide(upConn, clientConn)
		done <- struct{}{}
	}()
	go func() {
		relaySide(clientConn, upConn)
		done <- struct{}{}
	}()

	<-done
	timer := time.NewTimer(1 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		_ = upConn.Close()
		_ = clientConn.Close()
		<-done
	}
}

func writeRawHTTPPlain(conn net.Conn, status int, msg string) {
	b := []byte(msg)
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	buf.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	buf.WriteString("Cache-Control: no-store\r\n")
	buf.WriteString("X-Content-Type-Options: nosniff\r\n")
	fmt.Fprintf(&buf, "Content-Length: %d\r\n", len(b))
	buf.WriteString("Connection: close\r\n\r\n")
	buf.Write(b)
	_, _ = conn.Write(buf.Bytes())
}

var errBypassCache = errors.New("bypass_static_cache")

func isSupportedUpstreamCE(ce string) bool {
	return ce == "" || ce == "identity" || ce == "gzip" || ce == "x-gzip" || ce == "deflate"
}

func readDecodedLimit(body io.Reader, ce string, limit int64) ([]byte, error) {
	switch ce {
	case "gzip", "x-gzip":
		return ReadBoundedGzipBody(body, limit, limit)
	case "deflate":
		return ReadBoundedDeflateBody(body, limit, limit)
	}
	b, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errWireTooLarge
	}
	return b, nil
}

func copyUpstreamRequestHeaders(dst, src http.Header, stripCE, stripStaticConditional bool) {
	if src == nil {
		return
	}
	connTokens := parseConnectionTokens(src)
	for k, vals := range src {
		lk := strings.ToLower(k)
		if strippedUpstreamReqHeaders[lk] || (connTokens[lk] && lk != "content-length" && lk != "transfer-encoding") {
			continue
		}
		if stripCE && (lk == "content-encoding" || lk == "transfer-encoding" || lk == "content-length") {
			continue
		}
		if stripStaticConditional && (lk == "accept-encoding" || lk == "content-length" || lk == "transfer-encoding" ||
			lk == "if-none-match" || lk == "if-modified-since" || lk == "if-match" || lk == "if-unmodified-since" || lk == "range") {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func (s *Server) buildUpstreamStaticReq(ctx context.Context, origHdr http.Header, targetURL string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Host = fmt.Sprintf("localhost:%d", s.cfg.HubPort)
	if origHdr != nil {
		copyUpstreamRequestHeaders(req.Header, origHdr, false, true)
	}
	req.Header.Set("Origin", fmt.Sprintf("http://localhost:%d", s.cfg.HubPort))
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Accept-Encoding", "gzip")
	return req, nil
}

func (s *Server) patchAndLogMainJS(reqPath, cacheKey string, raw []byte) []byte {
	patched := PatchMainJS(raw)
	if reqPath == "/main.js" && bytes.Equal(patched, raw) {
		if _, loaded := s.warnedMainJS.LoadOrStore(cacheKey, true); !loaded {
			slog.Warn("main.js matched 0 patch patterns; upstream format may have changed", "key", cacheKey, "bytes", len(raw))
		}
	}
	return patched
}

func (s *Server) proxyToHub(w http.ResponseWriter, r *http.Request, reqHost, reqPort string) {
	// Fast gate: if Hub is soft restarting, return 503 immediately (loopback port may still be closing).
	if s.hooks.ReadinessProvider != nil {
		if st, _ := s.hooks.ReadinessProvider(); st == "soft_restarting" {
			s.writeWaitingPage(w, r, reqHost, reqPort)
			return
		}
	}

	acceptGzip := ClientAcceptsGzip(r.Header.Get("Accept-Encoding"))

	// 1. Check patched /main.js and /prism_bundle.js cache.
	// Decouple JS patching (always enforced for these paths) from immutable caching (requires non-empty ?v=).
	isJSBundlePath := (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		(r.URL.Path == "/main.js" || r.URL.Path == "/prism_bundle.js")
	isPatchedJS := isJSBundlePath && strings.TrimSpace(r.URL.Query().Get("v")) != ""
	var jsCacheKey, jsMemKey, hubVer string
	if isPatchedJS {
		vVal := r.URL.Query().Get("v")
		jsCacheKey = CanonicalVersionedPath(r.URL.Path, vVal)
		if s.hooks.HubVersionProvider != nil {
			hubVer = s.hooks.HubVersionProvider()
		}
		jsMemKey = hubVer + "|" + jsCacheKey
		if ent := s.jsCache.Get(jsMemKey); ent != nil {
			s.serveStaticBytes(w, r, ent.ct, "public, max-age=31536000, immutable", ent.raw, ent.gz, false)
			return
		}
		if r.Method == http.MethodHead {
			if raw, gz, ok := s.jsCache.LoadDiskUnpacked(hubVer, jsCacheKey); ok {
				ent := s.jsCache.Put(jsMemKey, "text/javascript; charset=utf-8", raw, gz)
				s.serveStaticBytes(w, r, ent.ct, "public, max-age=31536000, immutable", ent.raw, ent.gz, false)
				return
			}
		} else {
			reqHdrClone := r.Header.Clone()
			reqPathSnap := r.URL.Path
			v, sfErr := s.jsSF.DoContext(r.Context(), jsMemKey, func() (any, error) {
				if ent := s.jsCache.Get(jsMemKey); ent != nil {
					return ent, nil
				}
				if raw, gz, ok := s.jsCache.LoadDiskUnpacked(hubVer, jsCacheKey); ok {
					ent := s.jsCache.Put(jsMemKey, "text/javascript; charset=utf-8", raw, gz)
					return ent, nil
				}
				sfCtx, cancel := context.WithTimeout(s.stopCtx, 30*time.Second)
				defer cancel()
				sfURL := fmt.Sprintf("http://%s%s", config.FormatHostPort(config.DialHost(s.cfg.HubHost), s.cfg.HubPort), jsCacheKey)
				sfReq, err := s.buildUpstreamStaticReq(sfCtx, reqHdrClone, sfURL)
				if err != nil {
					return nil, errBypassCache
				}
				resp, err := s.upstreamCli.Do(sfReq)
				if err != nil {
					return nil, err
				}
				defer resp.Body.Close()
				ct := resp.Header.Get("Content-Type")
				pm := primaryMime(ct)
				upCE := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
				if resp.StatusCode != http.StatusOK || !isSupportedUpstreamCE(upCE) ||
					(pm != "text/javascript" && pm != "application/javascript" && pm != "application/x-javascript") {
					return nil, errBypassCache
				}
				if s.mainJSSem != nil {
					select {
					case s.mainJSSem <- struct{}{}:
						defer func() { <-s.mainJSSem }()
					case <-sfCtx.Done():
						return nil, sfCtx.Err()
					}
				}
				raw, err := readDecodedLimit(resp.Body, upCE, MaxRewriteBodyBytes)
				if err != nil {
					return nil, err
				}
				patched := s.patchAndLogMainJS(reqPathSnap, jsCacheKey, raw)
				gz := assets.GzipBest(patched)
				ent := s.jsCache.Put(jsMemKey, ct, patched, gz)
				s.jsCache.SaveDiskGZ(hubVer, jsCacheKey, gz)
				return ent, nil
			})
			if sfErr == nil {
				ent := v.(*staticCacheEntry)
				s.serveStaticBytes(w, r, ent.ct, "public, max-age=31536000, immutable", ent.raw, ent.gz, false)
				return
			}
			if r.Context().Err() != nil {
				return
			}
			if !errors.Is(sfErr, errBypassCache) {
				if errors.Is(sfErr, errWireTooLarge) || errors.Is(sfErr, errDecompressedTooLarge) || errors.Is(sfErr, errInvalidGzip) {
					writePlain(w, http.StatusBadGateway, "Upstream JS Decode Failed")
					return
				}
				s.writeUpstreamErrorOrWaiting(w, r, reqHost, reqPort)
				return
			}
		}
	}

	// 2. Check upstream static cache (/jetbox.css, /compiled_tailwind.css, /i18n/*)
	isStaticCSS, isStaticI18n, isCacheableStatic := false, false, false
	var staticKey, staticCacheKey string
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		isStaticCSS, isStaticI18n, isCacheableStatic = IsCacheableUpstreamStaticPath(r.URL.Path, r.URL.RawQuery)
		if isCacheableStatic {
			staticKey = CanonicalVersionedPath(r.URL.Path, r.URL.Query().Get("v"))
			if hubVer == "" && s.hooks.HubVersionProvider != nil {
				hubVer = s.hooks.HubVersionProvider()
			}
			staticCacheKey = staticKey
			if hubVer != "" {
				staticCacheKey = hubVer + ":" + staticKey
			}
			if ent := s.staticCache.Get(staticCacheKey); ent != nil {
				s.serveStaticBytes(w, r, ent.ct, "public, max-age=31536000, immutable", ent.raw, ent.gz, false)
				return
			}
			if r.Method == http.MethodGet {
				reqHdrClone := r.Header.Clone()
				reqPathSnap := r.URL.Path
				v, sfErr := s.staticSF.DoContext(r.Context(), staticCacheKey, func() (any, error) {
					if ent := s.staticCache.Get(staticCacheKey); ent != nil {
						return ent, nil
					}
					sfCtx, cancel := context.WithTimeout(s.stopCtx, 20*time.Second)
					defer cancel()
					sfURL := fmt.Sprintf("http://%s%s", config.FormatHostPort(config.DialHost(s.cfg.HubHost), s.cfg.HubPort), staticKey)
					sfReq, err := s.buildUpstreamStaticReq(sfCtx, reqHdrClone, sfURL)
					if err != nil {
						return nil, errBypassCache
					}
					resp, err := s.upstreamCli.Do(sfReq)
					if err != nil {
						return nil, err
					}
					defer resp.Body.Close()
					ct := resp.Header.Get("Content-Type")
					if !isCleanASCIIHeaderVal(ct) {
						return nil, errBypassCache
					}
					pm := primaryMime(ct)
					upCE := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
					mimeOK := (isStaticCSS && pm == "text/css") || (isStaticI18n && cachedI18nAllowedMimes[pm])
					if resp.StatusCode != http.StatusOK || !isSupportedUpstreamCE(upCE) || !mimeOK {
						return nil, errBypassCache
					}
					raw, err := readDecodedLimit(resp.Body, upCE, GzipMaxPassthroughBytes)
					if err != nil {
						return nil, err
					}
					if isStaticCSS && reqPathSnap != "/compiled_tailwind.css" {
						raw = assets.MinifyCSS(raw)
					} else if isStaticI18n && pm == "application/json" {
						raw = assets.MinifyJSON(raw)
					}
					gz := assets.GzipBest(raw)
					return s.staticCache.Put(staticCacheKey, ct, raw, gz), nil
				})
				if sfErr == nil {
					ent := v.(*staticCacheEntry)
					s.serveStaticBytes(w, r, ent.ct, "public, max-age=31536000, immutable", ent.raw, ent.gz, false)
					return
				}
				if r.Context().Err() != nil {
					return
				}
				if !errors.Is(sfErr, errBypassCache) {
					if errors.Is(sfErr, errWireTooLarge) || errors.Is(sfErr, errDecompressedTooLarge) || errors.Is(sfErr, errInvalidGzip) {
						writePlain(w, http.StatusBadGateway, "Upstream Static Decode Failed")
						return
					}
					s.writeUpstreamErrorOrWaiting(w, r, reqHost, reqPort)
					return
				}
			}
		}
	}

	// 3. Upstream request body handling (decompress agy-gzip when present; never synthesize Content-Length: 0 on bodyless GET/HEAD)
	var upBody io.Reader
	var upContentLength int64 = -1
	stripCE := false
	if IsAgyGzipRequest(r.Header) {
		stripCE = true
		if RequestHasBody(r) {
			raw, errStatus, errCode, semErr := func() ([]byte, int, string, bool) {
				if s.reqGzipSem != nil {
					semTimer := time.NewTimer(5 * time.Second)
					select {
					case s.reqGzipSem <- struct{}{}:
						semTimer.Stop()
						defer func() { <-s.reqGzipSem }()
					case <-r.Context().Done():
						semTimer.Stop()
						return nil, 0, "", true
					case <-semTimer.C:
						return nil, http.StatusServiceUnavailable, "gzip_decompress_busy", false
					}
				}
				b, st, ec := ReadBoundedBody(r, MaxReqGzipWireBytes, MaxReqGzipRawBytes)
				return b, st, ec, false
			}()
			if semErr {
				return
			}
			if errStatus == http.StatusServiceUnavailable && errCode == "gzip_decompress_busy" {
				w.Header().Set("Retry-After", "1")
				writeJSON(w, errStatus, map[string]any{"error": errCode})
				return
			}
			if errStatus != 0 {
				// Drain up to 64KB of unread client body before closing to prevent Windows TCP RST from wiping the JSON error,
				// but skip draining if client sent Expect: 100-continue (reading r.Body would emit 100 Continue).
				if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Expect")), "100-continue") {
					_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 64*1024))
				}
				w.Header().Set("Connection", "close")
				writeJSON(w, errStatus, map[string]any{"error": errCode})
				return
			}
			upBody = bytes.NewReader(raw)
			upContentLength = int64(len(raw))
		}
	} else if RequestHasBody(r) {
		upBody = r.Body
		upContentLength = r.ContentLength
	}

	upURL := fmt.Sprintf("http://%s%s", config.FormatHostPort(config.DialHost(s.cfg.HubHost), s.cfg.HubPort), r.URL.RequestURI())
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, upURL, upBody)
	if err != nil {
		writePlain(w, http.StatusBadGateway, "Bad Gateway")
		return
	}
	if upContentLength >= 0 {
		upReq.ContentLength = upContentLength
	}
	upReq.Host = fmt.Sprintf("localhost:%d", s.cfg.HubPort)
	copyUpstreamRequestHeaders(upReq.Header, r.Header, stripCE, false)
	upReq.Header.Set("Origin", fmt.Sprintf("http://localhost:%d", s.cfg.HubPort))
	upReq.Header.Set("Accept-Language", "en-US,en;q=0.9")
	// Only request gzip unconditionally when this handler will decode and re-encode the body (Branch A/D).
	// For HEAD or Branch E passthrough, match the downstream client's Accept-Encoding so non-gzip clients never receive raw gzip.
	if (isJSBundlePath && r.Method == http.MethodGet) || r.URL.Path == "/exa.language_server_pb.LanguageServerService/GetUserStatus" {
		upReq.Header.Set("Accept-Encoding", "gzip")
	} else if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if acceptGzip {
			upReq.Header.Set("Accept-Encoding", "gzip")
		} else {
			upReq.Header.Set("Accept-Encoding", "identity")
		}
	}

	upResp, err := s.upstreamCli.Do(upReq)
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		s.writeUpstreamErrorOrWaiting(w, r, reqHost, reqPort)
		return
	}
	defer upResp.Body.Close()

	ct := upResp.Header.Get("Content-Type")
	pm := primaryMime(ct)
	upCE := strings.ToLower(strings.TrimSpace(upResp.Header.Get("Content-Encoding")))
	canDecodeUpCE := isSupportedUpstreamCE(upCE)

	// Helper to decode compressed upstream response safely up to limit
	readDecodedUpstream := func(limit int64) ([]byte, error) {
		return readDecodedLimit(upResp.Body, upCE, limit)
	}

	// Branch A: Patched /main.js & /prism_bundle.js fallback (including unversioned requests or singleflight cache bypass).
	// Always patch and serve with no-store so unpatched Google URLs never reach the browser or edge cache.
	if isJSBundlePath && r.Method == http.MethodGet && upResp.StatusCode == http.StatusOK && canDecodeUpCE && (pm == "text/javascript" || pm == "application/javascript" || pm == "application/x-javascript") {
		if s.mainJSSem != nil {
			select {
			case s.mainJSSem <- struct{}{}:
				defer func() { <-s.mainJSSem }()
			case <-r.Context().Done():
				return
			}
		}
		raw, err := readDecodedUpstream(MaxRewriteBodyBytes)
		if err != nil {
			writePlain(w, http.StatusBadGateway, "Upstream JS Decode Failed")
			return
		}
		patchKey := jsCacheKey
		if patchKey == "" {
			patchKey = r.URL.Path
		}
		patched := s.patchAndLogMainJS(r.URL.Path, patchKey, raw)
		gz := assets.GzipBest(patched)
		s.serveStaticBytes(w, r, ct, "no-store", patched, gz, false)
		return
	}

	// Branch C: GET 200 HTML -> auto-login CSRF injection + privacy_guard.js + strict CSP + minify + gzip.
	// Never patch or inject sessionToken into /static/artifacts/* HTML documents.
	isArtifactReq := IsArtifactPath(r.URL.Path)
	if !isArtifactReq && r.Method == http.MethodGet && upResp.StatusCode == http.StatusOK && canDecodeUpCE && (pm == "text/html" || pm == "application/xhtml+xml") {
		if s.hooks.OnHTMLRequest != nil {
			s.wsMu.Lock()
			if !s.wsStopped {
				s.prefetchWG.Add(1)
				s.wsMu.Unlock()
				go func() {
					defer s.prefetchWG.Done()
					defer func() {
						if rec := recover(); rec != nil {
							slog.Warn("OnHTMLRequest hook panicked", "panic", rec)
						}
					}()
					s.hooks.OnHTMLRequest()
				}()
			} else {
				s.wsMu.Unlock()
			}
		}
		waitCtx, waitCancel := context.WithTimeout(r.Context(), 1*time.Second)
		defer waitCancel()
		sess := s.auth.GetSession()
		if sess == "" {
			sess = s.auth.EnsureSessionTokenCtx(waitCtx, false, true)
		}
		if sess == "" && s.hooks.ReadinessProvider != nil {
			ticker := time.NewTicker(100 * time.Millisecond)
			defer ticker.Stop()
		waitAuthLoop:
			for sess == "" {
				st, _ := s.hooks.ReadinessProvider()
				if st != "starting" && st != "soft_restarting" && st != "restarting" && st != "running" {
					break
				}
				select {
				case <-waitCtx.Done():
					break waitAuthLoop
				case <-ticker.C:
					sess = s.auth.GetSession()
					if sess == "" {
						sess = s.auth.EnsureSessionTokenCtx(waitCtx, false, true)
					}
				}
			}
			if r.Context().Err() != nil {
				return
			}
			if sess == "" {
				s.writeWaitingPage(w, r, reqHost, reqPort)
				return
			}
		}
		raw, err := readDecodedUpstream(MaxRewriteBodyBytes)
		if err != nil {
			writePlain(w, http.StatusBadGateway, "Upstream HTML Decode Failed")
			return
		}
		_, _, sha12 := s.guardCache.Get()
		hubVerHTML := ""
		if s.hooks.HubVersionProvider != nil {
			hubVerHTML = s.hooks.HubVersionProvider()
		}
		patched := PatchIndexHTML(raw, sess, sha12, hubVerHTML)
		bodyOut, compressed := MaybeGzipResponseBody(patched, ct, acceptGzip)
		copySanitizedHeaders(w.Header(), upResp.Header, true, false, s.cfg.HubPort)
		w.Header().Del("Content-Encoding")
		w.Header().Del("ETag")
		w.Header().Del("Accept-Ranges")
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Content-Security-Policy", BuildStrictCSP(reqHost, reqPort))
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		appendVaryHeader(w.Header(), "Accept-Encoding")
		if compressed {
			w.Header().Set("Content-Encoding", "gzip")
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(bodyOut)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bodyOut)
		return
	}

	// Branch D: POST GetUserStatus JSON URL localization
	if r.Method == http.MethodPost && r.URL.Path == "/exa.language_server_pb.LanguageServerService/GetUserStatus" &&
		upResp.StatusCode == http.StatusOK && canDecodeUpCE && pm == "application/json" {
		raw, err := readDecodedUpstream(GzipMaxPassthroughBytes)
		if err != nil {
			writePlain(w, http.StatusBadGateway, "Upstream JSON Decode Failed")
			return
		}
		rewritten := RewriteExternalURLsInJSON(raw)
		bodyOut, compressed := MaybeGzipResponseBody(rewritten, ct, acceptGzip)
		copySanitizedHeaders(w.Header(), upResp.Header, false, false, s.cfg.HubPort)
		w.Header().Del("Content-Encoding")
		w.Header().Del("ETag")
		w.Header().Del("Accept-Ranges")
		appendVaryHeader(w.Header(), "Accept-Encoding")
		if compressed {
			w.Header().Set("Content-Encoding", "gzip")
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(bodyOut)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bodyOut)
		return
	}

	// Branch E: General passthrough (with downstream gzip for eligible responses + bounded spill-to-stream for chunked)
	normCT := NormalizeContentType(ct)
	if normCT != ct {
		ct = normCT
		pm = primaryMime(ct)
	}
	isHTML := pm == "text/html" || pm == "application/xhtml+xml"
	isSVG := pm == "image/svg+xml"
	isActiveArtifactDoc := isArtifactReq && (isSVG || pm == "application/xml" || pm == "text/xml" || pm == "text/xsl" ||
		strings.HasSuffix(pm, "+xml") || strings.Contains(pm, "xml-external-parsed-entity"))
	copySanitizedHeaders(w.Header(), upResp.Header, isHTML || isActiveArtifactDoc, isSVG, s.cfg.HubPort)
	if normCT != "" {
		w.Header().Set("Content-Type", normCT)
	}
	if isJSBundlePath {
		// Patched JS fell through (e.g. HEAD or non-200); never allow immutable caching.
		w.Header().Set("Cache-Control", "no-store")
	} else if !isHTML && !isActiveArtifactDoc && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		liveHubVer := ""
		if s.hooks.HubVersionProvider != nil {
			liveHubVer = s.hooks.HubVersionProvider()
		}
		if cc := PassthroughStaticCacheControl(r.URL.Path, r.URL.RawQuery, upResp.StatusCode, liveHubVer); cc != "" {
			w.Header().Set("Cache-Control", cc)
		}
	}
	if isHTML || isActiveArtifactDoc {
		if isArtifactReq {
			w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
		} else {
			w.Header().Set("Content-Security-Policy", BuildStrictCSP(reqHost, reqPort))
		}
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	} else if isSVG || isArtifactReq {
		w.Header().Set("X-Content-Type-Options", "nosniff")
	}

	// Decide whether downstream compression / Vary: Accept-Encoding is applicable.
	isEligibleCompressible := upResp.StatusCode >= 200 &&
		upResp.StatusCode != http.StatusNoContent &&
		upResp.StatusCode != http.StatusNotModified &&
		upResp.StatusCode != http.StatusPartialContent &&
		upResp.Header.Get("Content-Range") == "" &&
		(upCE == "" || upCE == "identity") &&
		IsCompressibleContentType(ct)
	if isEligibleCompressible || upCE == "gzip" || upCE == "x-gzip" || upCE == "deflate" {
		appendVaryHeader(w.Header(), "Accept-Encoding")
	}
	canGzip := acceptGzip && r.Method != http.MethodHead && isEligibleCompressible

	// Fixed-length compressible response within [512B, 8MB]
	if canGzip && upResp.ContentLength >= GzipMinBytes && upResp.ContentLength <= GzipMaxPassthroughBytes {
		select {
		case s.respGzipSem <- struct{}{}:
			defer func() { <-s.respGzipSem }()
			raw, err := io.ReadAll(io.LimitReader(upResp.Body, GzipMaxPassthroughBytes+1))
			if err != nil {
				clear(w.Header())
				writePlain(w, http.StatusBadGateway, "Upstream Read Failed")
				return
			}
			bodyOut, compressed := MaybeGzipResponseBody(raw, ct, true)
			if compressed {
				weakenETagForGzip(w.Header())
				w.Header().Del("Accept-Ranges")
				w.Header().Set("Content-Encoding", "gzip")
				appendVaryHeader(w.Header(), "Accept-Encoding")
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(bodyOut)))
			w.WriteHeader(upResp.StatusCode)
			_, _ = w.Write(bodyOut)
			return
		default:
			// Concurrency budget saturated; fall through to zero-buffer passthrough.
		}
	}

	// Chunked / unknown-length non-streaming response: bounded probe (8MB / 2s) with lossless spill-to-stream fallback!
	if canGzip && upResp.ContentLength < 0 && IsNonStreamingChunkedCandidate(ct, r.URL.Path) {
		select {
		case s.respGzipSem <- struct{}{}:
			defer func() { <-s.respGzipSem }()
			probed, complete, rest, err := ProbeBodyBoundedOrSpill(upResp.Body, ChunkedProbeMaxBytes, ChunkedProbeMaxDuration)
			if err != nil {
				clear(w.Header())
				writePlain(w, http.StatusBadGateway, "Upstream Chunked Read Failed")
				return
			}
			if complete {
				bodyOut, compressed := MaybeGzipResponseBody(probed, ct, true)
				if compressed {
					weakenETagForGzip(w.Header())
					w.Header().Del("Accept-Ranges")
					w.Header().Set("Content-Encoding", "gzip")
					appendVaryHeader(w.Header(), "Accept-Encoding")
				}
				w.Header().Set("Content-Length", strconv.Itoa(len(bodyOut)))
				w.WriteHeader(upResp.StatusCode)
				_, _ = w.Write(bodyOut)
				return
			}
			// Spill losslessly to streaming response!
			w.Header().Del("Content-Length")
			w.WriteHeader(upResp.StatusCode)
			fl, hasFl := w.(http.Flusher)
			if len(probed) > 0 {
				rc := http.NewResponseController(w)
				_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
				if _, werr := w.Write(probed); werr != nil {
					return
				}
				if hasFl {
					fl.Flush()
				}
				_ = rc.SetWriteDeadline(time.Time{})
			}
			if rest != nil {
				streamCopyWithFlush(w, rest, hasFl, fl)
			}
			return
		default:
			// Concurrency budget saturated; fall through to zero-buffer streaming passthrough.
		}
	}

	// Pure zero-buffer streaming passthrough (SSE, Connect streams, large/binary responses, HEAD, 204, 304)
	if upResp.StatusCode == http.StatusNotModified || upResp.StatusCode == http.StatusNoContent {
		w.Header().Del("Content-Length")
		w.WriteHeader(upResp.StatusCode)
		return
	}
	if upResp.ContentLength >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(upResp.ContentLength, 10))
	} else {
		w.Header().Del("Content-Length")
	}
	w.WriteHeader(upResp.StatusCode)
	if r.Method == http.MethodHead {
		return
	}
	fl, hasFl := w.(http.Flusher)
	if pm == "text/event-stream" || upResp.ContentLength < 0 {
		streamCopyWithFlush(w, upResp.Body, hasFl, fl)
	} else {
		_, _ = io.Copy(w, upResp.Body)
	}
}

func appendVaryHeader(h http.Header, token string) {
	for _, v := range h.Values("Vary") {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return
			}
		}
	}
	h.Add("Vary", token)
}

func streamCopyWithFlush(w http.ResponseWriter, src io.Reader, hasFl bool, fl http.Flusher) {
	rc := http.NewResponseController(w)
	buf := make([]byte, 16*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if hasFl {
				fl.Flush()
			}
			_ = rc.SetWriteDeadline(time.Time{})
		}
		if err != nil {
			if err != io.EOF {
				panic(http.ErrAbortHandler)
			}
			return
		}
	}
}

func parseConnectionTokens(h http.Header) map[string]bool {
	vals := h.Values("Connection")
	if len(vals) == 0 {
		return nil
	}
	tokens := make(map[string]bool)
	for _, v := range vals {
		for _, part := range strings.Split(v, ",") {
			if tok := strings.ToLower(strings.TrimSpace(part)); tok != "" {
				tokens[tok] = true
			}
		}
	}
	return tokens
}

func copySanitizedHeaders(dst, src http.Header, isHTML, isSVG bool, hubPort int) {
	connTokens := parseConnectionTokens(src)
	for k, vals := range src {
		lk := strings.ToLower(k)
		if strippedRespHeaders[lk] || connTokens[lk] || strings.HasPrefix(lk, "access-control-") {
			continue
		}
		if isHTML && (lk == "x-frame-options" || lk == "x-content-type-options" || lk == "referrer-policy" || lk == "cache-control") {
			continue
		}
		if lk == "link" {
			for _, v := range vals {
				low := strings.ToLower(v)
				if strings.Contains(low, "preconnect") || strings.Contains(low, "dns-prefetch") {
					continue
				}
				dst.Add(k, v)
			}
			continue
		}
		if lk == "content-security-policy" {
			if isHTML || isSVG {
				continue
			}
			for _, v := range vals {
				if cleaned := StripCSPReportDirectives(v); cleaned != "" {
					dst.Add(k, cleaned)
				}
			}
			continue
		}
		if lk == "location" {
			for _, v := range vals {
				dst.Add(k, rewriteUpstreamLocation(v, hubPort))
			}
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
	if isSVG {
		dst.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	}
}

func sanitizeRelativeRedirectPath(rel string) string {
	// Collapse any leading combination of '/', '\', encoded '%5c', and ASCII tabs/CR/LF
	// (defends against //evil.com, /\evil.com, /%5Cevil.com, and /\t/evil.com WHATWG redirects).
	s := rel
	for {
		next := strings.TrimLeft(s, "/\\\t\r\n")
		if len(next) >= 3 && strings.EqualFold(next[:3], "%5c") {
			s = next[3:]
			continue
		}
		s = next
		break
	}
	return "/" + s
}

func rewriteUpstreamLocation(loc string, hubPort int) string {
	s := strings.TrimSpace(loc)
	if s == "" {
		return s
	}
	if idx := strings.Index(strings.ToLower(s), "#t="); idx != -1 {
		s = s[:idx]
	}
	// Guard protocol-relative, backslash-relative, or tab-obfuscated redirects (e.g. //evil.com, /\evil.com, /\t/evil.com)
	strippedTabs := strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(s)
	if strings.HasPrefix(strippedTabs, "//") || strings.HasPrefix(strippedTabs, `/\`) || strings.HasPrefix(strippedTabs, `\`) {
		return sanitizeRelativeRedirectPath(strippedTabs)
	}
	u, err := url.Parse(s)
	if err != nil {
		return s
	}
	h := strings.ToLower(u.Hostname())
	isLocalHost := h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "0.0.0.0" || h == "::"
	if !isLocalHost {
		if ip := net.ParseIP(h); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
			isLocalHost = true
		}
	}
	if (u.Scheme == "http" || u.Scheme == "https") && isLocalHost {
		if u.Port() == "" || u.Port() == strconv.Itoa(hubPort) {
			escPath := u.EscapedPath()
			if escPath == "" {
				escPath = "/"
			}
			rel := sanitizeRelativeRedirectPath(escPath)
			if u.RawQuery != "" {
				rel += "?" + u.RawQuery
			}
			if u.Fragment != "" {
				rel += "#" + u.Fragment
			}
			return rel
		}
	}
	return s
}

// hasUnsafePathSegments reports whether a request path contains dot segments ("." or ".."),
// empty double-slash segments ("//"), or backslashes that could bypass exact-path routing or JS patching.
func hasUnsafePathSegments(p string) bool {
	if strings.ContainsRune(p, '\\') || strings.Contains(p, "//") {
		return true
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// weakenETagForGzip converts a valid strong ETag ("tag") to a weak ETag (W/"tag") when downstream gzip
// transforms the byte representation, preserving RFC 9110 weak comparison for edge 304 revalidation.
func weakenETagForGzip(h http.Header) {
	et := strings.TrimSpace(h.Get("ETag"))
	if et == "" {
		return
	}
	tag := et
	if strings.HasPrefix(et, "W/") || strings.HasPrefix(et, "w/") {
		tag = et[2:]
	}
	if len(tag) >= 2 && strings.HasPrefix(tag, `"`) && strings.HasSuffix(tag, `"`) {
		h.Set("ETag", "W/"+tag)
		return
	}
	h.Del("ETag")
}
