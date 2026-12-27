package push

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	maxEndpointURLLen = 2048
	pushHTTPTimeout   = 15 * time.Second
)

var nonPublicIPv6Prefixes = func() []netip.Prefix {
	cidrs := []string{
		"::/96",            // IPv4-compatible IPv6 (e.g. ::127.0.0.1)
		"64:ff9b::/96",     // NAT64 well-known prefix
		"64:ff9b:1::/48",   // NAT64 local-use prefix
		"100::/64",         // Discard-only
		"2001::/32",        // Teredo
		"2001:2::/48",      // Benchmarking
		"2001:db8::/32",    // Documentation
		"2002::/16",        // 6to4
		"fc00::/7",         // Unique local address (ULA)
		"fe80::/10",        // Link-local
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}()

// DecodeBase64URL accepts both unpadded RawURLEncoding and padded URLEncoding (browsers vary).
func DecodeBase64URL(s string) ([]byte, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil, errors.New("empty base64url value")
	}
	trimmed = strings.TrimRight(trimmed, "=")
	return base64.RawURLEncoding.DecodeString(trimmed)
}

// ValidateSubscription validates endpoint URL, p256dh public key, and auth secret strictly.
func ValidateSubscription(endpoint, p256dh, auth string) (uaPubRaw, authRaw []byte, err error) {
	if _, err := ValidateEndpointURL(endpoint); err != nil {
		return nil, nil, err
	}
	uaPubRaw, err = DecodeBase64URL(p256dh)
	if err != nil || len(uaPubRaw) != 65 || uaPubRaw[0] != 0x04 {
		return nil, nil, errors.New("invalid p256dh key (expected 65-byte uncompressed P-256 public key)")
	}
	if _, err := ecdh.P256().NewPublicKey(uaPubRaw); err != nil {
		return nil, nil, fmt.Errorf("invalid p256dh curve point: %w", err)
	}
	authRaw, err = DecodeBase64URL(auth)
	if err != nil || len(authRaw) != 16 {
		return nil, nil, errors.New("invalid auth secret (expected 16 bytes)")
	}
	return uaPubRaw, authRaw, nil
}

// ValidateEndpointURL enforces HTTPS-only, standard port 443, no userinfo/fragment/control chars, and rejects non-public hosts.
func ValidateEndpointURL(rawURL string) (*url.URL, error) {
	s := strings.TrimSpace(rawURL)
	if s == "" || len(s) > maxEndpointURLLen {
		return nil, errors.New("invalid push endpoint length")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return nil, errors.New("push endpoint contains control characters")
		}
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("parse push endpoint: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, errors.New("push endpoint must use https")
	}
	if u.User != nil {
		return nil, errors.New("push endpoint must not contain userinfo")
	}
	if u.Fragment != "" {
		return nil, errors.New("push endpoint must not contain fragment")
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, errors.New("push endpoint missing host")
	}
	if port := u.Port(); port != "" && port != "443" {
		return nil, errors.New("push endpoint must use default HTTPS port 443")
	}
	lowerHost := strings.ToLower(strings.TrimSuffix(host, "."))
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") ||
		strings.HasSuffix(lowerHost, ".local") || strings.HasSuffix(lowerHost, ".internal") {
		return nil, errors.New("push endpoint host is not publicly routable")
	}
	if ip, err := netip.ParseAddr(lowerHost); err == nil {
		if !isPublicAddr(ip) {
			return nil, errors.New("push endpoint IP is not publicly routable")
		}
	} else if !strings.Contains(lowerHost, ".") {
		// Reject single-label hostnames and integer-encoded IPv4 literals (e.g. 2130706433).
		return nil, errors.New("push endpoint host must be a valid public domain")
	}
	return u, nil
}

func isPublicAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	a := addr.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() || a.IsInterfaceLocalMulticast() {
		return false
	}
	if a.Is4() {
		b := a.As4()
		if b[0] == 0 {
			return false
		}
		// CGNAT 100.64.0.0/10
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return false
		}
		// IETF Protocol Assignments 192.0.0.0/24
		if b[0] == 192 && b[1] == 0 && b[2] == 0 {
			return false
		}
		// TEST-NET-1 192.0.2.0/24
		if b[0] == 192 && b[1] == 0 && b[2] == 2 {
			return false
		}
		// Benchmarking 198.18.0.0/15
		if b[0] == 198 && (b[1] == 18 || b[1] == 19) {
			return false
		}
		// TEST-NET-2 198.51.100.0/24
		if b[0] == 198 && b[1] == 51 && b[2] == 100 {
			return false
		}
		// TEST-NET-3 203.0.113.0/24
		if b[0] == 203 && b[1] == 0 && b[2] == 113 {
			return false
		}
		// Reserved 240.0.0.0/4 & broadcast
		if b[0] >= 240 {
			return false
		}
		return true
	}
	if a.Is6() {
		for _, pfx := range nonPublicIPv6Prefixes {
			if pfx.Contains(a) {
				return false
			}
		}
		return true
	}
	return false
}

func isKnownPushGatewayHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	switch h {
	case "web.push.apple.com", "fcm.googleapis.com", "android.googleapis.com":
		return true
	}
	for _, suffix := range []string{
		".push.apple.com",
		".fcm.googleapis.com",
		".push.services.mozilla.com",
		".notify.windows.com",
	} {
		if strings.HasSuffix(h, suffix) && len(h) > len(suffix) {
			return true
		}
	}
	return false
}

// isFakeIPAddr reports whether addr falls in RFC 2544 (198.18.0.0/15), the standard
// synthetic Fake-IP pool used by local TUN proxies (Mihomo/Clash/sing-box/Surge).
func isFakeIPAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	a := addr.Unmap()
	if !a.Is4() {
		return false
	}
	b := a.As4()
	return b[0] == 198 && (b[1] == 18 || b[1] == 19)
}

func isAllowedPushDestinationIP(host string, addr netip.Addr) bool {
	if isPublicAddr(addr) {
		return true
	}
	// Only permit TUN Fake-IP (198.18.0.0/15) for verified official Web Push gateway domains;
	// true loopback/private/link-local addresses remain strictly blocked for all hosts.
	return isKnownPushGatewayHost(host) && isFakeIPAddr(addr)
}

// verifyEndpointPublicDNS resolves the push endpoint hostname locally and ensures EVERY resolved IP is allowed.
func verifyEndpointPublicDNS(ctx context.Context, endpoint string) error {
	u, err := ValidateEndpointURL(endpoint)
	if err != nil {
		return err
	}
	host := strings.TrimSpace(u.Hostname())
	if ip, err := netip.ParseAddr(host); err == nil {
		if !isPublicAddr(ip) {
			return errors.New("push endpoint IP is not publicly routable")
		}
		return nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return fmt.Errorf("resolve push host: %w", err)
	}
	if len(ips) == 0 {
		return errors.New("push endpoint resolved to no IP addresses")
	}
	for _, ip := range ips {
		if !isAllowedPushDestinationIP(host, ip) {
			return errors.New("push endpoint resolved to non-public IP")
		}
	}
	return nil
}

type proxyBypassCtxKey struct{}

// newSafePushHTTPClient builds an HTTP client that:
// 1) Blocks HTTP redirects (CheckRedirect returns ErrUseLastResponse);
// 2) Allows configured environment proxies (e.g. HTTPS_PROXY=http://127.0.0.1:7890) AFTER the caller
//    has verified the target endpoint's DNS resolves exclusively to public IPs;
// 3) Enforces public-IP-only dialing for all direct (non-proxied) connections.
func newSafePushHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   8 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   8 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if allowProxyHost, _ := ctx.Value(proxyBypassCtxKey{}).(string); allowProxyHost != "" && strings.EqualFold(addr, allowProxyHost) {
				return dialer.DialContext(ctx, network, addr)
			}
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if ip, err := netip.ParseAddr(host); err == nil {
				if !isPublicAddr(ip) {
					return nil, errors.New("blocked non-public push destination IP")
				}
				return dialer.DialContext(ctx, network, addr)
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, errors.New("blocked push destination: no IP resolved")
			}
			for _, ip := range ips {
				if !isAllowedPushDestinationIP(host, ip) {
					return nil, errors.New("blocked push destination: non-public IP resolved")
				}
			}
			var lastErr error
			for _, ip := range ips {
				conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dErr == nil {
					return conn, nil
				}
				lastErr = dErr
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   pushHTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
