package probe

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

// systemProxyLookup is an injectable hook for reading OS-level proxy settings.
var systemProxyLookup = readWindowsSystemProxy

func resolveSystemProxy(targetURL string) string {
	if systemProxyLookup == nil {
		return ""
	}
	return systemProxyLookup(targetURL)
}

// parseWindowsRegistryProxy resolves the effective proxy URL for targetURL from
// WinINET Internet Settings (ProxyServer and ProxyOverride strings).
func parseWindowsRegistryProxy(targetURL, proxyServer, proxyOverride string) string {
	ps := strings.TrimSpace(proxyServer)
	if ps == "" {
		return ""
	}
	u, err := url.Parse(targetURL)
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		scheme = "https"
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return ""
	}
	if isBypassedByWindowsProxyOverride(u, proxyOverride) {
		return ""
	}

	schemeIdx := strings.Index(ps, "://")
	eqIdx := strings.IndexByte(ps, '=')
	if eqIdx < 0 || (schemeIdx >= 0 && eqIdx > schemeIdx) {
		return normalizeProxyScheme(ps, "http")
	}

	entries := make(map[string]string)
	for _, part := range strings.FieldsFunc(ps, func(r rune) bool {
		return r == ';' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
	}) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.TrimSpace(kv[1])
		if k != "" && v != "" {
			entries[k] = v
		}
	}

	if v, ok := entries[scheme]; ok && v != "" {
		return normalizeProxyScheme(v, "http")
	}
	for _, sk := range []string{"socks", "socks5", "socks5h", "socks4", "socks4a"} {
		if v, ok := entries[sk]; ok && v != "" {
			def := "socks5h"
			if sk == "socks4" {
				def = "socks4"
			} else if sk == "socks4a" {
				def = "socks4a"
			}
			return normalizeProxyScheme(v, def)
		}
	}
	return ""
}

func isBypassedByWindowsProxyOverride(u *url.URL, proxyOverride string) bool {
	if strings.TrimSpace(proxyOverride) == "" || u == nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		scheme = "https"
	}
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

	for _, rawEntry := range strings.Split(proxyOverride, ";") {
		tok := strings.ToLower(strings.TrimSpace(rawEntry))
		if tok == "" {
			continue
		}
		if tok == "<local>" {
			if (hostIP == nil && !strings.Contains(host, ".")) || (hostIP != nil && hostIP.IsLoopback()) {
				return true
			}
			continue
		}
		if idx := strings.Index(tok, "://"); idx >= 0 {
			if tok[:idx] != scheme {
				continue
			}
			tok = tok[idx+3:]
		}
		entryPort := -1
		if strings.HasPrefix(tok, "[") {
			if end := strings.IndexByte(tok, ']'); end != -1 {
				rest := tok[end+1:]
				tok = tok[1:end]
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
		if strings.ContainsAny(tok, "*?") {
			if wildcardMatch(tok, host) {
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
		if strings.HasPrefix(tok, ".") {
			if host == tok[1:] || strings.HasSuffix(host, tok) {
				return true
			}
			continue
		}
		if host == tok {
			return true
		}
	}
	return false
}

func wildcardMatch(pattern, s string) bool {
	pIdx, sIdx := 0, 0
	starIdx, matchIdx := -1, 0
	for sIdx < len(s) {
		if pIdx < len(pattern) && (pattern[pIdx] == '?' || pattern[pIdx] == s[sIdx]) {
			pIdx++
			sIdx++
		} else if pIdx < len(pattern) && pattern[pIdx] == '*' {
			starIdx = pIdx
			matchIdx = sIdx
			pIdx++
		} else if starIdx != -1 {
			pIdx = starIdx + 1
			matchIdx++
			sIdx = matchIdx
		} else {
			return false
		}
	}
	for pIdx < len(pattern) && pattern[pIdx] == '*' {
		pIdx++
	}
	return pIdx == len(pattern)
}
