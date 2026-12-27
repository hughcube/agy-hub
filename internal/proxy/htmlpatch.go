package proxy

import (
	"bytes"
	"compress/gzip"
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hughcube/agy-hub/internal/assets"
	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/fsguard"
	"github.com/hughcube/agy-hub/internal/probe"
)

const (
	PatchRev             = "p4"
	MaxRewriteBodyBytes  = 32 * 1024 * 1024
	MaxDiskUpstreamFiles = 8
	MaxDiskUpstreamBytes = 32 * 1024 * 1024
)

const htmlSkipRawBlock = `<!--.*?-->|<script\b(?:"[^"]*"|'[^']*'|[^>"'])*>.*?</script\s*>|<style\b(?:"[^"]*"|'[^']*'|[^>"'])*>.*?</style\s*>`

var (
	csrfJSONRe           = regexp.MustCompile(`("csrfToken"\s*:\s*)(?:"(?:\\.|[^"\\])*"|null)`)
	appConfigStartRe     = regexp.MustCompile(`window\.__APP_CONFIG__\s*=\s*\{`)
	appVersionEmptyRe    = regexp.MustCompile(`("appVersion"\s*:\s*)(?:""|null)`)
	googleFontsCSSURLRe  = regexp.MustCompile(`(?:https?:)?//fonts\.googleapis\.com/css2?\?`)
	cspReportDirectiveRe = regexp.MustCompile(`(?i)(?:^|;\s*)(?:report-uri|report-to)\s+[^;]*`)

	// Quote-aware HTML attribute span so '>' inside quoted values (like inline SVG data URIs) never truncates a tag,
	// while skipping HTML comments, <script>...</script>, and <style>...</style> blocks.
	htmlHeadOpenRe       = regexp.MustCompile(`(?is)` + htmlSkipRawBlock + `|<head\b(?:"[^"]*"|'[^']*'|[^>"'])*>`)
	htmlHeadCloseRe      = regexp.MustCompile(`(?is)` + htmlSkipRawBlock + `|</head\s*>`)
	htmlFaviconRe        = regexp.MustCompile(`(?is)` + htmlSkipRawBlock + `|<link\b(?:"[^"]*"|'[^']*'|[^>"'])*\brel\s*=\s*(?:"(?:shortcut\s+)?icon"|'(?:shortcut\s+)?icon'|icon\b)(?:"[^"]*"|'[^']*'|[^>"'])*>`)
	htmlCharsetRe        = regexp.MustCompile(`(?is)<!--.*?-->|<style\b(?:"[^"]*"|'[^']*'|[^>"'])*>.*?</style\s*>|<script\b|<meta\b(?:"[^"]*"|'[^']*'|[^>"'])*\bcharset\s*=(?:"[^"]*"|'[^']*'|[^>"'])*>`)
	htmlCharsetNoHeadRe  = regexp.MustCompile(`(?is)<!--.*?-->|<style\b(?:"[^"]*"|'[^']*'|[^>"'])*>.*?</style\s*>|<script\b|<body\b|<meta\b(?:"[^"]*"|'[^']*'|[^>"'])*\bcharset\s*=(?:"[^"]*"|'[^']*'|[^>"'])*>`)
	htmlViewportMetaRe   = regexp.MustCompile(`(?is)` + htmlSkipRawBlock + `|<meta\b(?:"[^"]*"|'[^']*'|[^>"'])*\bname\s*=\s*(?:"viewport"|'viewport'|viewport\b)(?:"[^"]*"|'[^']*'|[^>"'])*>`)
	viewportFitCoverRe   = regexp.MustCompile(`(?i)\bviewport-fit\s*=\s*cover\b`)
	htmlAnyLinkTagRe     = regexp.MustCompile(`(?is)` + htmlSkipRawBlock + `|<link\b(?:"[^"]*"|'[^']*'|[^>"'])*>`)
	htmlHintRelRe        = regexp.MustCompile(`(?is)\brel\s*=\s*(?:"(?:preconnect|dns-prefetch|preload|prefetch)"|'(?:preconnect|dns-prefetch|preload|prefetch)'|(?:preconnect|dns-prefetch|preload|prefetch)\b)`)
	htmlExtHrefRe        = regexp.MustCompile(`(?is)\bhref\s*=\s*(?:"(?:https?:)?//[^"]*"|'(?:https?:)?//[^']*'|(?:https?:)?//[^\s>]+)`)
	htmlDoctypeRootRe    = regexp.MustCompile(`(?is)^(?:\xef\xbb\xbf|\s|<!--.*?-->|<!DOCTYPE\b[^>]*>|<html\b(?:"[^"]*"|'[^']*'|[^>"'])*>)*`)
	safeHubStateHeaderRe = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)

	mainJSTelemetryPatches = [][2][]byte{
		{[]byte("REPORTING_ENABLED:!0"), []byte("REPORTING_ENABLED:!1")},
		{[]byte("https://csp.withgoogle.com/csp/lcreport/"), []byte("http://127.0.0.1:0/__agy_assets/noop/")},
	}
	mainJSStaticPrefixes = [][2][]byte{
		{[]byte("https://www.gstatic.com/external_hosted/"), []byte("/__agy_ext_raw/www.gstatic.com/external_hosted/")},
		{[]byte("https://www.gstatic.com/images/branding/productlogos/"), []byte("/__agy_ext_raw/www.gstatic.com/images/branding/productlogos/")},
		{[]byte("https://www.gstatic.com/antigravity/logos/"), []byte("/__agy_ext_raw/www.gstatic.com/antigravity/logos/")},
		{[]byte("https://www.gstatic.com/vertexaisearch/"), []byte("/__agy_ext_raw/www.gstatic.com/vertexaisearch/")},
		{[]byte("https://fonts.gstatic.com/s/"), []byte("/__agy_ext_raw/fonts.gstatic.com/s/")},
	}

	cachedUpstreamStaticCSS = map[string]bool{
		"/jetbox.css":            true,
		"/compiled_tailwind.css": true,
	}
	cachedI18nAllowedMimes = map[string]bool{
		"application/json":         true,
		"text/javascript":          true,
		"application/javascript":   true,
		"application/x-javascript": true,
	}
)

// StripCSPReportDirectives removes report-uri / report-to directives from upstream CSP headers.
func StripCSPReportDirectives(val string) string {
	cleaned := strings.TrimSpace(cspReportDirectiveRe.ReplaceAllString(val, ""))
	cleaned = strings.Trim(cleaned, "; ")
	return cleaned
}

// BuildStrictCSP builds the zero-Google CSP header, adding ws/wss connect-src for reqHost:reqPort if present.
func BuildStrictCSP(reqHost, reqPort string) string {
	const base = "default-src 'self' data: blob:; script-src 'self' 'unsafe-inline' 'unsafe-eval' blob:; style-src 'self' 'unsafe-inline' data:; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' data: blob:; media-src 'self' data: blob:; frame-src 'self' data: blob:; frame-ancestors 'none'; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; form-action 'self'"
	h := strings.TrimSpace(reqHost)
	if h == "" {
		return base
	}
	hp := h
	if strings.Contains(h, ":") && !strings.HasPrefix(h, "[") {
		hp = "[" + h + "]"
	}
	if reqPort != "" {
		hp += ":" + reqPort
	}
	return strings.Replace(base, "connect-src 'self' data: blob:; ", fmt.Sprintf("connect-src 'self' data: blob: ws://%s wss://%s; ", hp, hp), 1)
}

// PatchMainJS applies the 3-step zero-Google patch to /main.js and /prism_bundle.js.
func PatchMainJS(body []byte) []byte {
	out := replaceGoogleFontsCSSURLs(body)
	for _, p := range mainJSTelemetryPatches {
		out = bytes.ReplaceAll(out, p[0], p[1])
	}
	for _, p := range mainJSStaticPrefixes {
		out = bytes.ReplaceAll(out, p[0], p[1])
	}
	return out
}

func replaceGoogleFontsCSSURLs(data []byte) []byte {
	var out bytes.Buffer
	pos := 0
	for {
		loc := googleFontsCSSURLRe.FindIndex(data[pos:])
		if loc == nil {
			out.Write(data[pos:])
			break
		}
		start := pos + loc[0]
		out.Write(data[pos:start])
		end := scanGoogleFontsURLEnd(data, pos+loc[1])
		out.WriteString("/__agy_assets/empty.css")
		pos = end
	}
	return out.Bytes()
}

func scanGoogleFontsURLEnd(data []byte, i int) int {
	n := len(data)
	for i < n {
		b := data[i]
		// Handle JS template literal interpolation ${...}
		if b == '$' && i+1 < n && data[i+1] == '{' {
			i += 2
			depth := 1
			var quote byte
			for i < n && depth > 0 {
				c := data[i]
				if quote != 0 {
					if c == '\\' && i+1 < n {
						i += 2
						continue
					}
					if c == quote {
						quote = 0
					}
					i++
					continue
				}
				switch c {
				case '"', '\'', '`':
					quote = c
				case '{':
					depth++
				case '}':
					depth--
				}
				i++
			}
			continue
		}
		if b == '"' || b == '\'' || b == '`' || b == '\\' || b == ')' || b == '\r' || b == '\n' || b == '\t' || b == ' ' || b == '}' {
			break
		}
		i++
	}
	return i
}

// InjectCSRFTokenHTML injects sessionToken into window.__APP_CONFIG__ (balanced braces) without regex $ expansion.
func InjectCSRFTokenHTML(body []byte, sess string) ([]byte, bool) {
	if sess == "" {
		return body, false
	}
	jb, _ := json.Marshal(sess)
	jb = bytes.ReplaceAll(jb, []byte("</"), []byte(`<\/`))

	replaceFirstLiteral := func(src []byte) ([]byte, bool) {
		loc := csrfJSONRe.FindSubmatchIndex(src)
		if loc == nil || len(loc) < 4 {
			return src, false
		}
		var out bytes.Buffer
		out.Grow(len(src) + len(jb))
		out.Write(src[:loc[3]])
		out.Write(jb)
		out.Write(src[loc[1]:])
		return out.Bytes(), true
	}

	if loc := appConfigStartRe.FindIndex(body); loc != nil {
		absStart := loc[1] - 1
		if absEnd := findBalancedBraceEnd(body, absStart); absEnd > absStart {
			if newBlock, ok := replaceFirstLiteral(body[absStart:absEnd]); ok {
				var out bytes.Buffer
				out.Grow(len(body) + len(jb))
				out.Write(body[:absStart])
				out.Write(newBlock)
				out.Write(body[absEnd:])
				return out.Bytes(), true
			}
			// Balanced window.__APP_CONFIG__ object found without csrfToken: never fall through to global HTML.
			return body, false
		}
	}

	// Never inject sessionToken into arbitrary HTML documents lacking window.__APP_CONFIG__.
	return body, false
}

func findBalancedBraceEnd(data []byte, start int) int {
	n := len(data)
	if start < 0 || start >= n || data[start] != '{' {
		return -1
	}
	depth := 0
	var quote byte
	var tplExprDepths []int
	for i := start; i < n; i++ {
		c := data[i]
		if quote != 0 {
			if c == '\\' && i+1 < n {
				i++
				continue
			}
			if quote == '`' && c == '$' && i+1 < n && data[i+1] == '{' {
				tplExprDepths = append(tplExprDepths, depth)
				depth++
				quote = 0
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '/' && i+1 < n {
			if data[i+1] == '/' {
				nl := bytes.IndexByte(data[i+2:], '\n')
				if nl == -1 {
					return -1
				}
				i += 2 + nl
				continue
			}
			if data[i+1] == '*' {
				endC := bytes.Index(data[i+2:], []byte("*/"))
				if endC == -1 {
					return -1
				}
				i += 2 + endC + 1
				continue
			}
		}
		switch c {
		case '"', '\'', '`':
			quote = c
		case '{':
			depth++
		case '}':
			depth--
			if len(tplExprDepths) > 0 && depth == tplExprDepths[len(tplExprDepths)-1] {
				tplExprDepths = tplExprDepths[:len(tplExprDepths)-1]
				quote = '`'
			} else if depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

// InjectAppVersionHTML fills an empty/null appVersion inside window.__APP_CONFIG__
// with the live agy --hub server version so worker scripts (?v=<appVersion>) get
// versioned cache-busting URLs without risking stale caches across Hub upgrades.
func InjectAppVersionHTML(body []byte, appVer string) []byte {
	ver := strings.TrimSpace(appVer)
	if ver == "" {
		return body
	}
	jb, _ := json.Marshal(ver)
	jb = bytes.ReplaceAll(jb, []byte("</"), []byte(`<\/`))

	if loc := appConfigStartRe.FindIndex(body); loc != nil {
		absStart := loc[1] - 1
		absEnd := findBalancedBraceEnd(body, absStart)
		if absEnd <= absStart {
			return body
		}
		block := body[absStart:absEnd]
		aloc := appVersionEmptyRe.FindSubmatchIndex(block)
		if aloc == nil || len(aloc) < 4 {
			return body
		}
		var out bytes.Buffer
		out.Grow(len(body) + len(jb))
		out.Write(body[:absStart])
		out.Write(block[:aloc[3]])
		out.Write(jb)
		out.Write(block[aloc[1]:])
		out.Write(body[absEnd:])
		return out.Bytes()
	}
	return body
}

// NormalizeContentType converts non-standard upstream "image/svg" into standard "image/svg+xml".
func NormalizeContentType(ct string) string {
	trimmed := strings.TrimSpace(ct)
	low := strings.ToLower(trimmed)
	if low == "image/svg" {
		return "image/svg+xml"
	}
	if strings.HasPrefix(low, "image/svg;") {
		return "image/svg+xml" + trimmed[len("image/svg"):]
	}
	return ct
}

// hasUnsafeEncodedPath iteratively URL-decodes up to 8 rounds (failing closed if still not converged)
// and checks every round including the final decoded result for backslashes, control chars, or dot-dot segments.
func hasUnsafeEncodedPath(rawPath string) (string, bool) {
	check := func(s string) bool {
		if strings.Contains(s, `\`) {
			return true
		}
		for i := 0; i < len(s); i++ {
			if s[i] < 0x20 || s[i] == 0x7F {
				return true
			}
		}
		for _, seg := range strings.Split(s, "/") {
			if seg == ".." {
				return true
			}
		}
		return false
	}
	decoded := rawPath
	converged := false
	for round := 0; round < 8; round++ {
		if check(decoded) {
			return decoded, true
		}
		next, err := url.PathUnescape(decoded)
		if err != nil {
			return decoded, true
		}
		if next == decoded {
			converged = true
			break
		}
		decoded = next
	}
	if !converged || check(decoded) {
		return decoded, true
	}
	return decoded, false
}

// CanonicalVersionedPath constructs a canonical cache key and upstream request path with properly escaped ?v=.
func CanonicalVersionedPath(reqPath, vVal string) string {
	return reqPath + "?" + url.Values{"v": {vVal}}.Encode()
}

// IsArtifactPath reports whether rawPath (or its cleaned/iteratively URL-decoded form) targets /static/artifacts/.
func IsArtifactPath(rawPath string) bool {
	matchesArtifact := func(p string) bool {
		if p == "" {
			return false
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		cleaned := strings.ToLower(path.Clean(p))
		return cleaned == "/static/artifacts" || strings.HasPrefix(cleaned, "/static/artifacts/")
	}
	if matchesArtifact(rawPath) {
		return true
	}
	decoded, unsafe := hasUnsafeEncodedPath(rawPath)
	return unsafe || matchesArtifact(decoded)
}

// PassthroughStaticCacheControl returns a safe Cache-Control policy for read-only static assets
// served through the passthrough branch (never touching HTML, RPCs, or /static/artifacts/).
// Worker scripts receive immutable caching only when ?v= matches the live hubVer (anti-cache-poisoning).
func PassthroughStaticCacheControl(reqPath, rawQuery string, status int, hubVer string) string {
	if status != 200 || reqPath == "" {
		return ""
	}
	if IsArtifactPath(reqPath) {
		return ""
	}

	// Tier 2: Worker scripts coupled to main.js (?v=<appVersion> injected from live hub version).
	switch reqPath {
	case "/audio_processor.js", "/diff_worker.js", "/workers/shiki_worker.js":
		hv := strings.TrimSpace(hubVer)
		if qs, err := url.ParseQuery(rawQuery); err == nil {
			v := strings.TrimSpace(qs.Get("v"))
			if v != "" && hv != "" && v == hv {
				return "public, max-age=31536000, immutable"
			}
		}
		return "public, max-age=3600, stale-while-revalidate=86400"
	}

	// Tier 3: Unversioned read-only icons, Prism grammars, and bundled notification audio.
	// Preserves upstream ETag/Last-Modified so edge Nginx can renew asynchronously via 304.
	if strings.HasPrefix(reqPath, "/symbols-icons/") ||
		strings.HasPrefix(reqPath, "/prism/") ||
		strings.HasPrefix(reqPath, "/voices/") ||
		(strings.HasPrefix(reqPath, "/antigravity") && strings.HasSuffix(strings.ToLower(reqPath), ".mp3")) {
		return "public, max-age=86400, stale-while-revalidate=604800"
	}
	return ""
}

// PatchIndexHTML performs CSRF injection, appVersion injection, viewport-fit cleanup,
// external hint removal, icon/PWA tags, and privacy_guard.js injection.
func PatchIndexHTML(body []byte, sess, guardSHA12 string, hubVer ...string) []byte {
	patched, injected := InjectCSRFTokenHTML(body, sess)
	if len(hubVer) > 0 && strings.TrimSpace(hubVer[0]) != "" {
		patched = InjectAppVersionHTML(patched, hubVer[0])
	}

	var hashLiteral string
	if sess == "" {
		hashLiteral = `""`
	} else if !injected {
		hashLiteral = `null`
	} else {
		sum := sha256.Sum256([]byte(sess))
		hashLiteral = `"` + hex.EncodeToString(sum[:])[:8] + `"`
	}
	csrfBootTag := fmt.Sprintf(`<script>window.__AGY_CSRF_HASH__=%s;</script>`, hashLiteral)
	guardTag := fmt.Sprintf(`<script src="/__agy_assets/privacy_guard.js?v=%s"></script>`, guardSHA12)
	injectSnippet := csrfBootTag + guardTag

	// Find <head>...</head> skipping HTML comments, <script>, and <style> blocks.
	headOpenStart, headOpenEnd := -1, -1
	for _, m := range htmlHeadOpenRe.FindAllIndex(patched, -1) {
		if isSkippedRawHTMLBlock(patched[m[0]:m[1]]) {
			continue
		}
		headOpenStart, headOpenEnd = m[0], m[1]
		break
	}

	if headOpenStart != -1 {
		headCloseStart := -1
		for _, m := range htmlHeadCloseRe.FindAllIndex(patched[headOpenEnd:], -1) {
			tok := patched[headOpenEnd+m[0] : headOpenEnd+m[1]]
			if isSkippedRawHTMLBlock(tok) {
				continue
			}
			headCloseStart = headOpenEnd + m[0]
			break
		}
		if headCloseStart != -1 {
			headInner := patched[headOpenEnd:headCloseStart]
			headInner = replaceViewportFitCover(headInner)
			headInner = stripExternalHintLinks(headInner)
			headInner = replaceFaviconLinks(headInner, []byte(assets.IconHeadTags()))
			headInner = injectIntoHeadPrefix(headInner, []byte(injectSnippet), false)

			var out bytes.Buffer
			out.Write(patched[:headOpenEnd])
			out.Write(headInner)
			out.Write(patched[headCloseStart:])
			return assets.MinifyHTML(out.Bytes())
		}
	}

	// Fallback for HTML without <head> (stop before <body> so head scripts are never pushed into body)
	patched = replaceViewportFitCover(patched)
	patched = stripExternalHintLinks(patched)
	prefixEnd := 0
	if m := htmlDoctypeRootRe.FindIndex(patched); m != nil {
		prefixEnd = m[1]
	}
	rest := injectIntoHeadPrefix(patched[prefixEnd:], []byte(injectSnippet), true)
	var out bytes.Buffer
	out.Write(patched[:prefixEnd])
	out.Write(rest)
	return assets.MinifyHTML(out.Bytes())
}

func hasPrefixFoldASCII(b []byte, prefix string) bool {
	if len(b) < len(prefix) {
		return false
	}
	return strings.EqualFold(string(b[:len(prefix)]), prefix)
}

func isSkippedRawHTMLBlock(tok []byte) bool {
	return bytes.HasPrefix(tok, []byte("<!--")) ||
		hasPrefixFoldASCII(tok, "<script") ||
		hasPrefixFoldASCII(tok, "<style")
}

func replaceViewportFitCover(data []byte) []byte {
	return htmlViewportMetaRe.ReplaceAllFunc(data, func(tag []byte) []byte {
		if isSkippedRawHTMLBlock(tag) {
			return tag
		}
		return viewportFitCoverRe.ReplaceAll(tag, []byte("viewport-fit=auto"))
	})
}

func stripExternalHintLinks(data []byte) []byte {
	return htmlAnyLinkTagRe.ReplaceAllFunc(data, func(tag []byte) []byte {
		if isSkippedRawHTMLBlock(tag) {
			return tag
		}
		if htmlHintRelRe.Match(tag) && htmlExtHrefRe.Match(tag) {
			return nil
		}
		return tag
	})
}

func replaceFaviconLinks(headInner, iconTags []byte) []byte {
	replaced := false
	res := htmlFaviconRe.ReplaceAllFunc(headInner, func(match []byte) []byte {
		if isSkippedRawHTMLBlock(match) {
			return match
		}
		if !replaced {
			replaced = true
			return iconTags
		}
		return nil
	})
	if !replaced {
		res = append(res, iconTags...)
	}
	return res
}

func injectIntoHeadPrefix(headInner, snippet []byte, stopAtBody bool) []byte {
	scanLen := min(len(headInner), 2048)
	sub := headInner[:scanLen]
	re := htmlCharsetRe
	if stopAtBody {
		re = htmlCharsetNoHeadRe
	}
	for _, m := range re.FindAllIndex(sub, -1) {
		tok := sub[m[0]:m[1]]
		if bytes.HasPrefix(tok, []byte("<!--")) || hasPrefixFoldASCII(tok, "<style") {
			continue
		}
		if hasPrefixFoldASCII(tok, "<script") || (stopAtBody && hasPrefixFoldASCII(tok, "<body")) {
			break
		}
		// Insert right after <meta charset=...>
		var out bytes.Buffer
		out.Write(headInner[:m[1]])
		out.Write(snippet)
		out.Write(headInner[m[1]:])
		return out.Bytes()
	}
	var out bytes.Buffer
	out.WriteString(`<meta charset="utf-8">`)
	out.Write(snippet)
	out.Write(headInner)
	return out.Bytes()
}

// SanitizeHubStateHeader strips unsafe characters from hubState before emitting it in X-Agy-Hub-State.
func SanitizeHubStateHeader(hubState string) string {
	s := safeHubStateHeaderRe.ReplaceAllString(strings.TrimSpace(hubState), "")
	if s == "" {
		return "unknown"
	}
	return s
}

// IsCacheableUpstreamStaticPath checks /jetbox.css, /compiled_tailwind.css, and /i18n/* with non-empty ?v=.
func IsCacheableUpstreamStaticPath(rawPath, rawQuery string) (isCSS bool, isI18n bool, ok bool) {
	if rawQuery == "" {
		return false, false, false
	}
	qs, err := url.ParseQuery(rawQuery)
	if err != nil || strings.TrimSpace(qs.Get("v")) == "" {
		return false, false, false
	}
	decoded, unsafe := hasUnsafeEncodedPath(rawPath)
	if unsafe || strings.ContainsAny(decoded, "?#") || strings.ContainsAny(rawPath, "?#") {
		return false, false, false
	}
	if cachedUpstreamStaticCSS[rawPath] {
		return true, false, true
	}
	if strings.HasPrefix(rawPath, "/i18n/") && len(rawPath) > len("/i18n/") {
		return false, true, true
	}
	return false, false, false
}

// UpstreamStaticCache stores pre-compressed static files (patched main.js/prism_bundle.js + CSS/i18n).
type UpstreamStaticCache struct {
	mu            sync.Mutex
	diskMu        sync.Mutex
	maxEntries    int
	maxBytes      int64
	maxEntryBytes int64
	curBytes      int64
	lruList       *list.List
	lruMap        map[string]*list.Element
	diskBaseDir   string
}

type staticCacheEntry struct {
	key  string
	raw  []byte
	gz   []byte
	ct   string
	size int64
}

func NewUpstreamStaticCache(maxEntries int, maxBytes int64, diskBaseDir string) *UpstreamStaticCache {
	return &UpstreamStaticCache{
		maxEntries:  maxEntries,
		maxBytes:    maxBytes,
		lruList:     list.New(),
		lruMap:      map[string]*list.Element{},
		diskBaseDir: diskBaseDir,
	}
}

func (c *UpstreamStaticCache) Get(key string) *staticCacheEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.lruMap[key]; ok {
		c.lruList.MoveToFront(el)
		return el.Value.(*staticCacheEntry)
	}
	return nil
}

// SetMaxEntryBytes caps the maximum combined raw+gz size of a single entry admitted to the memory LRU
// so one oversized asset cannot evict all other cached static files.
func (c *UpstreamStaticCache) SetMaxEntryBytes(limit int64) {
	c.mu.Lock()
	c.maxEntryBytes = limit
	c.mu.Unlock()
}

func (c *UpstreamStaticCache) Put(key, ct string, raw, gz []byte) *staticCacheEntry {
	ent := &staticCacheEntry{key: key, ct: ct, raw: raw, gz: gz, size: int64(len(raw) + len(gz))}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.maxEntryBytes > 0 && ent.size > c.maxEntryBytes {
		return ent
	}
	if el, ok := c.lruMap[key]; ok {
		old := el.Value.(*staticCacheEntry)
		c.curBytes -= old.size
		el.Value = ent
		c.curBytes += ent.size
		c.lruList.MoveToFront(el)
	} else {
		el := c.lruList.PushFront(ent)
		c.lruMap[key] = el
		c.curBytes += ent.size
	}
	for c.lruList.Len() > c.maxEntries || c.curBytes > c.maxBytes {
		back := c.lruList.Back()
		if back == nil {
			break
		}
		old := back.Value.(*staticCacheEntry)
		c.lruList.Remove(back)
		delete(c.lruMap, old.key)
		c.curBytes -= old.size
	}
	return ent
}

func sanitizeCacheVerToken(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	mapped := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, trimmed)
	if mapped == "." || mapped == ".." {
		return "_" + mapped
	}
	return mapped
}

func (c *UpstreamStaticCache) DiskPath(ver, key string) string {
	if c.diskBaseDir == "" {
		return ""
	}
	safeVer := sanitizeCacheVerToken(ver)
	if safeVer != "" && strings.HasPrefix(safeVer, "v_") {
		// Prevent collision with query-derived fallback buckets (v_*) pruned by SaveDiskGZ.
		safeVer = "ver_" + safeVer
	}
	if safeVer == "" {
		if idx := strings.IndexByte(key, '?'); idx >= 0 {
			if qs, err := url.ParseQuery(key[idx+1:]); err == nil {
				if sv := sanitizeCacheVerToken(qs.Get("v")); sv != "" {
					safeVer = "v_" + sv
				}
			}
		}
	}
	if safeVer == "" {
		safeVer = "default"
	}
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(c.diskBaseDir, "upstream", safeVer, PatchRev+"__"+hex.EncodeToString(sum[:])[:12]+".gz")
}

func (c *UpstreamStaticCache) LoadDiskGZ(ver, key string) []byte {
	p := c.DiskPath(ver, key)
	if p == "" {
		return nil
	}
	c.diskMu.Lock()
	b, err := fsguard.ReadRegularFileNoFollow(p, MaxRewriteBodyBytes)
	c.diskMu.Unlock()
	if err != nil {
		return nil
	}
	return b
}

// LoadDiskUnpacked reads a disk-cached .gz entry and decompresses it for both gzip and non-gzip clients.
func (c *UpstreamStaticCache) LoadDiskUnpacked(ver, key string) (raw, gz []byte, ok bool) {
	gz = c.LoadDiskGZ(ver, key)
	if len(gz) == 0 {
		return nil, nil, false
	}
	gr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, nil, false
	}
	defer gr.Close()
	raw, err = io.ReadAll(io.LimitReader(gr, MaxRewriteBodyBytes+1))
	if err != nil || int64(len(raw)) > MaxRewriteBodyBytes {
		return nil, nil, false
	}
	return raw, gz, true
}

func (c *UpstreamStaticCache) SaveDiskGZ(ver, key string, gz []byte) {
	p := c.DiskPath(ver, key)
	if p == "" || len(gz) == 0 {
		return
	}
	verDir := filepath.Dir(p)
	keepBase := filepath.Base(p)
	sum := sha256.Sum256([]byte(key))
	keySuffix := "__" + hex.EncodeToString(sum[:])[:12] + ".gz"
	upRoot := filepath.Dir(verDir)
	verName := filepath.Base(verDir)

	c.diskMu.Lock()
	defer c.diskMu.Unlock()

	if err := os.MkdirAll(verDir, 0o700); err != nil {
		return
	}
	if err := atomicWriteBytes(p, gz); err != nil {
		return
	}

	// Remove older PatchRev files for the same key in the current version directory.
	if entries, err := os.ReadDir(verDir); err == nil {
		for _, de := range entries {
			if de.IsDir() || strings.HasPrefix(de.Name(), ".") {
				continue
			}
			if strings.HasSuffix(de.Name(), keySuffix) && de.Name() != keepBase {
				_ = os.Remove(filepath.Join(verDir, de.Name()))
			}
		}
	}

	// Remove obsolete version subdirectories:
	// - When an authoritative server version is active, prune all other version directories.
	// - When using a query-derived fallback bucket (v_*), prune only other v_* fallback directories
	//   so disk usage stays bounded without erasing authoritative server-version caches.
	authoritativeVer := sanitizeCacheVerToken(ver) != ""
	if verName != "default" && verName != "unknown" {
		if dirs, err := os.ReadDir(upRoot); err == nil {
			for _, d := range dirs {
				if !d.IsDir() || d.Name() == verName {
					continue
				}
				if authoritativeVer || strings.HasPrefix(d.Name(), "v_") {
					_ = os.RemoveAll(filepath.Join(upRoot, d.Name()))
				}
			}
		}
	}

	// Enforce per-version file count (<= 8) and byte budget (<= 32MB) by mtime.
	c.pruneVerDirLocked(verDir, keepBase)
}

func (c *UpstreamStaticCache) pruneVerDirLocked(verDir, keepBase string) {
	entries, err := os.ReadDir(verDir)
	if err != nil {
		return
	}
	type diskEntry struct {
		name  string
		mtime time.Time
		size  int64
	}
	var files []diskEntry
	var total int64
	for _, de := range entries {
		if de.IsDir() || strings.HasPrefix(de.Name(), ".") || !strings.HasSuffix(de.Name(), ".gz") {
			continue
		}
		info, err := de.Info()
		if err != nil {
			continue
		}
		files = append(files, diskEntry{
			name:  de.Name(),
			mtime: info.ModTime(),
			size:  info.Size(),
		})
		total += info.Size()
	}
	if len(files) <= MaxDiskUpstreamFiles && total <= MaxDiskUpstreamBytes {
		return
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].mtime.Before(files[j].mtime)
	})
	kept := len(files)
	for _, f := range files {
		if kept <= MaxDiskUpstreamFiles && total <= MaxDiskUpstreamBytes {
			break
		}
		if f.name == keepBase {
			continue
		}
		if os.Remove(filepath.Join(verDir, f.name)) == nil {
			total -= f.size
			kept--
		}
	}
}

// BuildWaitingResponse renders the 503 waiting page (HTML or JSON) when `agy --hub` is not ready.
func BuildWaitingResponse(wantHTML bool, hubState string, ps probe.Status, reqHost, reqPort string) (ct string, body []byte) {
	if !wantHTML {
		probeObj := map[string]any{
			"state":          ps.State,
			"consecutive_ok": ps.Streak,
			"required_ok":    ps.Required,
			"elapsed_secs":   ps.ElapsedSecs,
		}
		if ps.URL != "" {
			probeObj["url"] = config.RedactSecrets(ps.URL)
		}
		if ps.LastError != "" {
			probeObj["last_error"] = config.RedactSecrets(ps.LastError)
		}
		b, _ := json.Marshal(map[string]any{
			"error":     "hub_not_ready",
			"hub_state": hubState,
			"probe":     probeObj,
		})
		return "application/json; charset=utf-8", b
	}

	badgeCls := "warn"
	badgeTxt := "正在启动"
	heading := "正在启动 Antigravity"
	desc := "守护进程正在初始化，就绪后将自动进入。"
	switch hubState {
	case "waiting_network", "probe_timeout":
		badgeTxt = "等待网络"
		heading = "正在等待网络就绪"
		desc = "正在持续检测网络连通性，稳定后将自动启动并进入，也可点击“立即启动”跳过等待。"
	case "soft_restarting", "restarting":
		badgeTxt = "平滑重启"
		heading = "正在刷新 Antigravity"
		desc = "本地服务正在平滑重启，就绪后将自动进入。"
	case "host_offline":
		badgeCls = ""
		badgeTxt = "服务离线"
		heading = "正在等待 Antigravity 上线"
		desc = "本机守护进程未启动、处于休眠或反向隧道正在重连，就绪后将自动进入。"
	}

	badgeAttr := "badge"
	if badgeCls != "" {
		badgeAttr = "badge " + badgeCls
	}
	canStartNow := hubState == "waiting_network" || hubState == "probe_timeout"
	startHidden := ` hidden`
	checkBtnCls := "pri"
	if canStartNow {
		startHidden = ""
		checkBtnCls = "sec"
	}
	stateText := hubState
	if stateText == "" {
		stateText = "starting"
	}
	checksText := "—"
	checksHidden := ` hidden`
	barWidth := 0
	if ps.Required > 0 {
		checksText = fmt.Sprintf("%d/%d", ps.Streak, ps.Required)
		checksHidden = ""
		barWidth = ps.Streak * 100 / ps.Required
		if barWidth > 100 {
			barWidth = 100
		}
		if barWidth < 0 {
			barWidth = 0
		}
	}
	elapsedText := "—"
	elapsedHidden := ` hidden`
	if ps.ElapsedSecs > 0 {
		elapsedText = fmt.Sprintf("%.1fs", ps.ElapsedSecs)
		elapsedHidden = ""
	}
	errText := ""
	errHidden := ` hidden`
	if ps.LastError != "" {
		errText = config.RedactSecrets(ps.LastError)
		errHidden = ""
	}

	rawHTML := fmt.Sprintf(`<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#0d0f17" media="(prefers-color-scheme: dark)">
<meta name="theme-color" content="#f8fafc" media="(prefers-color-scheme: light)">
<noscript><meta http-equiv="refresh" content="3"></noscript>
<title>%s — Antigravity</title>
<style>
:root{
  color-scheme:dark light;
  --bg:#0d0f17;
  --card:#141724;
  --card-border:rgba(255,255,255,.08);
  --card-shadow:0 20px 56px rgba(0,0,0,.5);
  --surface:rgba(255,255,255,.035);
  --surface-border:rgba(255,255,255,.07);
  --fg:#e5e7eb;
  --fg-muted:#9ca3af;
  --fg-subtle:#6b7280;
  --code:#cbd5e1;
  --accent:#2678f5;
  --accent-hi:#4ca2ff;
  --sec-bg:rgba(255,255,255,.06);
  --sec-hover:rgba(255,255,255,.11);
  --sec-border:rgba(255,255,255,.1);
  --track:rgba(255,255,255,.08);
  --warn-fg:#60a5fa;--warn-bg:rgba(38,120,245,.14);--warn-bd:rgba(76,162,255,.3);--warn-dot:#4ca2ff;
  --amber-fg:#fbbf24;--amber-bg:rgba(245,158,11,.13);--amber-bd:rgba(245,158,11,.3);--amber-dot:#f59e0b;
  --ok-fg:#34d399;--ok-bg:rgba(16,185,129,.13);--ok-bd:rgba(16,185,129,.32);--ok-dot:#10b981;
}
@media (prefers-color-scheme: light){
  :root{
    --bg:#f8fafc;
    --card:#ffffff;
    --card-border:rgba(15,23,42,.08);
    --card-shadow:0 16px 40px rgba(15,23,42,.08);
    --surface:#f8fafc;
    --surface-border:rgba(15,23,42,.07);
    --fg:#0f172a;
    --fg-muted:#475569;
    --fg-subtle:#64748b;
    --code:#1e293b;
    --sec-bg:#f1f5f9;
    --sec-hover:#e2e8f0;
    --sec-border:rgba(15,23,42,.1);
    --track:rgba(15,23,42,.08);
    --warn-fg:#1d4ed8;--warn-bg:rgba(38,120,245,.1);--warn-bd:rgba(38,120,245,.25);--warn-dot:#2678f5;
    --amber-fg:#b45309;--amber-bg:rgba(245,158,11,.12);--amber-bd:rgba(245,158,11,.28);--amber-dot:#d97706;
    --ok-fg:#047857;--ok-bg:rgba(16,185,129,.12);--ok-bd:rgba(16,185,129,.28);--ok-dot:#059669;
  }
}
*{box-sizing:border-box}
body{margin:0;min-height:100dvh;display:grid;place-items:center;background:var(--bg);color:var(--fg);font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;padding:calc(env(safe-area-inset-top,0px) + 20px) 16px calc(env(safe-area-inset-bottom,0px) + 20px)}
.card{width:min(440px,100%%);background:var(--card);border:1px solid var(--card-border);border-radius:18px;padding:24px;box-shadow:var(--card-shadow)}
.head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:16px}
.brand{display:inline-flex;align-items:center;gap:9px;font-size:14px;font-weight:600;color:var(--fg);letter-spacing:-.01em}
.brand svg{width:22px;height:22px;flex:none}
.badge{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:500;color:var(--amber-fg);background:var(--amber-bg);border:1px solid var(--amber-bd);border-radius:999px;padding:3px 10px}
.badge.warn{color:var(--warn-fg);background:var(--warn-bg);border-color:var(--warn-bd)}
.badge.ok{color:var(--ok-fg);background:var(--ok-bg);border-color:var(--ok-bd)}
.dot{width:6px;height:6px;border-radius:50%%;background:var(--amber-dot);animation:pulse 1.5s ease-in-out infinite}
.badge.warn .dot{background:var(--warn-dot)}
.badge.ok .dot{background:var(--ok-dot);animation:none}
@keyframes pulse{0%%,100%%{opacity:1;transform:scale(1)}50%%{opacity:.35;transform:scale(.85)}}
h1{margin:0 0 6px;font-size:18px;font-weight:600;letter-spacing:-.015em}
.desc{margin:0;font-size:13px;color:var(--fg-muted);line-height:1.6}
.meta{margin-top:16px;padding:12px 14px;border-radius:12px;background:var(--surface);border:1px solid var(--surface-border);display:grid;gap:8px;font-size:12.5px}
.row{display:flex;align-items:baseline;justify-content:space-between;gap:12px}
.row[hidden]{display:none}
.k{color:var(--fg-muted);flex:none}
.v{color:var(--code);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;text-align:right;word-break:break-all}
.bar{height:3px;border-radius:999px;background:var(--track);overflow:hidden;margin-top:2px}
.bar[hidden]{display:none}
.bar>i{display:block;height:100%%;background:linear-gradient(90deg,var(--accent),var(--accent-hi));border-radius:999px;transition:width .35s ease}
.log{margin-top:10px;font-size:12px;color:var(--fg-muted);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;line-height:1.5;word-break:break-word}
.acts{display:flex;gap:8px;margin-top:18px}
button{flex:1;display:inline-flex;align-items:center;justify-content:center;border-radius:10px;padding:9px 10px;font-size:13px;font-weight:500;cursor:pointer;white-space:nowrap;transition:opacity .15s,background .15s,filter .15s;-webkit-tap-highlight-color:transparent}
button[hidden]{display:none}
.pri{border:0;background:var(--accent);color:#fff}
.pri:hover{filter:brightness(1.08)}
.pri:disabled{opacity:.6;cursor:wait}
.sec{background:var(--sec-bg);color:var(--fg);border:1px solid var(--sec-border)}
.sec:hover{background:var(--sec-hover)}
.sec:disabled{opacity:.6;cursor:wait}
.hint{margin-top:14px;font-size:11.5px;color:var(--fg-subtle);text-align:center}
</style>
</head>
<body>
<div class="card">
  <div class="head">
    <div class="brand">
      <svg viewBox="0 0 96 96" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
        <defs>
          <linearGradient id="ag_g" x1="16" y1="16" x2="84" y2="86" gradientUnits="userSpaceOnUse">
            <stop offset="0%%" stop-color="#34A853"/>
            <stop offset="35%%" stop-color="#FBBC05"/>
            <stop offset="68%%" stop-color="#EA4335"/>
            <stop offset="100%%" stop-color="#4285F4"/>
          </linearGradient>
        </defs>
        <g transform="translate(-7.738 -8.945)">
          <path d="M89.6992 93.695C94.3659 97.195 101.366 94.8617 94.9492 88.445C75.6992 69.7783 79.7825 18.445 55.8659 18.445C31.9492 18.445 36.0325 69.7783 16.7825 88.445C9.78251 95.445 17.3658 97.195 22.0325 93.695C40.1159 81.445 38.9492 59.8617 55.8659 59.8617C72.7825 59.8617 71.6159 81.445 89.6992 93.695Z" fill="url(#ag_g)"/>
        </g>
      </svg>
      <span>Antigravity</span>
    </div>
    <div class="%s" id="badge"><span class="dot"></span><span id="badgeTxt">%s</span></div>
  </div>
  <h1 id="title">%s</h1>
  <p class="desc" id="desc">%s</p>
  <div class="meta">
    <div class="row"><span class="k">Hub 状态</span><code class="v" id="mState">%s</code></div>
    <div class="row" id="rowChecks"%s><span class="k">网络拨测</span><code class="v" id="mChecks">%s</code></div>
    <div class="bar" id="barWrap"%s><i id="barFill" style="width:%d%%"></i></div>
    <div class="row" id="rowElapsed"%s><span class="k">已等待</span><code class="v" id="mElapsed">%s</code></div>
    <div class="row" id="rowErr"%s><span class="k">最近错误</span><code class="v" id="mErr">%s</code></div>
  </div>
  <div class="log" id="st">准备开始探测 /__agy_health …</div>
  <div class="acts">
    <button type="button" class="pri" id="btnStart"%s>立即启动</button>
    <button type="button" class="%s" id="btnCheck">立即探测</button>
    <button type="button" class="sec" id="btnReload">刷新页面</button>
  </div>
  <div class="hint" id="hint">每 3 秒自动探测一次 · 就绪后自动进入</div>
</div>
<script>
(function(){
  var INTERVAL = 3;
  var tries = 0, countdown = INTERVAL, busy = false, starting = false, done = false, timer = null;
  var st = document.getElementById('st');
  var hint = document.getElementById('hint');
  var badge = document.getElementById('badge');
  var badgeTxt = document.getElementById('badgeTxt');
  var titleEl = document.getElementById('title');
  var descEl = document.getElementById('desc');
  var mState = document.getElementById('mState');
  var rowChecks = document.getElementById('rowChecks');
  var mChecks = document.getElementById('mChecks');
  var barWrap = document.getElementById('barWrap');
  var barFill = document.getElementById('barFill');
  var rowElapsed = document.getElementById('rowElapsed');
  var mElapsed = document.getElementById('mElapsed');
  var rowErr = document.getElementById('rowErr');
  var mErr = document.getElementById('mErr');
  var btnStart = document.getElementById('btnStart');
  var btnCheck = document.getElementById('btnCheck');
  var btnReload = document.getElementById('btnReload');

  function setBadge(cls, txt) {
    badge.className = 'badge' + (cls ? ' ' + cls : '');
    badgeTxt.textContent = txt;
  }

  function setStartVisible(show) {
    if (!btnStart) return;
    btnStart.hidden = !show;
    btnCheck.className = show ? 'sec' : 'pri';
    if (!show) {
      starting = false;
      btnStart.disabled = false;
      btnStart.textContent = '立即启动';
    }
  }

  function applyState(state) {
    mState.textContent = state || 'unknown';
    if (state === 'host_offline') {
      setBadge('', '服务离线');
      setStartVisible(false);
      titleEl.textContent = '正在等待 Antigravity 上线';
      descEl.textContent = '本机守护进程未启动、处于休眠或反向隧道正在重连，就绪后将自动进入。';
    } else if (state === 'waiting_network' || state === 'probe_timeout') {
      setBadge('warn', '等待网络');
      setStartVisible(true);
      titleEl.textContent = '正在等待网络就绪';
      descEl.textContent = '正在持续检测网络连通性，稳定后将自动启动并进入，也可点击“立即启动”跳过等待。';
    } else if (state === 'soft_restarting' || state === 'restarting') {
      setBadge('warn', '平滑重启');
      setStartVisible(false);
      titleEl.textContent = '正在刷新 Antigravity';
      descEl.textContent = '本地服务正在平滑重启，就绪后将自动进入。';
    } else {
      setBadge('warn', '正在启动');
      setStartVisible(false);
      titleEl.textContent = '正在启动 Antigravity';
      descEl.textContent = '守护进程正在初始化，就绪后将自动进入。';
    }
  }

  function updateProbe(p) {
    if (p && p.required_ok > 0 && p.state !== 'skipped' && p.state !== 'ready') {
      var cur = p.consecutive_ok || 0;
      rowChecks.hidden = false;
      barWrap.hidden = false;
      mChecks.textContent = cur + '/' + p.required_ok;
      barFill.style.width = Math.max(0, Math.min(100, Math.round(cur * 100 / p.required_ok))) + '%%';
    } else {
      rowChecks.hidden = true;
      barWrap.hidden = true;
    }
    if (p && p.elapsed_secs > 0 && p.state !== 'skipped') {
      rowElapsed.hidden = false;
      mElapsed.textContent = Number(p.elapsed_secs).toFixed(1) + 's';
    } else {
      rowElapsed.hidden = true;
    }
    if (p && p.last_error) {
      rowErr.hidden = false;
      mErr.textContent = p.last_error;
    } else {
      rowErr.hidden = true;
    }
  }

  function updateHint() {
    if (done) return;
    hint.textContent = (busy ? '正在探测…' : ('将在 ' + countdown + ' 秒后自动探测')) + ' · 已尝试 ' + tries + ' 次';
  }

  function startNow() {
    if (starting || done || !btnStart || btnStart.hidden) return;
    starting = true;
    btnStart.disabled = true;
    btnStart.textContent = '正在启动…';
    var ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var abortTmr = ac ? setTimeout(function(){ try { ac.abort(); } catch(e){} }, 5000) : null;

    fetch('/__agy_probe/skip', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'X-Agy-Action': 'skip-probe' },
      signal: ac ? ac.signal : undefined
    })
      .then(function(r){
        if (abortTmr) clearTimeout(abortTmr);
        if (r.ok) {
          applyState('starting');
          updateProbe(null);
          st.textContent = '已跳过网络拨测，正在立即启动服务…';
          setTimeout(function(){ if (!done) probe(); }, 450);
          return;
        }
        if (r.status === 409) {
          setStartVisible(false);
          probe();
          return;
        }
        starting = false;
        btnStart.disabled = false;
        btnStart.textContent = '立即启动';
        st.textContent = '立即启动请求失败 (HTTP ' + r.status + ')，请稍后重试';
      })
      .catch(function(){
        if (abortTmr) clearTimeout(abortTmr);
        starting = false;
        if (btnStart && !btnStart.hidden) {
          btnStart.disabled = false;
          btnStart.textContent = '立即启动';
        }
        st.textContent = '立即启动请求未能到达服务，请检查网络后重试';
      });
  }

  function probe() {
    if (busy || done) return;
    busy = true;
    btnCheck.disabled = true;
    tries++;
    countdown = INTERVAL;
    updateHint();
    var t0 = Date.now();
    var ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var abortTmr = ac ? setTimeout(function(){ try { ac.abort(); } catch(e){} }, 4000) : null;

    fetch('/__agy_health', { cache: 'no-store', signal: ac ? ac.signal : undefined })
      .then(function(r){
        if (abortTmr) clearTimeout(abortTmr);
        var ms = Date.now() - t0;
        if (r.ok) {
          done = true;
          if (timer) clearInterval(timer);
          setBadge('ok', '已连接');
          setStartVisible(false);
          mState.textContent = 'running';
          rowErr.hidden = true;
          st.textContent = '服务已就绪 (' + ms + 'ms)，正在自动进入…';
          hint.textContent = '即将自动刷新页面';
          setTimeout(function(){ location.reload(); }, 250);
          return;
        }
        return r.json().catch(function(){ return null; }).then(function(d){
          if (d && d.hub_state === 'host_offline') {
            applyState('host_offline');
            updateProbe(null);
            st.textContent = '第 ' + tries + ' 次探测 (' + ms + 'ms)：网关正常，等待本机隧道连接 (HTTP ' + r.status + ')';
          } else if (d && d.hub_state) {
            applyState(d.hub_state);
            updateProbe(d.probe || null);
            st.textContent = '第 ' + tries + ' 次探测 (' + ms + 'ms)：本机已在线，等待服务就绪 (HTTP ' + r.status + ')';
          } else {
            setBadge('', '等待恢复');
            setStartVisible(false);
            updateProbe(null);
            st.textContent = '第 ' + tries + ' 次探测 (' + ms + 'ms)：上游暂不可用 (HTTP ' + r.status + ')';
          }
        });
      })
      .catch(function(){
        if (abortTmr) clearTimeout(abortTmr);
        setBadge('', '网络不可达');
        st.textContent = '第 ' + tries + ' 次探测：无法连接服务，请检查网络或稍后重试';
      })
      .then(function(){
        if (done) return;
        busy = false;
        btnCheck.disabled = false;
        countdown = INTERVAL;
        updateHint();
      });
  }

  if (btnStart) btnStart.onclick = function(){ startNow(); };
  btnCheck.onclick = function(){ probe(); };
  btnReload.onclick = function(){ location.reload(); };
  document.addEventListener('visibilitychange', function(){
    if (!document.hidden && !busy && !done) probe();
  });

  setTimeout(probe, 600);
  timer = setInterval(function(){
    if (busy || done) return;
    countdown--;
    if (countdown <= 0) {
      probe();
    } else {
      updateHint();
    }
  }, 1000);
})();
</script>
</body>
</html>`,
		html.EscapeString(heading),
		badgeAttr,
		html.EscapeString(badgeTxt),
		html.EscapeString(heading),
		html.EscapeString(desc),
		html.EscapeString(stateText),
		checksHidden,
		html.EscapeString(checksText),
		checksHidden,
		barWidth,
		elapsedHidden,
		html.EscapeString(elapsedText),
		errHidden,
		html.EscapeString(errText),
		startHidden,
		checkBtnCls,
	)
	_ = reqHost
	_ = reqPort
	return "text/html; charset=utf-8", assets.MinifyHTML([]byte(rawHTML))
}
