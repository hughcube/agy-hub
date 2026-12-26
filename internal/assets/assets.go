package assets

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/tdewolff/minify/v2"
	"github.com/tdewolff/minify/v2/css"
	"github.com/tdewolff/minify/v2/html"
	"github.com/tdewolff/minify/v2/js"
	mjson "github.com/tdewolff/minify/v2/json"
	"github.com/tdewolff/minify/v2/svg"
)

//go:embed privacy_guard.js
var embeddedPrivacyGuardJS []byte

//go:embed sw.js
var embeddedServiceWorkerJS []byte

//go:embed favicon.svg
var embeddedFaviconSVG []byte

//go:embed apple-touch-icon.png
var embeddedAppleTouchPNG []byte

//go:embed antigravity-logo.png
var embeddedLogoPNG []byte

// FallbackIconSVG is returned when an external icon asset cannot be fetched.
const FallbackIconSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="#8ab4f8" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M8 12h8M12 8v8"/></svg>`

var (
	minifierOnce    sync.Once
	generalMinifier *minify.M
	htmlMinifier    *minify.M

	iconOnce          sync.Once
	faviconMinSVG     []byte
	faviconHash8      string
	appleIconPNG      []byte
	appleIconHash8    string
	logoIconPNG       []byte
	logoIconHash8     string
	manifestJSONBytes []byte
	manifestHash8     string
	swJSBytes         []byte
	swJSHash8         string
)

// safeCSSMinifyFunc wraps css.Minify while preserving Tailwind v3/v4 empty custom property declarations (`--tw-*: ;`).
func safeCSSMinifyFunc(m *minify.M, w io.Writer, r io.Reader, params map[string]string) error {
	raw, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return nil
	}
	if bytes.Contains(raw, []byte("--tw-")) && bytes.Contains(raw, []byte(": ;")) {
		_, err = w.Write(raw)
		return err
	}
	var out bytes.Buffer
	if err := css.Minify(m, &out, bytes.NewReader(raw), params); err != nil || out.Len() == 0 || out.Len() > len(raw) {
		_, err = w.Write(raw)
		return err
	}
	_, err = w.Write(out.Bytes())
	return err
}

func initMinifiers() {
	minifierOnce.Do(func() {
		gm := minify.New()
		gm.AddFunc("text/css", safeCSSMinifyFunc)
		gm.AddFunc("image/svg+xml", svg.Minify)
		gm.AddFunc("text/javascript", js.Minify)
		gm.AddFunc("application/javascript", js.Minify)
		gm.AddFunc("application/json", mjson.Minify)
		generalMinifier = gm

		// Conservative HTML minifier: preserve quotes, document/end tags, comments (protects React hydration),
		// guard inline <style> Tailwind variables, and never rewrite inline <script> bodies.
		hm := minify.New()
		hm.Add("text/html", &html.Minifier{
			KeepComments:        true,
			KeepSpecialComments: true,
			KeepDefaultAttrVals: true,
			KeepDocumentTags:    true,
			KeepEndTags:         true,
			KeepQuotes:          true,
			KeepWhitespace:      false,
		})
		hm.AddFunc("text/css", safeCSSMinifyFunc)
		htmlMinifier = hm
	})
}

func getMinifier() *minify.M {
	initMinifiers()
	return generalMinifier
}

func getHTMLMinifier() *minify.M {
	initMinifiers()
	return htmlMinifier
}

// MinifyJS minifies JavaScript using tdewolff/minify/v2, falling back to original on error.
func MinifyJS(in []byte) []byte {
	if len(in) == 0 {
		return in
	}
	out, err := getMinifier().Bytes("text/javascript", in)
	if err != nil || len(out) == 0 || len(out) > len(in) {
		return in
	}
	return out
}

// MinifyCSS minifies CSS using tdewolff/minify/v2, falling back to original on error.
func MinifyCSS(in []byte) []byte {
	if len(in) == 0 {
		return in
	}
	// Preserve Tailwind v4 empty custom property values (`--tw-*: ;`) for WebKit compatibility.
	if bytes.Contains(in, []byte("--tw-")) && bytes.Contains(in, []byte(": ;")) {
		return in
	}
	out, err := getMinifier().Bytes("text/css", in)
	if err != nil || len(out) == 0 || len(out) > len(in) {
		return in
	}
	return out
}

// MinifyHTML conservatively minifies HTML while preserving quotes, document/end tags, comments, and inline scripts.
func MinifyHTML(in []byte) []byte {
	if len(in) == 0 {
		return in
	}
	out, err := getHTMLMinifier().Bytes("text/html", in)
	if err != nil || len(out) == 0 || len(out) > len(in) {
		return in
	}
	return out
}

// MinifySVG minifies SVG using tdewolff/minify/v2, falling back to original on error.
func MinifySVG(in []byte) []byte {
	if len(in) == 0 {
		return in
	}
	out, err := getMinifier().Bytes("image/svg+xml", in)
	if err != nil || len(out) == 0 || len(out) > len(in) {
		return in
	}
	return out
}

// MinifyJSON compacts JSON using tdewolff/minify/v2, falling back to original on error.
func MinifyJSON(in []byte) []byte {
	if len(in) == 0 {
		return in
	}
	out, err := getMinifier().Bytes("application/json", in)
	if err != nil || len(out) == 0 || len(out) > len(in) {
		return in
	}
	return out
}

// GzipBest compresses data at gzip level 9; returns nil if compression does not shrink data.
func GzipBest(in []byte) []byte {
	return GzipLevel(in, gzip.BestCompression)
}

// GzipLevel compresses data at the given gzip level; returns nil if compression does not shrink data.
func GzipLevel(in []byte, level int) []byte {
	if len(in) == 0 {
		return nil
	}
	var buf bytes.Buffer
	w, err := gzip.NewWriterLevel(&buf, level)
	if err != nil {
		return nil
	}
	if _, err := w.Write(in); err != nil {
		return nil
	}
	if err := w.Close(); err != nil {
		return nil
	}
	if buf.Len() >= len(in) {
		return nil
	}
	return buf.Bytes()
}

func shaHex(b []byte, n int) string {
	s := sha256.Sum256(b)
	h := hex.EncodeToString(s[:])
	if n > len(h) {
		return h
	}
	return h[:n]
}

func initIcons() {
	iconOnce.Do(func() {
		faviconMinSVG = MinifySVG(embeddedFaviconSVG)
		faviconHash8 = shaHex(faviconMinSVG, 8)
		appleIconPNG = embeddedAppleTouchPNG
		appleIconHash8 = shaHex(appleIconPNG, 8)
		logoIconPNG = embeddedLogoPNG
		logoIconHash8 = shaHex(logoIconPNG, 8)

		manifest := map[string]any{
			"name":             "Antigravity Hub",
			"short_name":       "AGY Hub",
			"start_url":        "/",
			"display":          "standalone",
			"background_color": "#0d0f17",
			"theme_color":      "#0d0f17",
			"icons": []map[string]any{
				{"src": "/__agy_assets/favicon.svg?v=" + faviconHash8, "sizes": "any", "type": "image/svg+xml"},
				{"src": "/__agy_assets/apple-touch-icon.png?v=" + appleIconHash8, "sizes": "180x180", "type": "image/png"},
				{"src": "/__agy_assets/antigravity-logo.png?v=" + logoIconHash8, "sizes": "276x276", "type": "image/png"},
			},
		}
		mb, _ := json.Marshal(manifest)
		manifestJSONBytes = mb
		manifestHash8 = shaHex(mb, 8)
		swJSBytes = MinifyJS(embeddedServiceWorkerJS)
		swJSHash8 = shaHex(swJSBytes, 8)
	})
}

func FaviconSVG() ([]byte, string)      { initIcons(); return faviconMinSVG, faviconHash8 }
func AppleTouchPNG() ([]byte, string)   { initIcons(); return appleIconPNG, appleIconHash8 }
func LogoPNG() ([]byte, string)         { initIcons(); return logoIconPNG, logoIconHash8 }
func ManifestJSON() ([]byte, string)    { initIcons(); return manifestJSONBytes, manifestHash8 }
func ServiceWorkerJS() ([]byte, string) { initIcons(); return swJSBytes, swJSHash8 }

// IconHeadTags returns the HTML <head> link/meta tags referencing versioned local icons & PWA manifest.
func IconHeadTags() string {
	initIcons()
	return `<link rel="icon" type="image/svg+xml" href="/__agy_assets/favicon.svg?v=` + faviconHash8 + `">` +
		`<link rel="icon" type="image/png" sizes="276x276" href="/__agy_assets/antigravity-logo.png?v=` + logoIconHash8 + `">` +
		`<link rel="apple-touch-icon" sizes="180x180" href="/__agy_assets/apple-touch-icon.png?v=` + appleIconHash8 + `">` +
		`<link rel="manifest" href="/__agy_assets/manifest.webmanifest?v=` + manifestHash8 + `">` +
		`<meta name="theme-color" content="#0d0f17">` +
		`<meta name="mobile-web-app-capable" content="yes">` +
		`<meta name="apple-mobile-web-app-capable" content="yes">` +
		`<meta name="apple-mobile-web-app-title" content="Antigravity">` +
		`<meta name="apple-mobile-web-app-status-bar-style" content="black">`
}

// PrivacyGuardCache compiles, minifies, pre-compresses, and optionally hot-reloads privacy_guard.js.
type PrivacyGuardCache struct {
	mu           sync.Mutex // guards cached bundle snapshot only (never held across disk I/O or compression)
	reloadMu     sync.Mutex // serializes override file reload/compile so concurrent reloads never overwrite out of order
	allowedJSON  string
	blockedJSON  string
	overridePath string
	fromOverride bool
	lastMtime    int64
	lastSize     int64
	lastBadMtime int64
	lastBadSize  int64
	raw          []byte
	gz           []byte
	sha12        string
}

var scriptCloseTagRe = regexp.MustCompile(`(?i)</script`)

func NewPrivacyGuardCache(allowedHosts, blockedHosts []string, overridePath string) *PrivacyGuardCache {
	if allowedHosts == nil {
		allowedHosts = []string{}
	}
	if blockedHosts == nil {
		blockedHosts = []string{}
	}
	ab, _ := json.Marshal(allowedHosts)
	bb, _ := json.Marshal(blockedHosts)
	c := &PrivacyGuardCache{
		allowedJSON:  string(ab),
		blockedJSON:  string(bb),
		overridePath: strings.TrimSpace(overridePath),
	}
	c.Get()
	return c
}

// Get returns (rawJS, gzippedJS, sha12). Hot-reload disk I/O and compilation are serialized by
// reloadMu outside c.mu so concurrent readers never observe out-of-order overwrites or deleted
// override resurrection while embedded fast-path callers never wait on disk I/O.
func (c *PrivacyGuardCache) Get() ([]byte, []byte, string) {
	c.mu.Lock()
	overridePath := c.overridePath
	if overridePath == "" && c.raw != nil {
		raw, gz, sha := c.raw, c.gz, c.sha12
		c.mu.Unlock()
		return raw, gz, sha
	}
	c.mu.Unlock()

	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()

	c.mu.Lock()
	curRaw, curGZ, curSHA := c.raw, c.gz, c.sha12
	curFromOverride := c.fromOverride
	curMtime, curSize := c.lastMtime, c.lastSize
	curBadMtime, curBadSize := c.lastBadMtime, c.lastBadSize
	c.mu.Unlock()

	if overridePath != "" {
		// Single-fd non-following open (O_NOFOLLOW|O_NONBLOCK / FILE_FLAG_OPEN_REPARSE_POINT) eliminates TOCTOU & FIFO hang.
		f, oerr := openRegularNoFollow(overridePath)
		if oerr != nil {
			if os.IsNotExist(oerr) {
				if curFromOverride {
					// Override file was deleted: reset cache so we cleanly fall back to embeddedPrivacyGuardJS.
					c.mu.Lock()
					if c.fromOverride {
						c.raw = nil
						c.gz = nil
						c.sha12 = ""
						c.fromOverride = false
						c.lastMtime = 0
						c.lastSize = 0
						c.lastBadMtime = 0
						c.lastBadSize = 0
					}
					c.mu.Unlock()
					curRaw = nil
				}
			} else {
				slog.Warn("failed to open privacy_guard.js override; keeping last valid bundle", "path", overridePath, "error", oerr)
			}
		} else {
			st, serr := f.Stat()
			if serr != nil || !st.Mode().IsRegular() {
				_ = f.Close()
				slog.Warn("invalid privacy_guard.js override fd; keeping last valid bundle", "path", overridePath, "error", serr)
			} else {
				mt := st.ModTime().UnixNano()
				sz := st.Size()
				// Short-circuit both unchanged active override AND unchanged bad override (even when active bundle is embedded fallback).
				if curRaw != nil && ((curFromOverride && mt == curMtime && sz == curSize) || (mt == curBadMtime && sz == curBadSize)) {
					_ = f.Close()
					return curRaw, curGZ, curSHA
				}
				const maxGuardBytes = 4 * 1024 * 1024
				b, rerr := io.ReadAll(io.LimitReader(f, maxGuardBytes+1))
				_ = f.Close()
				if rerr != nil || len(b) > maxGuardBytes {
					c.mu.Lock()
					c.lastBadMtime = mt
					c.lastBadSize = sz
					c.mu.Unlock()
					slog.Warn("failed to read privacy_guard.js override; keeping last valid bundle", "path", overridePath, "error", rerr)
				} else if raw, gz, sha12, cerr := c.compileChecked(b); cerr != nil {
					c.mu.Lock()
					c.lastBadMtime = mt
					c.lastBadSize = sz
					c.mu.Unlock()
					slog.Warn("invalid privacy_guard.js override; keeping last valid bundle", "path", overridePath, "error", cerr)
				} else {
					c.mu.Lock()
					c.raw = raw
					c.gz = gz
					c.sha12 = sha12
					c.fromOverride = true
					c.lastMtime = mt
					c.lastSize = sz
					c.lastBadMtime = 0
					c.lastBadSize = 0
					c.mu.Unlock()
					return raw, gz, sha12
				}
			}
		}
	}

	if curRaw != nil {
		return curRaw, curGZ, curSHA
	}
	raw, gz, sha12, err := c.compileChecked(embeddedPrivacyGuardJS)
	if err != nil {
		raw, gz, sha12 = c.compileFallback(embeddedPrivacyGuardJS)
	}
	c.mu.Lock()
	if c.raw == nil {
		c.raw = raw
		c.gz = gz
		c.sha12 = sha12
		c.fromOverride = false
	}
	outRaw, outGZ, outSHA := c.raw, c.gz, c.sha12
	c.mu.Unlock()
	return outRaw, outGZ, outSHA
}

func (c *PrivacyGuardCache) compileChecked(tpl []byte) ([]byte, []byte, string, error) {
	if len(bytes.TrimSpace(tpl)) == 0 {
		return nil, nil, "", errors.New("privacy_guard.js template is empty")
	}
	if !utf8.Valid(tpl) {
		return nil, nil, "", errors.New("privacy_guard.js template is not valid UTF-8")
	}
	s := string(tpl)
	if !strings.Contains(s, "__AGY_ALLOWED_HOSTS__") || !strings.Contains(s, "__AGY_BLOCKED_HOSTS__") {
		return nil, nil, "", errors.New("privacy_guard.js missing required host placeholders")
	}
	s = strings.ReplaceAll(s, "__AGY_ALLOWED_HOSTS__", c.allowedJSON)
	s = strings.ReplaceAll(s, "__AGY_BLOCKED_HOSTS__", c.blockedJSON)
	if strings.Contains(s, "__AGY_ALLOWED_HOSTS__") || strings.Contains(s, "__AGY_BLOCKED_HOSTS__") {
		return nil, nil, "", errors.New("privacy_guard.js placeholder replacement incomplete")
	}
	// Strictly validate JS syntax via minifier; never silently accept broken override files.
	minJS, err := getMinifier().Bytes("text/javascript", []byte(s))
	if err != nil {
		return nil, nil, "", fmt.Errorf("privacy_guard.js JS syntax/minify error: %w", err)
	}
	if len(minJS) == 0 {
		return nil, nil, "", errors.New("minified privacy_guard.js is empty")
	}
	// Safety: prevent accidental </script closure after minification (minifier unescapes \/ inside strings).
	minJS = scriptCloseTagRe.ReplaceAll(minJS, []byte(`<\/script`))
	if scriptCloseTagRe.Match(minJS) {
		return nil, nil, "", errors.New("minified privacy_guard.js contains forbidden </script sequence")
	}
	return minJS, GzipBest(minJS), shaHex(minJS, 12), nil
}

func (c *PrivacyGuardCache) compileFallback(tpl []byte) ([]byte, []byte, string) {
	s := string(tpl)
	s = strings.ReplaceAll(s, "__AGY_ALLOWED_HOSTS__", c.allowedJSON)
	s = strings.ReplaceAll(s, "__AGY_BLOCKED_HOSTS__", c.blockedJSON)
	minJS := MinifyJS([]byte(s))
	minJS = scriptCloseTagRe.ReplaceAll(minJS, []byte(`<\/script`))
	return minJS, GzipBest(minJS), shaHex(minJS, 12)
}
