package assets

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"strings"
	"sync"

	"github.com/tdewolff/minify/v2"
	"github.com/tdewolff/minify/v2/css"
	"github.com/tdewolff/minify/v2/html"
	"github.com/tdewolff/minify/v2/js"
	mjson "github.com/tdewolff/minify/v2/json"
	"github.com/tdewolff/minify/v2/svg"
)

//go:embed privacy_guard.js
var embeddedPrivacyGuardJS []byte

//go:embed favicon.svg
var embeddedFaviconSVG []byte

// FallbackIconSVG is returned when an external icon asset cannot be fetched.
const FallbackIconSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="#8ab4f8" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M8 12h8M12 8v8"/></svg>`

var (
	minifierOnce sync.Once
	minifier     *minify.M

	iconOnce          sync.Once
	faviconMinSVG     []byte
	faviconHash8      string
	appleIconPNG      []byte
	appleIconHash8    string
	logoIconPNG       []byte
	logoIconHash8     string
	manifestJSONBytes []byte
	manifestHash8     string
)

func getMinifier() *minify.M {
	minifierOnce.Do(func() {
		m := minify.New()
		m.AddFunc("text/css", css.Minify)
		m.AddFunc("text/html", html.Minify)
		m.AddFunc("image/svg+xml", svg.Minify)
		m.AddFunc("text/javascript", js.Minify)
		m.AddFunc("application/javascript", js.Minify)
		m.AddFunc("application/json", mjson.Minify)
		minifier = m
	})
	return minifier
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
	out, err := getMinifier().Bytes("text/css", in)
	if err != nil || len(out) == 0 || len(out) > len(in) {
		return in
	}
	return out
}

// MinifyHTML minifies HTML using tdewolff/minify/v2, falling back to original on error.
func MinifyHTML(in []byte) []byte {
	if len(in) == 0 {
		return in
	}
	out, err := getMinifier().Bytes("text/html", in)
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

// generateOriginalHubIconPNG deterministically renders an original open-source geometric Hub icon PNG (no copyrighted assets).
func generateOriginalHubIconPNG(size int) []byte {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	cx := float64(size) / 2.0
	cy := float64(size) / 2.0
	rOuter := float64(size) * 0.44
	rRing := float64(size) * 0.28
	rDot := float64(size) * 0.11
	cornerR := float64(size) * 0.22

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			fx := float64(x) + 0.5
			fy := float64(y) + 0.5

			// Rounded square mask
			dxBox := math.Max(math.Abs(fx-cx)-(cx-cornerR), 0)
			dyBox := math.Max(math.Abs(fy-cy)-(cy-cornerR), 0)
			dBox := math.Hypot(dxBox, dyBox) - cornerR
			if dBox > 1.0 {
				continue
			}
			alpha := 1.0
			if dBox > 0 {
				alpha = 1.0 - dBox
			}

			// Deep obsidian-to-indigo radial gradient background
			t := (fx + fy) / (2.0 * float64(size))
			bgR := 17.0 + t*15.0
			bgG := 20.0 + t*24.0
			bgB := 34.0 + t*44.0

			dist := math.Hypot(fx-cx, fy-cy)
			// Soft indigo halo
			if dist < rOuter {
				glow := (1.0 - dist/rOuter) * 0.35
				bgR += glow * 47.0
				bgG += glow * 113.0
				bgB += glow * 227.0
			}

			// Geometric orbital ring
			ringThickness := float64(size) * 0.055
			dRing := math.Abs(dist - rRing)
			if dRing < ringThickness {
				k := 1.0 - dRing/ringThickness
				bgR = bgR*(1-k) + (96.0+t*40.0)*k
				bgG = bgG*(1-k) + (165.0+t*30.0)*k
				bgB = bgB*(1-k) + 250.0*k
			}

			// Center core node
			if dist < rDot {
				k := math.Min(1.0, (rDot-dist)*0.8)
				bgR = bgR*(1-k) + 240.0*k
				bgG = bgG*(1-k) + 246.0*k
				bgB = bgB*(1-k) + 255.0*k
			}

			// Satellite node at top-right on orbit
			sx := cx + rRing*math.Cos(-math.Pi/4)
			sy := cy + rRing*math.Sin(-math.Pi/4)
			sDist := math.Hypot(fx-sx, fy-sy)
			sRad := float64(size) * 0.075
			if sDist < sRad {
				k := math.Min(1.0, (sRad-sDist)*0.8)
				bgR = bgR*(1-k) + 56.0*k
				bgG = bgG*(1-k) + 217.0*k
				bgB = bgB*(1-k) + 169.0*k
			}

			clamp := func(v float64) uint8 {
				if v < 0 {
					return 0
				}
				if v > 255 {
					return 255
				}
				return uint8(v)
			}
			img.SetNRGBA(x, y, color.NRGBA{
				R: clamp(bgR),
				G: clamp(bgG),
				B: clamp(bgB),
				A: clamp(alpha * 255.0),
			})
		}
	}

	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

func initIcons() {
	iconOnce.Do(func() {
		faviconMinSVG = MinifySVG(embeddedFaviconSVG)
		faviconHash8 = shaHex(faviconMinSVG, 8)
		appleIconPNG = generateOriginalHubIconPNG(180)
		appleIconHash8 = shaHex(appleIconPNG, 8)
		logoIconPNG = generateOriginalHubIconPNG(192)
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
				{"src": "/__agy_assets/antigravity-logo.png?v=" + logoIconHash8, "sizes": "192x192", "type": "image/png"},
			},
		}
		mb, _ := json.Marshal(manifest)
		manifestJSONBytes = mb
		manifestHash8 = shaHex(mb, 8)
	})
}

func FaviconSVG() ([]byte, string)     { initIcons(); return faviconMinSVG, faviconHash8 }
func AppleTouchPNG() ([]byte, string)  { initIcons(); return appleIconPNG, appleIconHash8 }
func LogoPNG() ([]byte, string)        { initIcons(); return logoIconPNG, logoIconHash8 }
func ManifestJSON() ([]byte, string)   { initIcons(); return manifestJSONBytes, manifestHash8 }

// IconHeadTags returns the HTML <head> link/meta tags referencing versioned local icons & PWA manifest.
func IconHeadTags() string {
	initIcons()
	return `<link rel="icon" type="image/svg+xml" href="/__agy_assets/favicon.svg?v=` + faviconHash8 + `">` +
		`<link rel="alternate icon" type="image/png" sizes="192x192" href="/__agy_assets/antigravity-logo.png?v=` + logoIconHash8 + `">` +
		`<link rel="apple-touch-icon" sizes="180x180" href="/__agy_assets/apple-touch-icon.png?v=` + appleIconHash8 + `">` +
		`<link rel="manifest" href="/__agy_assets/manifest.webmanifest?v=` + manifestHash8 + `">` +
		`<meta name="theme-color" content="#0d0f17">` +
		`<meta name="apple-mobile-web-app-capable" content="yes">` +
		`<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">`
}

// PrivacyGuardCache compiles, minifies, pre-compresses, and optionally hot-reloads privacy_guard.js.
type PrivacyGuardCache struct {
	mu           sync.Mutex
	allowedJSON  string
	blockedJSON  string
	overridePath string
	lastMtime    int64
	lastSize     int64
	raw          []byte
	gz           []byte
	sha12        string
}

func NewPrivacyGuardCache(allowedHosts, blockedHosts []string, overridePath string) *PrivacyGuardCache {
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

// Get returns (rawJS, gzippedJS, sha12).
func (c *PrivacyGuardCache) Get() ([]byte, []byte, string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.overridePath != "" {
		if st, err := os.Stat(c.overridePath); err == nil && !st.IsDir() {
			mt := st.ModTime().UnixNano()
			sz := st.Size()
			if c.raw != nil && mt == c.lastMtime && sz == c.lastSize {
				return c.raw, c.gz, c.sha12
			}
			if b, err := os.ReadFile(c.overridePath); err == nil {
				c.compile(b)
				c.lastMtime = mt
				c.lastSize = sz
				return c.raw, c.gz, c.sha12
			}
		}
	}

	if c.raw != nil {
		return c.raw, c.gz, c.sha12
	}
	c.compile(embeddedPrivacyGuardJS)
	return c.raw, c.gz, c.sha12
}

func (c *PrivacyGuardCache) compile(tpl []byte) {
	s := string(tpl)
	s = strings.ReplaceAll(s, "__AGY_ALLOWED_HOSTS__", c.allowedJSON)
	s = strings.ReplaceAll(s, "__AGY_BLOCKED_HOSTS__", c.blockedJSON)
	// Safety: prevent accidental </script closure if ever embedded inline.
	s = strings.ReplaceAll(s, "</script", `<\/script`)
	minJS := MinifyJS([]byte(s))
	c.raw = minJS
	c.gz = GzipBest(minJS)
	c.sha12 = shaHex(minJS, 12)
}
