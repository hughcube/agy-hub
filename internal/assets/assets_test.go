package assets

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"
)

func TestPrivacyGuardMinificationAndGzip(t *testing.T) {
	cache := NewPrivacyGuardCache([]string{"www.gstatic.com"}, []string{"csp.withgoogle.com"}, "")
	raw, gz, sha12 := cache.Get()
	if len(raw) == 0 || len(gz) == 0 || len(sha12) != 12 {
		t.Fatalf("invalid privacy_guard compile output: raw=%d gz=%d sha12=%q", len(raw), len(gz), sha12)
	}
	if len(gz) >= len(raw) {
		t.Fatalf("expected gzipped privacy_guard to be smaller than raw (%d vs %d)", len(gz), len(raw))
	}
	if strings.Contains(string(raw), "__AGY_ALLOWED_HOSTS__") || strings.Contains(string(raw), "</script") {
		t.Fatalf("template placeholder or unsafe </script remained in compiled privacy_guard.js")
	}
	gr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	dec, err := io.ReadAll(gr)
	if err != nil || !bytes.Equal(dec, raw) {
		t.Fatalf("gzip roundtrip mismatch")
	}
}

func TestOriginalIconsGenerated(t *testing.T) {
	svg, h1 := FaviconSVG()
	png1, h2 := AppleTouchPNG()
	png2, h3 := LogoPNG()
	man, h4 := ManifestJSON()
	if len(svg) == 0 || len(h1) != 8 || !bytes.Contains(svg, []byte("<svg")) {
		t.Fatal("invalid favicon svg")
	}
	if !bytes.HasPrefix(png1, []byte{0x89, 'P', 'N', 'G'}) || len(h2) != 8 {
		t.Fatal("invalid apple-touch-icon png")
	}
	if !bytes.HasPrefix(png2, []byte{0x89, 'P', 'N', 'G'}) || len(h3) != 8 {
		t.Fatal("invalid logo png")
	}
	if !bytes.Contains(man, []byte("Antigravity Hub")) || len(h4) != 8 {
		t.Fatal("invalid manifest")
	}
}
