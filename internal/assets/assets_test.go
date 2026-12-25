package assets

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func TestPrivacyGuardHotReloadPreservesValidCacheOnBadOverride(t *testing.T) {
	dir := t.TempDir()
	ovr := filepath.Join(dir, "privacy_guard.js")
	validV1 := `function guardCheck(h){var A=__AGY_ALLOWED_HOSTS__,B=__AGY_BLOCKED_HOSTS__,v=1;return A.indexOf(h)>=0&&B.indexOf(h)<0;}function guardLog(x){var A=__AGY_ALLOWED_HOSTS__,B=__AGY_BLOCKED_HOSTS__;return A.length+B.length+x;}` + strings.Repeat("/* pad */\n", 20)
	if err := os.WriteFile(ovr, []byte(validV1), 0o600); err != nil {
		t.Fatal(err)
	}

	cache := NewPrivacyGuardCache([]string{"www.gstatic.com"}, []string{"csp.withgoogle.com"}, ovr)
	raw1, gz1, sha1 := cache.Get()
	if !strings.Contains(string(raw1), "www.gstatic.com") || len(gz1) == 0 || len(sha1) != 12 {
		t.Fatalf("unexpected initial valid compile: raw=%q sha=%q", string(raw1), sha1)
	}

	// Overwrite with corrupt file missing __AGY_BLOCKED_HOSTS__ (ensure distinct size and mtime).
	badContent := `var broken = __AGY_ALLOWED_HOSTS__;`
	if err := os.WriteFile(ovr, []byte(badContent), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(ovr, future, future)

	rawBad, gzBad, shaBad := cache.Get()
	if !bytes.Equal(rawBad, raw1) || !bytes.Equal(gzBad, gz1) || shaBad != sha1 {
		t.Fatalf("expected previous valid cache to be preserved on missing placeholder; got raw=%q sha=%q", string(rawBad), shaBad)
	}

	// Overwrite with empty file -> still preserves last valid cache.
	if err := os.WriteFile(ovr, []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	future2 := future.Add(2 * time.Second)
	_ = os.Chtimes(ovr, future2, future2)
	rawEmpty, _, shaEmpty := cache.Get()
	if !bytes.Equal(rawEmpty, raw1) || shaEmpty != sha1 {
		t.Fatalf("expected previous valid cache to be preserved on empty file")
	}

	// Overwrite with syntactically broken JS that still contains both placeholders -> must preserve last valid cache.
	syntaxErr := `var A=__AGY_ALLOWED_HOSTS__,B=__AGY_BLOCKED_HOSTS__; function (`
	if err := os.WriteFile(ovr, []byte(syntaxErr), 0o600); err != nil {
		t.Fatal(err)
	}
	future25 := future2.Add(2 * time.Second)
	_ = os.Chtimes(ovr, future25, future25)
	rawSyn, _, shaSyn := cache.Get()
	if !bytes.Equal(rawSyn, raw1) || shaSyn != sha1 {
		t.Fatalf("expected previous valid cache to be preserved on JS syntax error, got raw=%q", string(rawSyn))
	}

	// Restore valid override with new version containing literal </script> inside a string -> hot-reloads cleanly and escapes </script.
	validV2 := `var A=__AGY_ALLOWED_HOSTS__,B=__AGY_BLOCKED_HOSTS__,v=2,extra="ok</script>";`
	if err := os.WriteFile(ovr, []byte(validV2), 0o600); err != nil {
		t.Fatal(err)
	}
	future3 := future25.Add(2 * time.Second)
	_ = os.Chtimes(ovr, future3, future3)
	raw2, _, sha2 := cache.Get()
	if sha2 == sha1 || !strings.Contains(string(raw2), "extra") {
		t.Fatalf("expected hot-reload to pick up valid v2 override, got raw=%q sha=%q", string(raw2), sha2)
	}
	if bytes.Contains(bytes.ToLower(raw2), []byte("</script")) {
		t.Fatalf("minified privacy_guard.js must never contain literal </script: %q", string(raw2))
	}
}
