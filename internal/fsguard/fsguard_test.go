package fsguard

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestAtomicWriteAndReadRegularNoFollow(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "sub", "data.json")
	payload := []byte(`{"ok":true}`)

	if err := AtomicWriteFile(dst, payload, 0o600); err != nil {
		t.Fatalf("AtomicWriteFile failed: %v", err)
	}
	got, err := ReadRegularFileNoFollow(dst, 1024)
	if err != nil {
		t.Fatalf("ReadRegularFileNoFollow failed: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("got %q, want %q", got, payload)
	}

	// Enforce maxBytes rejection.
	if _, err := ReadRegularFileNoFollow(dst, 4); err == nil {
		t.Fatalf("expected maxBytes error, got nil")
	}
}

func TestIsUnsafeLinkDetectsHardlinkAndSymlink(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(realFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	hard := filepath.Join(dir, "hard.txt")
	if err := os.Link(realFile, hard); err == nil {
		if !IsUnsafeLink(hard, true) {
			t.Fatalf("expected IsUnsafeLink(hard, true) == true")
		}
		if IsUnsafeLink(hard, false) {
			t.Fatalf("expected IsUnsafeLink(hard, false) == false")
		}
	}

	// Ancestor symlink test (skip if OS privilege disallows symlink creation on Windows).
	realDir := filepath.Join(dir, "realdir")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(dir, "linkdir")
	if err := os.Symlink(realDir, linkDir); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation not permitted in this Windows environment: %v", err)
		}
		t.Fatalf("os.Symlink failed: %v", err)
	}
	nested := filepath.Join(linkDir, "nested", "target.txt")
	if !IsUnsafeLink(nested, false) {
		t.Fatalf("expected IsUnsafeLink to detect ancestor symlink for %s", nested)
	}
	if err := AtomicWriteFile(nested, []byte("x"), 0o600); err == nil {
		t.Fatalf("expected AtomicWriteFile to reject ancestor symlink")
	}
}

func TestIsUnsafeLinkWindowsJunctionAndDot(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows NTFS junction test")
	}
	dir := t.TempDir()
	realDir := filepath.Join(dir, "realdir")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	juncDir := filepath.Join(dir, "juncdir")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", juncDir, realDir).CombinedOutput(); err != nil {
		t.Skipf("mklink /J unavailable: %v (%s)", err, string(out))
	}
	nested := filepath.Join(juncDir, "sub", "config.json")
	if !IsUnsafeLink(nested, false) {
		t.Fatalf("expected IsUnsafeLink to detect ancestor NTFS junction for %s", nested)
	}
	if err := AtomicWriteFile(nested, []byte("{}"), 0o600); err == nil {
		t.Fatalf("expected AtomicWriteFile to reject ancestor NTFS junction")
	}
	// Verify "." resolves via filepath.Abs rather than short-circuiting.
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(oldWD) }()
	if err := os.Chdir(juncDir); err != nil {
		t.Fatal(err)
	}
	if !IsUnsafeLink(".", false) {
		t.Fatalf("expected IsUnsafeLink(\".\", false) to detect junction CWD")
	}
}
