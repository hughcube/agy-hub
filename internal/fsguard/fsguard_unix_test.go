//go:build !windows

package fsguard

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOpenRegularNoFollowRejectsFIFO(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "named.pipe")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	errCh := make(chan error, 1)
	go func() {
		_, err := ReadRegularFileNoFollow(fifo, 1024)
		errCh <- err
	}()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected ReadRegularFileNoFollow to reject FIFO")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadRegularFileNoFollow hung on FIFO")
	}
}

func TestIsUnsafeLinkFailClosedOnEACCES(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses 0000 directory permissions")
	}
	dir := filepath.Join(t.TempDir(), "noaccess")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(dir, "secret.json")
	if err := os.WriteFile(child, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	if !IsUnsafeLink(child, false) {
		t.Fatalf("expected IsUnsafeLink to fail closed (true) on EACCES for %s", child)
	}
}

func TestDarwinSystemRootLinksAndAtomicMode(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "secret.txt")
	if err := AtomicWriteFile(dst, []byte("hello"), 0o600); err != nil {
		t.Fatalf("AtomicWriteFile failed: %v", err)
	}
	fi, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected mode 0600, got %04o", fi.Mode().Perm())
	}

	if runtime.GOOS == "darwin" {
		for _, root := range []string{"/tmp", "/var", "/etc"} {
			probePath := filepath.Join(root, "agy-nonexistent-fsguard-probe-12345")
			if IsUnsafeLink(probePath, false) {
				t.Fatalf("expected macOS system root link %s to be allowed", probePath)
			}
		}
		// User-created symlink inside /tmp must still be rejected.
		realDir := filepath.Join(dir, "real")
		_ = os.MkdirAll(realDir, 0o700)
		sym := filepath.Join(dir, "usersym")
		if err := os.Symlink(realDir, sym); err != nil {
			t.Fatal(err)
		}
		if !IsUnsafeLink(filepath.Join(sym, "file.txt"), false) {
			t.Fatal("expected user symlink under /tmp/TempDir to be rejected on macOS")
		}
	}
}
