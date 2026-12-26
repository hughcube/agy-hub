//go:build !windows

package assets

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPrivacyGuardCacheRejectsFIFOAndAncestorSymlink(t *testing.T) {
	tmp := t.TempDir()

	// 1. FIFO override must fall back to embedded bundle immediately without hanging.
	fifo := filepath.Join(tmp, "guard.fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan []byte, 1)
	go func() {
		cache := NewPrivacyGuardCache([]string{"www.gstatic.com"}, []string{"accounts.google.com"}, fifo)
		raw, _, _ := cache.Get()
		done <- raw
	}()
	select {
	case raw := <-done:
		if len(raw) == 0 {
			t.Fatal("expected embedded fallback bundle when override is FIFO")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("PrivacyGuardCache.Get hung on FIFO override")
	}

	// 2. Ancestor directory symlink must be rejected (falling back to embedded bundle).
	realDir := filepath.Join(tmp, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	overrideBody := `var __marker="SHOULD_NOT_LOAD"; var H=__AGY_ALLOWED_HOSTS__; var B=__AGY_BLOCKED_HOSTS__;`
	if err := os.WriteFile(filepath.Join(realDir, "guard.js"), []byte(overrideBody), 0o600); err != nil {
		t.Fatal(err)
	}
	symDir := filepath.Join(tmp, "symdir")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatal(err)
	}
	cacheSym := NewPrivacyGuardCache([]string{"www.gstatic.com"}, []string{"accounts.google.com"}, filepath.Join(symDir, "guard.js"))
	rawSym, _, _ := cacheSym.Get()
	if strings.Contains(string(rawSym), "SHOULD_NOT_LOAD") {
		t.Fatal("expected PrivacyGuardCache to reject override under symlinked ancestor directory")
	}
}
