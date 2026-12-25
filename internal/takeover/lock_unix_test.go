//go:build !windows

package takeover

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFindOSLockOwnersRejectsSymlink(t *testing.T) {
	tmp := t.TempDir()
	realFile := filepath.Join(tmp, "real.lock")
	if err := os.WriteFile(realFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	symFile := filepath.Join(tmp, "sym.lock")
	if err := os.Symlink(realFile, symFile); err != nil {
		t.Fatal(err)
	}
	sup, owners := FindOSLockOwners(symFile, []int{os.Getpid()})
	if !sup || len(owners) != 0 {
		t.Fatalf("expected (true, nil) for symlink lockPath, got (%v, %v)", sup, owners)
	}
}
