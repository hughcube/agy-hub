//go:build !windows

package keys

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestReadAndLockKeyRejectFIFOAndHardlinkUnix(t *testing.T) {
	tmp := t.TempDir()

	// 1. FIFO must be rejected without hanging by both ReadPrivateKeySafe and LockKeyACL.
	fifo := filepath.Join(tmp, "key.fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() {
		_, errRead := ReadPrivateKeySafe(fifo)
		errLock := LockKeyACL(fifo, false)
		done <- (errRead != nil && errLock != nil)
	}()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("expected ReadPrivateKeySafe and LockKeyACL to reject FIFO")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadPrivateKeySafe / LockKeyACL hung on FIFO")
	}

	// 2. Hardlink must be rejected by LockKeyACL.
	orig := filepath.Join(tmp, "orig.key")
	if err := os.WriteFile(orig, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	hard := filepath.Join(tmp, "hard.key")
	if err := os.Link(orig, hard); err != nil {
		t.Fatal(err)
	}
	if err := LockKeyACL(hard, false); err == nil {
		t.Fatal("expected LockKeyACL to reject hardlinked private key")
	}
}
