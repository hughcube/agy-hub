//go:build !windows

package takeover

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestIsPresenceLockHeldRejectsFIFOAndSymlink(t *testing.T) {
	tmp := t.TempDir()

	// 1. FIFO must return false immediately without hanging on open(O_RDONLY).
	fifo := filepath.Join(tmp, "named.pipe")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() {
		done <- IsPresenceLockHeld(fifo)
	}()
	select {
	case held := <-done:
		if held {
			t.Fatal("expected IsPresenceLockHeld=false for FIFO")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("IsPresenceLockHeld hung on FIFO")
	}

	// 2. Symlink and directory must return false.
	reg := filepath.Join(tmp, "reg.lock")
	if err := os.WriteFile(reg, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(tmp, "sym.lock")
	if err := os.Symlink(reg, sym); err != nil {
		t.Fatal(err)
	}
	if IsPresenceLockHeld(sym) {
		t.Fatal("expected IsPresenceLockHeld=false for symlink")
	}
	dir := filepath.Join(tmp, "dir.lock")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if IsPresenceLockHeld(dir) {
		t.Fatal("expected IsPresenceLockHeld=false for directory")
	}
}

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
	if sup || len(owners) != 0 {
		t.Fatalf("expected (false, nil) for symlink lockPath, got (%v, %v)", sup, owners)
	}
}

func TestInterpretLsofResult(t *testing.T) {
	realPath := filepath.Join(t.TempDir(), "test.lock")

	// Exit code 1 + empty output + no ctx error -> supported with no owners
	errExit1 := exec.Command("sh", "-c", "exit 1").Run()
	sup1, owners1 := interpretLsofResult(nil, errExit1, nil, realPath)
	if !sup1 || len(owners1) != 0 {
		t.Fatalf("expected (true, nil) for lsof exit 1 empty output, got (%v, %v)", sup1, owners1)
	}

	// Exit code 2 + empty output -> unsupported (false, nil)
	errExit2 := exec.Command("sh", "-c", "exit 2").Run()
	sup2, owners2 := interpretLsofResult(nil, errExit2, nil, realPath)
	if sup2 || owners2 != nil {
		t.Fatalf("expected (false, nil) for lsof exit 2 empty output, got (%v, %v)", sup2, owners2)
	}

	// Context timeout/cancel -> unsupported (false, nil)
	sup3, owners3 := interpretLsofResult(context.DeadlineExceeded, errExit1, []byte("p123\nn"+realPath+"\n"), realPath)
	if sup3 || owners3 != nil {
		t.Fatalf("expected (false, nil) on context error, got (%v, %v)", sup3, owners3)
	}

	// Non-ExitError (binary exec error) + empty output -> unsupported (false, nil)
	errExec := exec.Command("/nonexistent-lsof-binary-check").Run()
	sup4, owners4 := interpretLsofResult(nil, errExec, nil, realPath)
	if sup4 || owners4 != nil {
		t.Fatalf("expected (false, nil) for binary exec error, got (%v, %v)", sup4, owners4)
	}

	// Valid output -> parsed PIDs
	sup5, owners5 := interpretLsofResult(nil, nil, []byte("p4242\nn"+realPath+"\n"), realPath)
	if !sup5 || len(owners5) != 1 || owners5[0] != 4242 {
		t.Fatalf("expected (true, [4242]), got (%v, %v)", sup5, owners5)
	}
}

func TestFindLinuxLockOwnersUnreadableProcLocks(t *testing.T) {
	tmp := t.TempDir()
	lockFile := filepath.Join(tmp, "conv.lock")
	if err := os.WriteFile(lockFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Missing/unreadable /proc/locks with no /proc/<pid>/fd fallback match -> (false, nil)
	sup, owners := findLinuxLockOwners(lockFile, filepath.Join(tmp, "missing_proc_locks"), nil)
	if sup || owners != nil {
		t.Fatalf("expected (false, nil) when procLocks unreadable and no fallback match, got (%v, %v)", sup, owners)
	}

	// Readable /proc/locks matching target dev:ino -> (true, [pid])
	st, err := os.Stat(lockFile)
	if err != nil {
		t.Fatal(err)
	}
	sysSt, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		t.Skip("Stat_t unavailable")
	}
	key := fmt.Sprintf("%02x:%02x:%d", unix.Major(uint64(sysSt.Dev)), unix.Minor(uint64(sysSt.Dev)), sysSt.Ino)
	mockProcLocks := filepath.Join(tmp, "proc_locks")
	content := fmt.Sprintf("1: FLOCK ADVISORY WRITE 7788 %s 0 EOF\n", key)
	if err := os.WriteFile(mockProcLocks, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	sup2, owners2 := findLinuxLockOwners(lockFile, mockProcLocks, nil)
	if !sup2 || len(owners2) != 1 || owners2[0] != 7788 {
		t.Fatalf("expected (true, [7788]) from mock proc_locks, got (%v, %v)", sup2, owners2)
	}
}

func TestClassifyKillError(t *testing.T) {
	if got := classifyKillError(unix.EPERM); got != "permission_denied" {
		t.Fatalf("EPERM -> %q, want permission_denied", got)
	}
	if got := classifyKillError(unix.EACCES); got != "permission_denied" {
		t.Fatalf("EACCES -> %q, want permission_denied", got)
	}
	if got := classifyKillError(unix.EINVAL); got != "terminate_failed" {
		t.Fatalf("EINVAL -> %q, want terminate_failed", got)
	}
}
