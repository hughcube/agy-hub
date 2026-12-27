//go:build !windows

package takeover

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hughcube/agy-hub/internal/procutil"
)

func TestTakeoverLockHelperProcess(t *testing.T) {
	mode := os.Getenv("GO_WANT_TAKEOVER_LOCK_HELPER")
	if mode == "" {
		return
	}
	lockPath := os.Getenv("AGY_TEST_LOCK_FILE")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open failed: %v\n", err)
		os.Exit(2)
	}
	defer f.Close()

	switch mode {
	case "flock":
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			fmt.Fprintf(os.Stderr, "flock failed: %v\n", err)
			os.Exit(3)
		}
	case "fcntl":
		fl := unix.Flock_t{
			Type:   unix.F_WRLCK,
			Whence: int16(os.SEEK_SET),
			Start:  0,
			Len:    1,
		}
		if err := unix.FcntlFlock(f.Fd(), unix.F_SETLK, &fl); err != nil {
			fmt.Fprintf(os.Stderr, "fcntl failed: %v\n", err)
			os.Exit(4)
		}
	default:
		os.Exit(5)
	}
	_, _ = fmt.Fprintln(os.Stdout, "LOCKED")
	time.Sleep(30 * time.Second)
	os.Exit(0)
}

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

	// Exit code 2 + non-empty partial/unrelated output -> MUST still fail closed (false, nil)
	sup2b, owners2b := interpretLsofResult(nil, errExit2, []byte("p9999\nn/tmp/other.lock\n"), realPath)
	if sup2b || owners2b != nil {
		t.Fatalf("expected (false, nil) for lsof exit 2 with non-empty output, got (%v, %v)", sup2b, owners2b)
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

func startLockHelper(t *testing.T, mode, lockPath string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestTakeoverLockHelperProcess$")
	cmd.Env = append(os.Environ(),
		"GO_WANT_TAKEOVER_LOCK_HELPER="+mode,
		"AGY_TEST_LOCK_FILE="+lockPath,
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start lock helper (%s): %v", mode, err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	ready := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		if sc.Scan() {
			ready <- sc.Text()
		} else {
			ready <- ""
		}
	}()
	select {
	case line := <-ready:
		if line != "LOCKED" {
			t.Fatalf("lock helper (%s) failed to signal LOCKED, got %q", mode, line)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for lock helper (%s) to acquire lock", mode)
	}
	return cmd
}

func TestRealCrossProcessFlockAndFindOSLockOwners(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "presence.lock")
	if err := os.WriteFile(lockPath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if IsPresenceLockHeld(lockPath) {
		t.Fatal("expected unlocked file to report IsPresenceLockHeld=false")
	}

	cmd := startLockHelper(t, "flock", lockPath)
	childPID := cmd.Process.Pid

	if !IsPresenceLockHeld(lockPath) {
		t.Fatalf("expected IsPresenceLockHeld=true while child %d holds flock", childPID)
	}

	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		sup, owners := FindOSLockOwners(lockPath, []int{childPID})
		if !sup {
			// On Linux containers with OverlayFS dev mismatch, findLinuxLockOwners intentionally fails closed;
			// only treat unsupported as fatal on macOS where lsof should succeed when available.
			if runtime.GOOS == "darwin" {
				if _, err := exec.LookPath("lsof"); err == nil {
					t.Fatalf("expected FindOSLockOwners to succeed on macOS with lsof, got sup=false")
				}
			}
		} else if !slices.Contains(owners, childPID) {
			t.Fatalf("expected FindOSLockOwners on %s to include child PID %d, got %v", runtime.GOOS, childPID, owners)
		}
	}

	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if IsPresenceLockHeld(lockPath) {
		t.Fatal("expected IsPresenceLockHeld=false after lock holder exited")
	}
}

func TestRealCrossProcessFcntlRecordLock(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "fcntl.lock")
	if err := os.WriteFile(lockPath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := startLockHelper(t, "fcntl", lockPath)
	if !IsPresenceLockHeld(lockPath) {
		t.Fatalf("expected IsPresenceLockHeld=true while child %d holds fcntl F_WRLCK", cmd.Process.Pid)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if IsPresenceLockHeld(lockPath) {
		t.Fatal("expected IsPresenceLockHeld=false after fcntl holder exited")
	}
}

func TestIsUnsafeLinkPathUnixEACCESAndTerminateVerifiedGuard(t *testing.T) {
	if os.Geteuid() != 0 {
		dir := filepath.Join(t.TempDir(), "sealed")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(dir, "p.lock")
		if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		if !isUnsafeLinkPath(target) {
			t.Fatalf("expected isUnsafeLinkPath to fail closed on EACCES for %s", target)
		}
	}

	// terminatePIDVerified must refuse to signal a non-agy process or mismatched create time.
	selfPID := os.Getpid()
	selfCTime := procutil.GetPIDCreateTime(selfPID)
	ok, reason, _ := terminatePIDVerified(selfPID, selfCTime, nil)
	if ok || reason != "process_identity_mismatch" {
		t.Fatalf("expected process_identity_mismatch for non-agy self PID, got (%v, %q)", ok, reason)
	}
	ok2, reason2, _ := terminatePIDVerified(selfPID, "wrong-ctime", nil)
	if ok2 || reason2 != "process_identity_mismatch" {
		t.Fatalf("expected process_identity_mismatch for wrong ctime, got (%v, %q)", ok2, reason2)
	}
}
