//go:build !windows

package ptyproc

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPTYGrandchildCleanupOnParentExitUnix(t *testing.T) {
	tmp := t.TempDir()
	pidFile := filepath.Join(tmp, "grandchild.pid")
	script := fmt.Sprintf("sleep 30 >/dev/null 2>&1 & echo $! > %q; echo parent_done; exit 0", pidFile)

	proc, err := SpawnPTY([]string{"/bin/sh", "-c", script}, nil, "")
	if err != nil {
		t.Fatalf("SpawnPTY failed: %v", err)
	}
	defer proc.TerminateTree(100 * time.Millisecond)

	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		for {
			if chunk := proc.ReadChunk(4096); len(chunk) == 0 {
				return
			}
		}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := proc.Poll(); ok {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, ok := proc.Poll(); !ok {
		t.Fatal("parent shell did not exit in time")
	}

	select {
	case <-drainDone:
	case <-time.After(3 * time.Second):
		t.Fatal("ReadChunk did not exit promptly after parent exited")
	}

	rawPID, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("failed to read grandchild pid file: %v", err)
	}
	gcPID, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil || gcPID <= 0 {
		t.Fatalf("invalid grandchild PID %q", string(rawPID))
	}

	// Verify waitBeforeReap + -pgid SIGKILL cleaned up the background grandchild.
	gcDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(gcDeadline) {
		if unix.Kill(gcPID, 0) == unix.ESRCH {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	_ = unix.Kill(gcPID, unix.SIGKILL)
	t.Fatalf("expected grandchild PID %d to be terminated automatically when PTY session leader exited", gcPID)
}
