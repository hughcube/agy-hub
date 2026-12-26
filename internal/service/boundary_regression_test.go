package service

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hughcube/agy-hub/internal/config"
)

func TestStopDaemonWritesStopFlagWhenLockHeldWithoutPID(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	if err := os.MkdirAll(paths.RunDir, 0o700); err != nil {
		t.Fatal(err)
	}

	lock, err := AcquireInstanceLock(paths.LockFile)
	if err != nil {
		t.Fatalf("AcquireInstanceLock failed: %v", err)
	}

	// Simulate a lock-holding daemon that notices stop.flag and releases its lock cleanly.
	done := make(chan struct{})
	go func() {
		defer close(done)
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(paths.StopFlag); err == nil {
				lock.Release()
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		lock.Release()
	}()

	res := StopDaemon(paths, 4*time.Second, nil)
	<-done
	if !res.OK || !res.WasRunning {
		t.Fatalf("expected StopDaemon to succeed via stop.flag when lock held without PID, got %+v", res)
	}
}

func TestStopDaemonCleansStopFlagOnLockHeldTimeout(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	if err := os.MkdirAll(paths.RunDir, 0o700); err != nil {
		t.Fatal(err)
	}

	lock, err := AcquireInstanceLock(paths.LockFile)
	if err != nil {
		t.Fatalf("AcquireInstanceLock failed: %v", err)
	}
	defer lock.Release()

	res := StopDaemon(paths, 250*time.Millisecond, nil)
	if res.OK {
		t.Fatalf("expected StopDaemon to fail when lock is never released, got %+v", res)
	}
	if _, err := os.Stat(paths.StopFlag); !os.IsNotExist(err) {
		t.Fatalf("expected StopDaemon timeout to clean up stop.flag so subsequent starts are not aborted, err=%v", err)
	}
}

func TestRequestSelfRestartPopulatesRequestIDAndRetryRemove(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	if err := os.MkdirAll(paths.RunDir, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := RequestSelfRestart(paths, RestartRequest{LaunchMode: "local"}); err != nil {
		t.Fatalf("RequestSelfRestart failed: %v", err)
	}
	req := ReadRestartFlag(paths)
	if req == nil || req.RequestID == "" {
		t.Fatalf("expected non-empty RequestID in restart.flag, got %+v", req)
	}
	if err := RemoveFileWithRetry(paths.RestartFlag); err != nil {
		t.Fatalf("RemoveFileWithRetry failed: %v", err)
	}
	if _, err := os.Stat(paths.RestartFlag); !os.IsNotExist(err) {
		t.Fatalf("expected restart.flag to be removed, err=%v", err)
	}
}
