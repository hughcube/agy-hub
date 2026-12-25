package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hughcube/agy-hub/internal/config"
)

func TestInstanceLockAndPIDLifecycle(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	_ = os.MkdirAll(paths.RunDir, 0o700)

	lk1, err := AcquireInstanceLock(paths.LockFile)
	if err != nil {
		t.Fatalf("first lock acquire failed: %v", err)
	}
	if !IsLockHeld(paths.LockFile) {
		t.Fatal("expected IsLockHeld=true while lock held")
	}
	if _, err := AcquireInstanceLock(paths.LockFile); err == nil {
		t.Fatal("second concurrent lock acquire must fail")
	}
	lk1.Release()
	if IsLockHeld(paths.LockFile) {
		t.Fatal("expected IsLockHeld=false after Release")
	}

	if err := WritePIDFile(paths, os.Getpid()); err != nil {
		t.Fatal(err)
	}
	pid, _ := GetRunningPID(paths)
	if pid != os.Getpid() {
		t.Fatalf("expected running pid=%d, got %d", os.Getpid(), pid)
	}
}

func TestTailLogRedactsSecrets(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "agy-hub.log")
	content := "line 1\nline 2 http://localhost:4400/#t=SuperSecretToken999\nline 3 Authorization: Bearer abcdef123456\n"
	_ = os.WriteFile(logPath, []byte(content), 0o600)

	lines := ReadTailLines(logPath, 2, 4096)
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %d", len(lines))
	}
	joined := strings.Join(lines, "\n")
	if strings.Contains(joined, "SuperSecretToken999") || strings.Contains(joined, "abcdef123456") {
		t.Fatalf("secret leaked in tail lines: %s", joined)
	}
}
