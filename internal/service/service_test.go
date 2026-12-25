package service

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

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

func TestIsLockHeldMissingDirAndFile(t *testing.T) {
	tmp := t.TempDir()
	missingLock := filepath.Join(tmp, "nonexistent", "sub", "agy-hub.lock")
	if IsLockHeld(missingLock) {
		t.Fatal("expected IsLockHeld=false when parent directory does not exist")
	}
	if _, err := os.Stat(filepath.Dir(missingLock)); !os.IsNotExist(err) {
		t.Fatal("IsLockHeld must not create missing parent directories")
	}
}

func TestRequestSelfRestartRefusesWhenStopFlagExists(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	if err := os.MkdirAll(paths.RunDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.StopFlag, []byte("stop\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RequestSelfRestart(paths, RestartRequest{}); err == nil {
		t.Fatal("expected RequestSelfRestart to refuse when stop.flag exists")
	}
	if _, err := os.Stat(paths.RestartFlag); !os.IsNotExist(err) {
		t.Fatal("restart.flag must not be created when stop.flag exists")
	}
}

func TestRotateErrFileAtomic(t *testing.T) {
	tmp := t.TempDir()
	errLog := filepath.Join(tmp, "agy-hub.err.log")
	line := strings.Repeat("x", 1023) + "\n"
	data := strings.Repeat(line, 5200) // ~5.3MB > 5MB
	if err := os.WriteFile(errLog, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}

	rotateErrFileIfNeeded(errLog)

	fi, err := os.Stat(errLog)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() > 256*1024 || fi.Size() == 0 {
		t.Fatalf("expected truncated size in (0, 256KB], got %d", fi.Size())
	}
	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("unexpected leftover temp file after atomic rotation: %s", e.Name())
		}
	}
}

func TestRuntimeFilesSymlinkProtection(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	if err := os.MkdirAll(paths.RunDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(paths.LogFile), 0o700); err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(tmp, "secret_target.txt")
	targetContent := "999999\nfake-ctime\n"
	if err := os.WriteFile(target, []byte(targetContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// Probe symlink support in current environment.
	if err := os.Symlink(target, paths.PIDFile); err != nil {
		t.Skipf("symlink creation not permitted in this environment: %v", err)
	}
	_ = os.Symlink(target, paths.StateFile)
	_ = os.Symlink(target, paths.RestartFlag)
	_ = os.Symlink(target, paths.LogFile)

	if err := WritePIDFile(paths, os.Getpid()); err == nil {
		t.Fatal("WritePIDFile must reject symlink")
	}
	if pid, _ := ReadPIDFile(paths); pid != 0 {
		t.Fatalf("ReadPIDFile must ignore symlink, got pid=%d", pid)
	}

	WriteState(paths, &DaemonState{DaemonPID: os.Getpid()})
	gotTarget, _ := os.ReadFile(target)
	if string(gotTarget) != targetContent {
		t.Fatal("WriteState must not overwrite symlink target")
	}
	// Make target valid JSON and verify ReadState still refuses symlink.
	_ = os.WriteFile(target, []byte(`{"daemon_pid": 123}`), 0o600)
	if st := ReadState(paths); st != nil {
		t.Fatalf("ReadState must ignore symlink, got %+v", st)
	}

	if err := RequestSelfRestart(paths, RestartRequest{}); err == nil {
		t.Fatal("RequestSelfRestart must reject symlink")
	}
	if req := ReadRestartFlag(paths); req != nil {
		t.Fatalf("ReadRestartFlag must ignore symlink, got %+v", req)
	}

	if lines := ReadTailLines(paths.LogFile, 5, 4096); lines != nil {
		t.Fatalf("ReadTailLines must ignore symlink, got %v", lines)
	}

	// Oversized symlink err log must not be rotated/modified.
	bigTarget := filepath.Join(tmp, "big_target.log")
	bigData := strings.Repeat("A", 5*1024*1024+100)
	if err := os.WriteFile(bigTarget, []byte(bigData), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(bigTarget, paths.ErrLogFile)
	rotateErrFileIfNeeded(paths.ErrLogFile)
	if fi, err := os.Stat(bigTarget); err != nil || fi.Size() != int64(len(bigData)) {
		t.Fatalf("rotateErrFileIfNeeded must not modify symlink target")
	}
}

func TestStopDaemonNoPIDButLockHeld(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})

	lk, err := AcquireInstanceLock(paths.LockFile)
	if err != nil {
		t.Fatal(err)
	}
	defer lk.Release()

	res := StopDaemon(paths, 200*time.Millisecond, nil)
	if res.OK {
		t.Fatal("expected StopDaemon to fail when lock is held without valid PID file")
	}
	if !strings.Contains(res.Error, "instance lock is still held") {
		t.Fatalf("unexpected error: %q", res.Error)
	}
}

func TestStopDaemonLockNotReleasedKeepsPIDFile(t *testing.T) {
	if os.Getenv("AGY_TEST_HELPER_HOLD") == "1" {
		// Child helper that sleeps until killed.
		time.Sleep(30 * time.Second)
		return
	}

	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	if err := os.MkdirAll(paths.RunDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Hold lock in parent test process so lock remains held even after helper is killed.
	lk, err := AcquireInstanceLock(paths.LockFile)
	if err != nil {
		t.Fatal(err)
	}
	defer lk.Release()

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestStopDaemonLockNotReleasedKeepsPIDFile$")
	cmd.Env = append(os.Environ(), "AGY_TEST_HELPER_HOLD=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	if err := WritePIDFile(paths, cmd.Process.Pid); err != nil {
		t.Fatal(err)
	}

	res := StopDaemon(paths, 200*time.Millisecond, nil)
	if res.OK {
		t.Fatal("expected StopDaemon to fail when lock remains held after force-kill")
	}
	if _, err := os.Stat(paths.PIDFile); os.IsNotExist(err) {
		t.Fatal("PIDFile must NOT be removed when StopDaemon fails to release lock")
	}
}

func TestStopDaemonKillsRecordedChildren(t *testing.T) {
	if os.Getenv("AGY_TEST_HELPER_SLEEP") == "1" {
		time.Sleep(30 * time.Second)
		return
	}

	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	if err := os.MkdirAll(paths.RunDir, 0o700); err != nil {
		t.Fatal(err)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	startHelper := func() *exec.Cmd {
		c := exec.Command(exe, "-test.run=^TestStopDaemonKillsRecordedChildren$")
		c.Env = append(os.Environ(), "AGY_TEST_HELPER_SLEEP=1")
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		return c
	}

	mainProc := startHelper()
	agyProc := startHelper()
	sshProc := startHelper()
	defer func() {
		for _, p := range []*exec.Cmd{mainProc, agyProc, sshProc} {
			_ = p.Process.Kill()
			_ = p.Wait()
		}
	}()

	if err := WritePIDFile(paths, mainProc.Process.Pid); err != nil {
		t.Fatal(err)
	}
	// Read recorded ctimes by calling ReadPIDFile helper logic via WritePIDFile or procutil indirectly.
	// Write a temp PID file for agy & ssh to obtain their exact ctime fingerprints.
	tmpPaths := *paths
	tmpPaths.PIDFile = filepath.Join(tmp, "agy.pid")
	_ = WritePIDFile(&tmpPaths, agyProc.Process.Pid)
	agyPID, agyCTime := ReadPIDFile(&tmpPaths)
	tmpPaths.PIDFile = filepath.Join(tmp, "ssh.pid")
	_ = WritePIDFile(&tmpPaths, sshProc.Process.Pid)
	sshPID, sshCTime := ReadPIDFile(&tmpPaths)

	WriteState(paths, &DaemonState{
		DaemonPID:   mainProc.Process.Pid,
		AgyPID:      agyPID,
		AgyPIDCTime: agyCTime,
		SSHPID:      sshPID,
		SSHPIDCTime: sshCTime,
	})

	res := StopDaemon(paths, 250*time.Millisecond, nil)
	if !res.OK || !res.ForceKilled {
		t.Fatalf("expected ForceKilled OK=true, got %+v (agy=%s ssh=%s)", res, strconv.Itoa(agyPID), strconv.Itoa(sshPID))
	}
	if _, err := os.Stat(paths.PIDFile); !os.IsNotExist(err) {
		t.Fatal("expected PIDFile to be removed after clean force kill")
	}
}

func TestEnableVTMode(t *testing.T) {
	_ = EnableVTMode()
}
