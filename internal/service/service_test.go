package service

import (
	"bytes"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/probe"
	"github.com/hughcube/agy-hub/internal/procutil"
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
	defer func() {
		for _, p := range []*exec.Cmd{mainProc, agyProc} {
			_ = p.Process.Kill()
			_ = p.Wait()
		}
	}()

	if err := WritePIDFile(paths, mainProc.Process.Pid); err != nil {
		t.Fatal(err)
	}
	// Read recorded ctime by calling WritePIDFile/ReadPIDFile on a temp path.
	tmpPaths := *paths
	tmpPaths.PIDFile = filepath.Join(tmp, "agy.pid")
	_ = WritePIDFile(&tmpPaths, agyProc.Process.Pid)
	agyPID, agyCTime := ReadPIDFile(&tmpPaths)

	WriteState(paths, &DaemonState{
		DaemonPID:   mainProc.Process.Pid,
		AgyPID:      agyPID,
		AgyPIDCTime: agyCTime,
	})

	res := StopDaemon(paths, 250*time.Millisecond, nil)
	if !res.OK || !res.ForceKilled {
		t.Fatalf("expected ForceKilled OK=true, got %+v (agy=%s)", res, strconv.Itoa(agyPID))
	}
	if _, err := os.Stat(paths.PIDFile); !os.IsNotExist(err) {
		t.Fatal("expected PIDFile to be removed after clean force kill")
	}
}

func TestEnableVTMode(t *testing.T) {
	_ = EnableVTMode()
}

func TestDetachConsoleForDaemonHelper(t *testing.T) {
	if os.Getenv("AGY_TEST_DETACH_CONSOLE") == "1" {
		DetachConsoleForDaemon()
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestDetachConsoleForDaemonHelper$")
	cmd.Env = append(os.Environ(), "AGY_TEST_DETACH_CONSOLE=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("DetachConsoleForDaemon helper failed: %v (%s)", err, string(out))
	}
}

func TestAtomicWriteWindowsRetryAndWriteStateLogsError(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})

	if runtime.GOOS == "windows" {
		target := filepath.Join(tmp, "state.json")
		if err := os.WriteFile(target, []byte(`{"daemon_pid":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
		// Hold target open without FILE_SHARE_DELETE (os.Open default on Windows) briefly
		// so os.Rename encounters a transient sharing/access violation and succeeds on retry.
		f, err := os.Open(target)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(80 * time.Millisecond)
			_ = f.Close()
		}()
		if err := atomicWrite(target, []byte(`{"daemon_pid":2}`), 0o600); err != nil {
			wg.Wait()
			t.Fatalf("expected atomicWrite to succeed after retry, got: %v", err)
		}
		wg.Wait()
		got, err := os.ReadFile(target)
		if err != nil || string(got) != `{"daemon_pid":2}` {
			t.Fatalf("unexpected target content: %q (err=%v)", string(got), err)
		}
	}

	// Verify WriteState logs a warning instead of silently discarding errors.
	if err := os.MkdirAll(paths.RunDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Make StateFile a non-empty directory so os.Rename fails cleanly on every OS.
	if err := os.MkdirAll(filepath.Join(paths.StateFile, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	defer slog.SetDefault(prev)

	WriteState(paths, &DaemonState{DaemonPID: os.Getpid()})
	if !strings.Contains(logBuf.String(), "failed to write daemon state") {
		t.Fatalf("expected slog warning on WriteState failure, got: %q", logBuf.String())
	}
}

func TestGetRunningPIDTransientCtimeAndDeadPID(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	if err := os.MkdirAll(paths.RunDir, 0o700); err != nil {
		t.Fatal(err)
	}

	origAlive := checkPIDAlive
	origCtime := readPIDCreateTime
	defer func() {
		checkPIDAlive = origAlive
		readPIDCreateTime = origCtime
	}()

	writeFakePID := func(pid int, ctime string) {
		if err := os.WriteFile(paths.PIDFile, []byte(strconv.Itoa(pid)+"\n"+ctime+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Dead PID -> unlink PIDFile and return (0, "")
	writeFakePID(424242, "ctime-1")
	checkPIDAlive = func(int) bool { return false }
	readPIDCreateTime = func(int) string { return "" }
	if pid, ctime := GetRunningPID(paths); pid != 0 || ctime != "" {
		t.Fatalf("expected (0, \"\") for dead PID, got (%d, %q)", pid, ctime)
	}
	if _, err := os.Stat(paths.PIDFile); !os.IsNotExist(err) {
		t.Fatal("expected dead PID file to be unlinked")
	}

	// 2. Alive PID with transient empty actualCtime -> MUST keep PIDFile and return (pid, ctime)
	writeFakePID(424243, "ctime-2")
	checkPIDAlive = func(int) bool { return true }
	readPIDCreateTime = func(int) string { return "" }
	if pid, ctime := GetRunningPID(paths); pid != 424243 || ctime != "ctime-2" {
		t.Fatalf("expected (424243, \"ctime-2\") on transient ctime failure, got (%d, %q)", pid, ctime)
	}
	if _, err := os.Stat(paths.PIDFile); err != nil {
		t.Fatalf("live PID file must NOT be unlinked on transient ctime read failure: %v", err)
	}

	// 3. Alive PID with mismatched non-empty actualCtime (PID reuse) -> unlink PIDFile and return (0, "")
	readPIDCreateTime = func(int) string { return "ctime-reused" }
	if pid, ctime := GetRunningPID(paths); pid != 0 || ctime != "" {
		t.Fatalf("expected (0, \"\") on ctime mismatch, got (%d, %q)", pid, ctime)
	}
	if _, err := os.Stat(paths.PIDFile); !os.IsNotExist(err) {
		t.Fatal("expected reused PID file to be unlinked")
	}
}

func TestIsInsideDaemonTreeRequiresMatchingDaemonPID(t *testing.T) {
	if os.Getppid() <= 0 {
		t.Skip("no valid parent PID")
	}
	if os.Getenv("AGY_TEST_HELPER_DAEMON") == "1" {
		time.Sleep(30 * time.Second)
		return
	}

	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	if err := os.MkdirAll(paths.RunDir, 0o700); err != nil {
		t.Fatal(err)
	}

	ppid := os.Getppid()
	ppidCtime := procutil.GetPIDCreateTime(ppid)

	// Spawn an unrelated live child so GetRunningPID succeeds with a non-ancestor PID.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestIsInsideDaemonTreeRequiresMatchingDaemonPID$")
	cmd.Env = append(os.Environ(), "AGY_TEST_HELPER_DAEMON=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	// Case 1: No PID file, stale state.json has AgyPID=ppid -> must return false.
	WriteState(paths, &DaemonState{
		DaemonPID:   cmd.Process.Pid,
		AgyPID:      ppid,
		AgyPIDCTime: ppidCtime,
	})
	if IsInsideDaemonTree(paths) {
		t.Fatal("IsInsideDaemonTree must return false when no running daemon PID file exists")
	}

	// Case 2: PID file has live daemon PID, but state.json DaemonPID mismatches -> must NOT trust AgyPID.
	if err := WritePIDFile(paths, cmd.Process.Pid); err != nil {
		t.Fatal(err)
	}
	WriteState(paths, &DaemonState{
		DaemonPID:   cmd.Process.Pid + 1000,
		AgyPID:      ppid,
		AgyPIDCTime: ppidCtime,
	})
	if IsInsideDaemonTree(paths) {
		t.Fatal("IsInsideDaemonTree must ignore AgyPID when state.DaemonPID != running daemon PID")
	}

	// Case 3: state.DaemonPID matches running daemon PID -> trusts AgyPID=ppid -> returns true.
	WriteState(paths, &DaemonState{
		DaemonPID:   cmd.Process.Pid,
		AgyPID:      ppid,
		AgyPIDCTime: ppidCtime,
	})
	if !IsInsideDaemonTree(paths) {
		t.Fatal("IsInsideDaemonTree expected true when state.DaemonPID matches running daemon PID and AgyPID is ancestor")
	}
}

func TestRotateErrFileTrailingNewlineEdgeCase(t *testing.T) {
	tmp := t.TempDir()
	errLog := filepath.Join(tmp, "agy-hub.err.log")
	// Write >5MB where the final 256KB tail has NO '\n' except at the very last byte.
	prefix := strings.Repeat("a", 5*1024*1024) + "\n"
	tail := strings.Repeat("b", 256*1024-1) + "\n"
	if err := os.WriteFile(errLog, []byte(prefix+tail), 0o600); err != nil {
		t.Fatal(err)
	}

	rotateErrFileIfNeeded(errLog)

	got, err := os.ReadFile(errLog)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("expected trailing-newline 256KB partial line to be trimmed to 0 bytes, got %d bytes", len(got))
	}
}

func TestRunDirPermissionsTightenedOnUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits only")
	}
	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	if err := os.MkdirAll(paths.RunDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(paths.RunDir, 0o755)

	if err := WritePIDFile(paths, os.Getpid()); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(paths.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("expected RunDir mode 0700 after WritePIDFile, got %o", fi.Mode().Perm())
	}

	_ = os.Chmod(paths.RunDir, 0o755)
	WriteState(paths, &DaemonState{DaemonPID: os.Getpid()})
	fi, err = os.Stat(paths.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("expected RunDir mode 0700 after WriteState, got %o", fi.Mode().Perm())
	}
}

func TestRegisterAutostartLinuxChecksSystemctlBeforeWritingUnit(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux systemd autostart only")
	}
	tmp := t.TempDir()
	emptyPath := filepath.Join(tmp, "empty-bin")
	if err := os.MkdirAll(emptyPath, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", tmp)
	t.Setenv("PATH", emptyPath)

	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	unitPath, err := RegisterAutostart(paths, "/usr/bin/true", []string{"run", "--daemon"})
	if err == nil || !strings.Contains(err.Error(), "systemctl") {
		t.Fatalf("expected systemctl missing error, got unitPath=%q err=%v", unitPath, err)
	}
	expectedUnit := filepath.Join(tmp, ".config", "systemd", "user", paths.LinuxServiceName)
	if _, statErr := os.Stat(expectedUnit); !os.IsNotExist(statErr) {
		t.Fatalf("expected no orphan unit file at %s when systemctl is missing", expectedUnit)
	}
}

func TestWindowsReparseSafeOpenAppendAndLock(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows only")
	}
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "err.log")
	f1, err := openAppendNoFollow(logPath)
	if err != nil {
		t.Fatalf("openAppendNoFollow create failed: %v", err)
	}
	_, _ = f1.WriteString("first\n")
	_ = f1.Close()

	f2, err := openAppendNoFollow(logPath)
	if err != nil {
		t.Fatalf("openAppendNoFollow append failed: %v", err)
	}
	_, _ = f2.WriteString("second\n")
	_ = f2.Close()

	got, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "first\nsecond\n" {
		t.Fatalf("expected append semantics, got %q", string(got))
	}

	// Verify directories are rejected by openAppendNoFollow and AcquireInstanceLock.
	dirPath := filepath.Join(tmp, "adir")
	if err := os.MkdirAll(dirPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := openAppendNoFollow(dirPath); err == nil {
		t.Fatal("expected openAppendNoFollow to reject directory")
	}
	if _, err := AcquireInstanceLock(dirPath); err == nil {
		t.Fatal("expected AcquireInstanceLock to reject directory")
	}

	// Verify symlinks are rejected if symlink creation is permitted.
	target := filepath.Join(tmp, "target.txt")
	_ = os.WriteFile(target, []byte("x"), 0o600)
	symLog := filepath.Join(tmp, "sym.log")
	if err := os.Symlink(target, symLog); err == nil {
		if _, err := openAppendNoFollow(symLog); err == nil {
			t.Fatal("expected openAppendNoFollow to reject symlink")
		}
	}
}

func TestAppendErrLogLineSymlinkAndRedaction(t *testing.T) {
	tmp := t.TempDir()
	errLog := filepath.Join(tmp, "logs", "agy-hub.err.log")

	AppendErrLogLine(errLog, "handoff failed with Authorization: Bearer secret12345678")
	AppendErrLogLine(errLog, "second line\n")

	got, err := os.ReadFile(errLog)
	if err != nil {
		t.Fatal(err)
	}
	s := string(got)
	if strings.Contains(s, "secret12345678") {
		t.Fatalf("AppendErrLogLine leaked secret: %q", s)
	}
	if !strings.Contains(s, "[REDACTED]") || !strings.Contains(s, "second line\n") {
		t.Fatalf("unexpected AppendErrLogLine output: %q", s)
	}

	// Empty path is a safe no-op.
	AppendErrLogLine("", "ignored")

	// Symlink file target must be refused.
	target := filepath.Join(tmp, "secret_target.log")
	if err := os.WriteFile(target, []byte("untouched\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symFile := filepath.Join(tmp, "logs", "sym.err.log")
	if err := os.Symlink(target, symFile); err == nil {
		AppendErrLogLine(symFile, "overwrite attempt")
		after, _ := os.ReadFile(target)
		if string(after) != "untouched\n" {
			t.Fatalf("AppendErrLogLine wrote through symlink file: %q", string(after))
		}
	}
}

func TestWaitHubReadyProbeAndTunnelEvents(t *testing.T) {
	tmp := t.TempDir()
	hubLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hubLn.Close()
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()

	cfg := config.Default()
	cfg.LaunchMode = "tunnel"
	cfg.HubHost = "127.0.0.1"
	cfg.HubPort = hubLn.Addr().(*net.TCPAddr).Port
	cfg.ProxyHost = "127.0.0.1"
	cfg.ProxyPort = proxyLn.Addr().(*net.TCPAddr).Port
	cfg.SSH.Enabled = true
	cfg.SSH.Host = "tunnel.example.com"
	cfg.SSH.RemotePort = 4400
	cfg.NetworkProbe.Enabled = true
	cfg.NetworkProbe.MaxWaitSecs = 5
	cfg.NetworkProbe.OnTimeout = "proceed"

	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	if err := os.MkdirAll(paths.RunDir, 0o700); err != nil {
		t.Fatal(err)
	}

	daemonPID := os.Getpid()
	lat := 12.5

	// 1. Write initial probing state, then update to ready + tunnel connected in background.
	WriteState(paths, &DaemonState{
		DaemonPID: daemonPID,
		AgyState:  "starting",
		AgyPID:    12345,
		Probe: probe.Status{
			Enabled:     true,
			State:       "probing",
			Streak:      1,
			Required:    3,
			Attempts:    2,
			ElapsedSecs: 1.25,
			LastError:   "dial timeout",
		},
	})

	go func() {
		time.Sleep(180 * time.Millisecond)
		WriteState(paths, &DaemonState{
			DaemonPID:        daemonPID,
			AgyState:         "running",
			AgyPID:           12345,
			AgyServerVersion: "1.2.3",
			SessionReady:     true,
			Probe: probe.Status{
				Enabled:       true,
				State:         "ready",
				Streak:        3,
				Required:      3,
				Attempts:      4,
				ElapsedSecs:   2.5,
				LastLatencyMs: &lat,
			},
			SSHEnabled: true,
			SSHState:   "connected",
		})
	}()

	var events []ProgressEvent
	res := waitHubReady(cfg, paths, daemonPID, time.Now(), func(stage string, data map[string]any) {
		events = append(events, ProgressEvent{Stage: stage, Data: data})
	})
	if !res.OK {
		t.Fatalf("expected waitHubReady OK=true, got %+v", res)
	}

	byStage := map[string]map[string]any{}
	for _, ev := range events {
		byStage[ev.Stage] = ev.Data
	}

	ppProg, ok := byStage["probe_progress"]
	if !ok {
		t.Fatalf("expected probe_progress event, got %v", events)
	}
	if ppProg["elapsed_secs"] != 1.25 || ppProg["attempts"] != 2 {
		t.Fatalf("unexpected probe_progress payload: %v", ppProg)
	}

	ppPass, ok := byStage["probe_passed"]
	if !ok {
		t.Fatalf("expected probe_passed event, got %v", events)
	}
	latVal, isFloat := ppPass["latency_ms"].(float64)
	if !isFloat || latVal != 12.5 {
		t.Fatalf("expected plain float64 latency_ms=12.5, got %T (%v)", ppPass["latency_ms"], ppPass["latency_ms"])
	}
	if ppPass["attempts"] != 4 || ppPass["elapsed_secs"] != 2.5 {
		t.Fatalf("expected attempts=4 and elapsed_secs=2.5 in probe_passed, got %v", ppPass)
	}

	tunReady, ok := byStage["tunnel_ready"]
	if !ok {
		t.Fatalf("expected tunnel_ready event, got %v", events)
	}
	if _, hasBackend := tunReady["backend"]; hasBackend {
		t.Fatalf("tunnel_ready must not include backend: %v", tunReady)
	}
	if tunReady["host"] != "tunnel.example.com" || tunReady["remote_port"] != 4400 {
		t.Fatalf("unexpected tunnel_ready payload: %v", tunReady)
	}

	// 2. Also check timeout proceed path includes attempts & elapsed_secs.
	WriteState(paths, &DaemonState{
		DaemonPID:    daemonPID,
		AgyState:     "running",
		AgyPID:       12345,
		SessionReady: true,
		Probe: probe.Status{
			Enabled:     true,
			State:       "timeout",
			Streak:      0,
			Required:    3,
			Attempts:    9,
			ElapsedSecs: 10.5,
		},
		SSHEnabled: true,
		SSHState:   "reconnecting",
	})

	// Override waitHubReady tunnel wait? It waits up to 3s for non-connected SSHState, which is fine in a quick test;
	// or use local mode for fast timeout-proceed check.
	cfg.LaunchMode = "local"
	var events2 []ProgressEvent
	res2 := waitHubReady(cfg, paths, daemonPID, time.Now(), func(stage string, data map[string]any) {
		events2 = append(events2, ProgressEvent{Stage: stage, Data: data})
	})
	if !res2.OK {
		t.Fatalf("expected waitHubReady timeout-proceed OK=true, got %+v", res2)
	}
	var pass2 map[string]any
	for _, ev := range events2 {
		if ev.Stage == "probe_passed" {
			pass2 = ev.Data
		}
	}
	if pass2 == nil || pass2["proceed_on_timeout"] != true || pass2["attempts"] != 9 || pass2["elapsed_secs"] != 10.5 {
		t.Fatalf("unexpected timeout-proceed probe_passed payload: %v", pass2)
	}
	if _, hasLat := pass2["latency_ms"]; hasLat {
		t.Fatalf("expected latency_ms omitted when LastLatencyMs is nil, got %v", pass2)
	}
}

func TestReadTailLinesAndStartDaemonRejectAncestorLink(t *testing.T) {
	tmp := t.TempDir()
	realBase := filepath.Join(tmp, "real")
	deepDir := filepath.Join(realBase, "a", "b")
	if err := os.MkdirAll(deepDir, 0o700); err != nil {
		t.Fatal(err)
	}
	secretLog := filepath.Join(deepDir, "agy.log")
	if err := os.WriteFile(secretLog, []byte("SECRET_LINE\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	linkDir := filepath.Join(tmp, "anc_link")
	if runtime.GOOS == "windows" {
		if err := exec.Command("cmd", "/c", "mklink", "/J", linkDir, realBase).Run(); err != nil {
			t.Skipf("mklink /J unavailable: %v", err)
		}
	} else {
		if err := os.Symlink(realBase, linkDir); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
	}

	viaLinkLog := filepath.Join(linkDir, "a", "b", "agy.log")
	if !IsUnsafeLink(viaLinkLog) {
		t.Fatalf("expected IsUnsafeLink to detect ancestor link for %s", viaLinkLog)
	}
	if lines := ReadTailLines(viaLinkLog, 10, 4096); len(lines) != 0 {
		t.Fatalf("ReadTailLines must refuse ancestor link, got %v", lines)
	}
	if f, err := OpenReadOnlyShareDelete(viaLinkLog); err == nil {
		_ = f.Close()
		t.Fatalf("OpenReadOnlyShareDelete must refuse ancestor link")
	}

	// StartDaemon must refuse creating a nonexistent RunDir through an ancestor link.
	newRun := filepath.Join(linkDir, "new_sub", "run")
	cfg := config.Default()
	res := StartDaemon(cfg, &config.ResolvedPaths{RunDir: newRun, LockFile: filepath.Join(newRun, "agy-hub.lock")}, nil, false, nil)
	if res.OK {
		t.Fatalf("expected StartDaemon to fail on ancestor link RunDir")
	}
	if _, err := os.Stat(filepath.Join(realBase, "new_sub")); !os.IsNotExist(err) {
		t.Fatalf("StartDaemon must not create directories inside ancestor link target")
	}
}

func TestDaemonStateSSHLastErrorAndDiagnosticLogLines(t *testing.T) {
	tmp := t.TempDir()
	paths := &config.ResolvedPaths{
		RunDir:     tmp,
		StateFile:  filepath.Join(tmp, "state.json"),
		LogFile:    filepath.Join(tmp, "agy-hub.log"),
		ErrLogFile: filepath.Join(tmp, "agy-hub.err.log"),
	}
	WriteState(paths, &DaemonState{
		DaemonPID:     1234,
		SSHEnabled:    true,
		SSHState:      "reconnecting",
		SSHReconnects: 3,
		SSHLastError:  "handshake failed: permission denied",
	})
	st := ReadState(paths)
	if st == nil || st.SSHLastError != "handshake failed: permission denied" {
		t.Fatalf("expected SSHLastError persisted in state.json, got %+v", st)
	}

	var lines []string
	for i := 1; i <= 12; i++ {
		lines = append(lines, "line-"+strconv.Itoa(i))
	}
	if err := os.WriteFile(paths.LogFile, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logs, _ := ReadDiagnosticLogs(paths)
	if len(logs) != 8 || logs[0] != "line-5" || logs[7] != "line-12" {
		t.Fatalf("expected 8 trailing main log lines (line-5..line-12), got %v", logs)
	}
}

func TestStartDaemonForHandoffPreservesConcurrentFlags(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	if err := os.MkdirAll(paths.RunDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Drop a concurrent stop.flag and a newer restart.flag before calling StartDaemonForHandoff.
	if err := os.WriteFile(paths.StopFlag, []byte("stop\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	newRestart := []byte(`{"launch_mode":"local"}`)
	if err := os.WriteFile(paths.RestartFlag, newRestart, 0o600); err != nil {
		t.Fatal(err)
	}

	res := StartDaemonForHandoff(cfg, paths, []string{"run", "--daemon"}, []byte(`{"launch_mode":"tunnel"}`))
	if !res.OK {
		t.Fatalf("expected handoff to honor stop.flag cleanly with OK=true, got %+v", res)
	}
	if _, err := os.Stat(paths.StopFlag); err != nil {
		t.Fatalf("StartDaemonForHandoff must NOT delete concurrent stop.flag: %v", err)
	}
	if got, err := os.ReadFile(paths.RestartFlag); err != nil || string(got) != string(newRestart) {
		t.Fatalf("StartDaemonForHandoff must NOT delete newer restart.flag: err=%v got=%q", err, string(got))
	}
}

func TestRedactingWriterClosePreventsSubsequentWrites(t *testing.T) {
	var buf strings.Builder
	rw := &redactingWriter{dst: &buf}
	if _, err := rw.Write([]byte("before-close\n")); err != nil {
		t.Fatalf("unexpected write error: %v", err)
	}
	rw.Close(nil)
	if _, err := rw.Write([]byte("after-close\n")); err != nil {
		t.Fatalf("unexpected write error after close: %v", err)
	}
	if strings.Contains(buf.String(), "after-close") {
		t.Fatalf("redactingWriter wrote to dst after Close: %q", buf.String())
	}
	if !strings.Contains(buf.String(), "before-close") {
		t.Fatalf("expected before-close in buffer, got %q", buf.String())
	}
}

func TestSetupLoggerFallbackCleanupDoesNotPanic(t *testing.T) {
	tmp := t.TempDir()
	realDir := filepath.Join(tmp, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(tmp, "link")
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", linkDir, realDir).CombinedOutput(); err != nil {
			t.Skipf("mklink /J unavailable: %v (%s)", err, string(out))
		}
	} else if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	paths := &config.ResolvedPaths{LogFile: filepath.Join(linkDir, "hub.log")}
	cleanup := SetupLogger(cfg, paths, false)
	// Must not panic on typed-nil *lumberjack.Logger when SetupLogger fell back to os.Stderr.
	cleanup()
}

func TestIsAutostartDaemonArgs(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want bool
	}{
		{
			name: "standard autostart invocation",
			args: []string{"run", "--daemon", "--config", "/tmp/config.json", "--autostart"},
			want: true,
		},
		{
			name: "persistent flag before subcommand",
			args: []string{"-c", "/tmp/config.json", "run", "--daemon=true", "--autostart=1"},
			want: true,
		},
		{
			name: "manual daemon without autostart",
			args: []string{"run", "--daemon", "--config", "/tmp/config.json"},
			want: false,
		},
		{
			name: "autostart value consumed by config flag",
			args: []string{"run", "--daemon", "--config", "--autostart"},
			want: false,
		},
		{
			name: "help flag suppresses early detach",
			args: []string{"run", "--daemon", "--autostart", "--help"},
			want: false,
		},
		{
			name: "short help flag suppresses early detach",
			args: []string{"run", "--daemon", "--autostart", "-h"},
			want: false,
		},
		{
			name: "explicit false daemon",
			args: []string{"run", "--daemon=false", "--autostart"},
			want: false,
		},
		{
			name: "wrong subcommand",
			args: []string{"start", "--daemon", "--autostart"},
			want: false,
		},
		{
			name: "flags after double dash terminator ignored",
			args: []string{"run", "--", "--daemon", "--autostart"},
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsAutostartDaemonArgs(tc.args); got != tc.want {
				t.Fatalf("IsAutostartDaemonArgs(%v) = %v, want %v", tc.args, got, tc.want)
			}
		})
	}
}
