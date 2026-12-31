package service

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"gopkg.in/natefinch/lumberjack.v2"

	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/fsguard"
	"github.com/hughcube/agy-hub/internal/probe"
	"github.com/hughcube/agy-hub/internal/procutil"
)

// ProgressEvent is emitted at every lifecycle stage for the CLI progress reporter.
type ProgressEvent struct {
	Stage string
	Data  map[string]any
}

type ProgressCallback func(ProgressEvent)

// DaemonState is atomically persisted to state.json (zero secrets/tokens!).
type DaemonState struct {
	DaemonPID        int          `json:"daemon_pid"`
	StartedAt        float64      `json:"started_at"`
	LaunchMode       string       `json:"launch_mode"`
	HubHost          string       `json:"hub_host,omitempty"`
	HubPort          int          `json:"hub_port,omitempty"`
	ProxyHost        string       `json:"proxy_host,omitempty"`
	ProxyPort        int          `json:"proxy_port,omitempty"`
	HubMode          string       `json:"hub_mode"`
	PermissionMode   string       `json:"permission_mode"`
	Sandbox          bool         `json:"sandbox"`
	AgyPID           int          `json:"agy_pid"`
	AgyPIDCTime      string       `json:"agy_pid_ctime"`
	AgyState         string       `json:"agy_state"`
	AgyRestarts      int          `json:"agy_restarts"`
	AgyServerVersion string       `json:"agy_server_version"`
	BootstrapReady   bool         `json:"bootstrap_ready"`
	SessionReady     bool         `json:"session_ready"`
	AuthUpdatedAt    float64      `json:"auth_updated_at"`
	Probe            probe.Status `json:"probe"`
	SSHEnabled       bool         `json:"ssh_enabled"`
	SSHState         string       `json:"ssh_state"`
	SSHReconnects    int          `json:"ssh_reconnects"`
	SSHLastError     string       `json:"ssh_last_error,omitempty"`
	SyncLoaded       int          `json:"sync_loaded"`
	SyncLastAt       *float64     `json:"sync_last_at"`
	SyncLastError    string       `json:"sync_last_error"`
	SyncStaleCount   int          `json:"sync_stale_count"`
}

// RestartRequest is serialized to restart.flag for in-tree safe self-handoff.
type RestartRequest struct {
	RequestID   string  `json:"request_id,omitempty"`
	RequestedAt float64 `json:"requested_at"`
	LaunchMode  string  `json:"launch_mode,omitempty"`
	NoProbe     *bool   `json:"no_probe,omitempty"`
	HubPort     int     `json:"hub_port,omitempty"`
	ProxyPort   int     `json:"proxy_port,omitempty"`
	ProxyHost   string  `json:"proxy_host,omitempty"`
}

// SetupLogger configures slog with secret redaction and lumberjack rotation.
// Returns a cleanup func that flushes and closes log files cleanly (vital for Windows self-handoff).
func SetupLogger(cfg *config.Config, paths *config.ResolvedPaths, foreground bool) func() {
	logDir := filepath.Dir(paths.LogFile)
	var lj *lumberjack.Logger
	var out io.Writer
	var rw *redactingWriter
	if isSymlink(logDir) || isSymlink(paths.LogFile) {
		rw = &redactingWriter{dst: os.Stderr}
		out = rw
	} else {
		_ = os.MkdirAll(logDir, 0o700)
		if isSymlink(logDir) || isSymlink(paths.LogFile) {
			rw = &redactingWriter{dst: os.Stderr}
			out = rw
		} else {
			lj = &lumberjack.Logger{
				Filename:   paths.LogFile,
				MaxSize:    cfg.Logging.MaxSizeMB,
				MaxBackups: cfg.Logging.MaxBackups,
				Compress:   false,
			}
			if foreground {
				rw = &redactingWriter{dst: io.MultiWriter(lj, os.Stderr)}
			} else {
				rw = &redactingWriter{dst: lj}
			}
			out = rw
		}
	}

	lvl := slog.LevelInfo
	switch strings.ToLower(cfg.Logging.Level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	}
	h := slog.NewTextHandler(out, &slog.HandlerOptions{Level: lvl})
	slog.SetDefault(slog.New(h))

	return func() {
		var closer io.Closer
		if lj != nil {
			closer = lj
		}
		if rw != nil {
			rw.Close(closer)
			return
		}
		if closer != nil {
			_ = closer.Close()
		}
	}
}

type redactingWriter struct {
	mu     sync.Mutex
	dst    io.Writer
	closed bool
}

func (w *redactingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return len(p), nil
	}
	redacted := config.RedactSecrets(string(p))
	_, err := io.WriteString(w.dst, redacted)
	return len(p), err
}

func (w *redactingWriter) Close(closer io.Closer) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	if closer != nil {
		_ = closer.Close()
	}
}

var (
	checkPIDAlive     = procutil.IsPIDAlive
	readPIDCreateTime = procutil.GetPIDCreateTime
)

// IsUnsafeLink reports whether path is a symlink or (on Windows) an NTFS junction/reparse point.
func IsUnsafeLink(path string) bool {
	return isUnsafeLink(path)
}

func isSymlink(path string) bool {
	return isUnsafeLink(path)
}

func removeIfNotSymlink(path string) {
	if !isSymlink(path) {
		_ = RemoveFileWithRetry(path)
	}
}

func openAppendNoSymlink(path string) (*os.File, error) {
	dir := filepath.Dir(path)
	if isSymlink(dir) {
		return nil, fmt.Errorf("refusing to open log file under symlink directory: %s", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if isSymlink(path) {
		return nil, fmt.Errorf("refusing to open symlink log file: %s", path)
	}
	rotateErrFileIfNeeded(path)
	return openAppendNoFollow(path)
}

// AppendErrLogLine safely appends a redacted line to errLogFile without following symlinks or reparse points.
func AppendErrLogLine(errLogFile, line string) {
	if strings.TrimSpace(errLogFile) == "" {
		return
	}
	f, err := openAppendNoSymlink(errLogFile)
	if err != nil {
		return
	}
	defer f.Close()
	msg := config.RedactSecrets(strings.TrimRight(line, "\r\n")) + "\n"
	_, _ = io.WriteString(f, msg)
}

func rotateErrFileIfNeeded(path string) {
	const maxSize = 5 * 1024 * 1024
	const keepBytes = 256 * 1024
	fi, err := os.Lstat(path)
	if err != nil || isUnsafeLink(path) || fi.IsDir() || fi.Size() <= maxSize {
		return
	}
	f, err := OpenReadOnlyShareDelete(path)
	if err != nil {
		return
	}
	_, _ = f.Seek(-keepBytes, io.SeekEnd)
	tail, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil {
		return
	}
	if idx := bytes.IndexByte(tail, '\n'); idx >= 0 {
		tail = tail[idx+1:]
	}
	for len(tail) > 0 && !utf8.RuneStart(tail[0]) {
		tail = tail[1:]
	}
	_ = atomicWrite(path, tail, 0o600)
}

func WritePIDFile(paths *config.ResolvedPaths, pid int) error {
	if isSymlink(paths.PIDFile) || isUnsafeLink(paths.RunDir) {
		return fmt.Errorf("refusing to write symlink pid file: %s", paths.PIDFile)
	}
	if err := os.MkdirAll(paths.RunDir, 0o700); err != nil {
		return err
	}
	if runtime.GOOS != "windows" && !isSymlink(paths.RunDir) {
		_ = os.Chmod(paths.RunDir, 0o700)
	}
	ctime := procutil.GetPIDCreateTime(pid)
	content := fmt.Sprintf("%d\n%s\n", pid, ctime)
	return atomicWrite(paths.PIDFile, []byte(content), 0o600)
}

func ReadPIDFile(paths *config.ResolvedPaths) (pid int, ctime string) {
	if isSymlink(paths.PIDFile) {
		return 0, ""
	}
	b, err := os.ReadFile(paths.PIDFile)
	if err != nil {
		return 0, ""
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) == 0 {
		return 0, ""
	}
	p, err := strconv.Atoi(strings.TrimSpace(lines[0]))
	if err != nil || p <= 0 {
		return 0, ""
	}
	if len(lines) > 1 {
		ctime = strings.TrimSpace(lines[1])
	}
	return p, ctime
}

func removeStalePIDFileSafe(paths *config.ResolvedPaths, expectedFI os.FileInfo, expectedPID int, expectedCTime string) {
	if paths == nil || expectedFI == nil || isSymlink(paths.PIDFile) {
		return
	}
	// Never unlink PIDFile while an active daemon holds the instance lock.
	if paths.LockFile != "" && IsLockHeld(paths.LockFile) {
		return
	}
	curFI, err := os.Lstat(paths.PIDFile)
	if err != nil || !os.SameFile(expectedFI, curFI) || curFI.ModTime() != expectedFI.ModTime() || curFI.Size() != expectedFI.Size() {
		return
	}
	curPID, curCTime := ReadPIDFile(paths)
	if curPID != expectedPID || curCTime != expectedCTime {
		return
	}
	_ = os.Remove(paths.PIDFile)
}

// GetRunningPID verifies PID liveness and creation-time fingerprint (safely cleans stale pid file if reused/dead).
func GetRunningPID(paths *config.ResolvedPaths) (int, string) {
	fi, _ := os.Lstat(paths.PIDFile)
	pid, ctime := ReadPIDFile(paths)
	if pid <= 0 {
		return 0, ""
	}
	if !checkPIDAlive(pid) {
		removeStalePIDFileSafe(paths, fi, pid, ctime)
		return 0, ""
	}
	actualCtime := readPIDCreateTime(pid)
	if actualCtime != "" && ctime != "" && actualCtime != ctime {
		removeStalePIDFileSafe(paths, fi, pid, ctime)
		return 0, ""
	}
	return pid, ctime
}

func WriteState(paths *config.ResolvedPaths, st *DaemonState) {
	if isSymlink(paths.StateFile) || isUnsafeLink(paths.RunDir) {
		return
	}
	if err := os.MkdirAll(paths.RunDir, 0o700); err != nil {
		slog.Warn("failed to create state dir", "error", err)
		return
	}
	if runtime.GOOS != "windows" && !isSymlink(paths.RunDir) {
		_ = os.Chmod(paths.RunDir, 0o700)
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		slog.Warn("failed to marshal daemon state", "error", err)
		return
	}
	if err := atomicWrite(paths.StateFile, append(b, '\n'), 0o600); err != nil {
		slog.Warn("failed to write daemon state", "error", err)
	}
}

func ReadState(paths *config.ResolvedPaths) *DaemonState {
	if isSymlink(paths.StateFile) {
		return nil
	}
	b, err := os.ReadFile(paths.StateFile)
	if err != nil {
		return nil
	}
	var st DaemonState
	if json.Unmarshal(b, &st) != nil {
		return nil
	}
	return &st
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	return fsguard.AtomicWriteFile(path, data, mode)
}

// IsInsideDaemonTree detects if the current CLI command is executing inside the managed daemon or `agy --hub` subtree.
func IsInsideDaemonTree(paths *config.ResolvedPaths) bool {
	var targets []int
	dpid, _ := GetRunningPID(paths)
	if dpid > 0 {
		targets = append(targets, dpid)
		if st := ReadState(paths); st != nil && st.DaemonPID == dpid && st.AgyPID > 0 {
			if procutil.PIDMatchesCreateTime(st.AgyPID, st.AgyPIDCTime) {
				targets = append(targets, st.AgyPID)
			}
		}
	}
	if len(targets) == 0 {
		return false
	}
	return procutil.IsInsideProcessTree(targets...)
}

// RequestSelfRestart writes restart.flag atomically so the outer daemon performs safe self-handoff.
func RequestSelfRestart(paths *config.ResolvedPaths, req RestartRequest) error {
	if _, err := os.Lstat(paths.StopFlag); err == nil {
		return errors.New("daemon is stopping (stop.flag exists); refusing self-restart")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("check stop flag: %w", err)
	}
	if isSymlink(paths.RestartFlag) {
		return fmt.Errorf("refusing to write symlink restart flag: %s", paths.RestartFlag)
	}
	if req.RequestedAt == 0 {
		req.RequestedAt = float64(time.Now().UnixNano()) / 1e9
	}
	if req.RequestID == "" {
		req.RequestID = fmt.Sprintf("%d-%d", time.Now().UnixNano(), os.Getpid())
	}
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	return atomicWrite(paths.RestartFlag, b, 0o600)
}

func ReadRestartFlag(paths *config.ResolvedPaths) *RestartRequest {
	req, _ := ReadRestartFlagWithBytes(paths)
	return req
}

// ReadRestartFlagWithBytes atomically reads restart.flag once and returns both the parsed request
// and the exact raw bytes so callers avoid a second-read TOCTOU race when cleaning up the flag.
func ReadRestartFlagWithBytes(paths *config.ResolvedPaths) (*RestartRequest, []byte) {
	if isSymlink(paths.RestartFlag) {
		return nil, nil
	}
	b, err := fsguard.ReadRegularFileNoFollow(paths.RestartFlag, 64*1024)
	if err != nil {
		return nil, nil
	}
	var req RestartRequest
	if json.Unmarshal(b, &req) != nil {
		return &RestartRequest{RequestedAt: float64(time.Now().UnixNano()) / 1e9}, b
	}
	return &req, b
}

func IsPortOpen(host string, port int) bool {
	addr := config.FormatHostPort(config.DialHost(host), port)
	c, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// StartResult reports structured startup details.
type StartResult struct {
	OK        bool         `json:"ok"`
	Already   bool         `json:"already_running,omitempty"`
	DaemonPID int          `json:"daemon_pid,omitempty"`
	State     *DaemonState `json:"state,omitempty"`
	Elapsed   float64      `json:"elapsed_secs"`
	Error     string       `json:"error,omitempty"`
}

// StartDaemon launches a detached background `agy-hub run --daemon` process and optionally waits until Hub is ready.
func StartDaemon(cfg *config.Config, paths *config.ResolvedPaths, runArgs []string, waitReady bool, onProgress ProgressCallback) *StartResult {
	return startDaemonInternal(cfg, paths, runArgs, waitReady, onProgress, false, nil)
}

// StartDaemonForHandoff launches a replacement daemon during in-tree self-handoff without
// deleting a concurrent stop.flag or a newly queued restart.flag.
func StartDaemonForHandoff(cfg *config.Config, paths *config.ResolvedPaths, runArgs []string, consumedRestartBytes []byte) *StartResult {
	return startDaemonInternal(cfg, paths, runArgs, false, nil, true, consumedRestartBytes)
}

func resolveSelfExecutable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	// On Linux, replacing the active binary in-place (e.g., via `agy-hub upgrade`) causes
	// /proc/self/exe to report "<path> (deleted)". Strip that suffix so self-handoff execs
	// the newly installed binary at the original path.
	if runtime.GOOS == "linux" && strings.HasSuffix(exe, " (deleted)") {
		candidate := strings.TrimSuffix(exe, " (deleted)")
		if st, serr := os.Stat(candidate); serr == nil && !st.IsDir() {
			return candidate, nil
		}
	}
	return exe, nil
}

func startDaemonInternal(cfg *config.Config, paths *config.ResolvedPaths, runArgs []string, waitReady bool, onProgress ProgressCallback, handoff bool, consumedRestartBytes []byte) *StartResult {
	t0 := time.Now()
	emit := func(stage string, data map[string]any) {
		if onProgress != nil {
			onProgress(ProgressEvent{Stage: stage, Data: data})
		}
	}

	if isUnsafeLink(paths.RunDir) {
		return &StartResult{OK: false, Error: fmt.Sprintf("refusing to use symlink/reparse point run_dir: %s", paths.RunDir), Elapsed: time.Since(t0).Seconds()}
	}
	if err := os.MkdirAll(paths.RunDir, 0o700); err != nil {
		return &StartResult{OK: false, Error: err.Error(), Elapsed: time.Since(t0).Seconds()}
	}
	if runtime.GOOS != "windows" && !isSymlink(paths.RunDir) {
		_ = os.Chmod(paths.RunDir, 0o700)
	}

	// Serialize concurrent start attempts via .start.lock
	startLockPath := filepath.Join(paths.RunDir, ".start.lock")
	var startLock *InstanceLock
	for i := 0; i < 20; i++ {
		if lk, err := AcquireInstanceLock(startLockPath); err == nil {
			startLock = lk
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if startLock == nil {
		return &StartResult{OK: false, Error: "another start operation is already in progress", Elapsed: time.Since(t0).Seconds()}
	}
	releaseStartLock := func() {
		if startLock != nil {
			startLock.Release()
			startLock = nil
		}
	}
	defer releaseStartLock()

	if pid, _ := GetRunningPID(paths); pid > 0 && IsLockHeld(paths.LockFile) {
		return &StartResult{
			OK:        true,
			Already:   true,
			DaemonPID: pid,
			State:     ReadState(paths),
			Elapsed:   time.Since(t0).Seconds(),
		}
	}
	if IsLockHeld(paths.LockFile) {
		return &StartResult{
			OK:      false,
			Error:   "instance lock is already held by another agy-hub daemon",
			Elapsed: time.Since(t0).Seconds(),
		}
	}

	emit("config_validated", map[string]any{"mode": cfg.LaunchMode, "config": paths.ConfigFile})

	cleanupConsumedRestart := func() {
		if handoff && len(consumedRestartBytes) > 0 && !isUnsafeLink(paths.RestartFlag) {
			if cur, err := os.ReadFile(paths.RestartFlag); err == nil && string(cur) == string(consumedRestartBytes) {
				_ = RemoveFileWithRetry(paths.RestartFlag)
			}
		}
	}

	if handoff {
		if st, err := os.Lstat(paths.StopFlag); err == nil && !isUnsafeLink(paths.StopFlag) && st.Mode().IsRegular() {
			cleanupConsumedRestart()
			return &StartResult{OK: true, Elapsed: time.Since(t0).Seconds()}
		}
	} else {
		removeIfNotSymlink(paths.StopFlag)
		removeIfNotSymlink(paths.RestartFlag)
	}

	exe, err := resolveSelfExecutable()
	if err != nil {
		return &StartResult{OK: false, Error: fmt.Sprintf("resolve executable: %v", err), Elapsed: time.Since(t0).Seconds()}
	}
	pid, err := startDetachedProcess(exe, runArgs, paths.ErrLogFile)
	if err != nil {
		return &StartResult{OK: false, Error: fmt.Sprintf("spawn daemon: %v", err), Elapsed: time.Since(t0).Seconds()}
	}

	// Wait up to 3s for daemon to write PID file / acquire lock
	confirmedPID := 0
	confirmedLock := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if rpid, _ := GetRunningPID(paths); rpid == pid || (rpid > 0 && IsLockHeld(paths.LockFile)) {
			confirmedPID = rpid
			confirmedLock = IsLockHeld(paths.LockFile)
			break
		}
		if !procutil.IsPIDAlive(pid) {
			return &StartResult{OK: false, Error: "daemon exited immediately after launch", Elapsed: time.Since(t0).Seconds()}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if confirmedPID == 0 {
		confirmedPID = pid
	}
	daemonCTime := procutil.GetPIDCreateTime(confirmedPID)
	// Remove consumed restart.flag only after the replacement daemon has been spawned (and ideally
	// acquired the instance lock) so a concurrent `agy-hub stop` never hits a blind window.
	cleanupConsumedRestart()
	// Release .start.lock only once the new daemon is confirmed holding the instance lock so slow
	// startups cannot race with a concurrent `agy-hub start` spawning a duplicate daemon.
	if confirmedLock {
		releaseStartLock()
	}
	emit("daemon_spawned", map[string]any{"pid": confirmedPID})

	if !waitReady {
		return &StartResult{OK: true, DaemonPID: confirmedPID, State: ReadState(paths), Elapsed: time.Since(t0).Seconds()}
	}

	return waitHubReadyWithCTime(cfg, paths, confirmedPID, daemonCTime, t0, emit)
}

// WaitHubReady polls daemon state and local ports until Hub/proxy/tunnel are ready, emitting progress events.
func WaitHubReady(cfg *config.Config, paths *config.ResolvedPaths, daemonPID int, onProgress ProgressCallback) *StartResult {
	emit := func(stage string, data map[string]any) {
		if onProgress != nil {
			onProgress(ProgressEvent{Stage: stage, Data: data})
		}
	}
	return waitHubReady(cfg, paths, daemonPID, time.Now(), emit)
}

func waitHubReady(cfg *config.Config, paths *config.ResolvedPaths, daemonPID int, t0 time.Time, emit func(string, map[string]any)) *StartResult {
	return waitHubReadyWithCTime(cfg, paths, daemonPID, procutil.GetPIDCreateTime(daemonPID), t0, emit)
}

func waitHubReadyWithCTime(cfg *config.Config, paths *config.ResolvedPaths, daemonPID int, daemonCTime string, t0 time.Time, emit func(string, map[string]any)) *StartResult {
	waitTimeout := 60 * time.Second
	if cfg.NetworkProbe.Enabled {
		if cfg.NetworkProbe.MaxWaitSecs > 0 {
			waitTimeout = time.Duration(cfg.NetworkProbe.MaxWaitSecs)*time.Second + 45*time.Second
		} else if cfg.NetworkProbe.ConsecutiveSuccesses > 1 {
			minStrict := time.Duration(float64(cfg.NetworkProbe.ConsecutiveSuccesses-1)*cfg.NetworkProbe.SuccessIntervalSecs*float64(time.Second)) +
				time.Duration(float64(cfg.NetworkProbe.ConsecutiveSuccesses)*1500)*time.Millisecond + 60*time.Second
			if minStrict > waitTimeout {
				waitTimeout = minStrict
			}
		}
	}
	deadline := time.Now().Add(waitTimeout)
	var lastProbeAttempts int
	var probeDoneEmitted, hubStartingEmitted bool

	if !cfg.NetworkProbe.Enabled {
		emit("probe_skipped", nil)
		probeDoneEmitted = true
	}

	for time.Now().Before(deadline) {
		if !procutil.PIDStillRunningForStop(daemonPID, daemonCTime) {
			return &StartResult{OK: false, DaemonPID: daemonPID, Error: "daemon exited while waiting for Hub readiness", Elapsed: time.Since(t0).Seconds()}
		}
		st := ReadState(paths)
		if st != nil && st.DaemonPID == daemonPID {
			if cfg.NetworkProbe.Enabled && !probeDoneEmitted {
				if st.Probe.State == "ready" || st.Probe.State == "disabled" {
					data := map[string]any{
						"streak":             st.Probe.Streak,
						"required":           st.Probe.Required,
						"attempts":           st.Probe.Attempts,
						"elapsed_secs":       st.Probe.ElapsedSecs,
						"mode":               st.Probe.Mode,
						"proceed_on_timeout": false,
					}
					if st.Probe.LastLatencyMs != nil {
						data["latency_ms"] = *st.Probe.LastLatencyMs
					}
					emit("probe_passed", data)
					probeDoneEmitted = true
				} else if st.Probe.State == "timeout" && cfg.NetworkProbe.OnTimeout == "proceed" {
					data := map[string]any{
						"streak":             st.Probe.Streak,
						"required":           st.Probe.Required,
						"attempts":           st.Probe.Attempts,
						"elapsed_secs":       st.Probe.ElapsedSecs,
						"proceed_on_timeout": true,
					}
					if st.Probe.LastLatencyMs != nil {
						data["latency_ms"] = *st.Probe.LastLatencyMs
					}
					emit("probe_passed", data)
					probeDoneEmitted = true
				} else if (st.Probe.State == "timeout" && cfg.NetworkProbe.OnTimeout == "abort") || st.AgyState == "probe_timeout" {
					return &StartResult{
						OK:        false,
						DaemonPID: daemonPID,
						State:     st,
						Error:     "network stability probe timed out (on_timeout=abort)",
						Elapsed:   time.Since(t0).Seconds(),
					}
				} else if st.Probe.Attempts > lastProbeAttempts {
					lastProbeAttempts = st.Probe.Attempts
					emit("probe_progress", map[string]any{
						"streak":       st.Probe.Streak,
						"required":     st.Probe.Required,
						"attempts":     st.Probe.Attempts,
						"elapsed_secs": st.Probe.ElapsedSecs,
						"mode":         st.Probe.Mode,
						"last_error":   st.Probe.LastError,
					})
				}
			}
			if !hubStartingEmitted && (st.AgyState == "starting" || st.AgyState == "running") {
				emit("hub_starting", map[string]any{"agy_pid": st.AgyPID})
				hubStartingEmitted = true
			}

			hubReady := st.AgyState == "running" && st.SessionReady && IsPortOpen(cfg.HubHost, cfg.HubPort)
			proxyReady := !cfg.ProxyEnabled() || IsPortOpen(cfg.ProxyHost, cfg.ProxyPort)
			if hubReady && proxyReady {
				emit("hub_ready", map[string]any{"agy_pid": st.AgyPID, "port": cfg.HubPort, "version": st.AgyServerVersion})
				if cfg.ProxyEnabled() {
					emit("proxy_ready", map[string]any{"host": cfg.ProxyHost, "port": cfg.ProxyPort})
				}
				if cfg.TunnelEnabled() {
					// Give SSH tunnel up to 3s to confirm connected.
					tunDeadline := time.Now().Add(3 * time.Second)
					for time.Now().Before(tunDeadline) {
						st2 := ReadState(paths)
						if st2 != nil {
							st = st2
							if st2.SSHState == "connected" {
								break
							}
						}
						time.Sleep(150 * time.Millisecond)
					}
					if st.SSHState == "connected" {
						emit("tunnel_ready", map[string]any{"host": cfg.SSH.Host, "remote_port": cfg.SSH.RemotePort})
					} else {
						emit("tunnel_pending", map[string]any{"state": st.SSHState})
					}
				}
				return &StartResult{OK: true, DaemonPID: daemonPID, State: st, Elapsed: time.Since(t0).Seconds()}
			}
		}
		time.Sleep(150 * time.Millisecond)
	}

	stLast := ReadState(paths)
	agyState := "unknown"
	probeSummary := "unknown"
	if stLast != nil {
		if stLast.AgyState != "" {
			agyState = stLast.AgyState
		}
		probeSummary = fmt.Sprintf("%s(%d/%d)", stLast.Probe.State, stLast.Probe.Streak, stLast.Probe.Required)
	}
	hubListen := IsPortOpen(cfg.HubHost, cfg.HubPort)
	proxyListen := !cfg.ProxyEnabled() || IsPortOpen(cfg.ProxyHost, cfg.ProxyPort)
	errMsg := fmt.Sprintf("timed out waiting for agy --hub to become ready (agy_state=%s, probe=%s, hub_listen=%v, proxy_listen=%v, log=%s)",
		agyState, probeSummary, hubListen, proxyListen, paths.LogFile)
	return &StartResult{
		OK:        false,
		DaemonPID: daemonPID,
		State:     stLast,
		Error:     errMsg,
		Elapsed:   time.Since(t0).Seconds(),
	}
}

// StopResult reports structured stop outcome.
type StopResult struct {
	OK          bool    `json:"ok"`
	WasRunning  bool    `json:"was_running"`
	PID         int     `json:"pid,omitempty"`
	ForceKilled bool    `json:"force_killed,omitempty"`
	Elapsed     float64 `json:"elapsed_secs"`
	Error       string  `json:"error,omitempty"`
}

// StopDaemon gracefully signals the daemon via stop.flag, falling back to verified force kill on timeout.
func StopDaemon(paths *config.ResolvedPaths, timeout time.Duration, onProgress ProgressCallback) *StopResult {
	t0 := time.Now()
	emit := func(stage string, data map[string]any) {
		if onProgress != nil {
			onProgress(ProgressEvent{Stage: stage, Data: data})
		}
	}

	pid, ctime := GetRunningPID(paths)
	if pid <= 0 {
		if IsLockHeld(paths.LockFile) {
			// A daemon holds the instance lock (e.g. mid-startup before writing PID file, or PID file removed).
			// Write stop.flag so the lock-holding daemon exits gracefully, then wait for lock release.
			if !isUnsafeLink(paths.StopFlag) {
				_ = atomicWrite(paths.StopFlag, []byte(fmt.Sprintf("%d\n", time.Now().Unix())), 0o600)
				emit("stop_signal_sent", map[string]any{"pid": 0, "reason": "lock_held_without_pid"})
				waitLimit := timeout
				if waitLimit <= 0 {
					waitLimit = 5 * time.Second
				}
				deadline := time.Now().Add(waitLimit)
				startLockPath := filepath.Join(paths.RunDir, ".start.lock")
				for time.Now().Before(deadline) {
					handoffActive := IsLockHeld(startLockPath)
					if !handoffActive {
						if st, err := os.Lstat(paths.RestartFlag); err == nil && !isUnsafeLink(paths.RestartFlag) && st.Mode().IsRegular() {
							handoffActive = true
						}
					}
					if !IsLockHeld(paths.LockFile) && !handoffActive {
						removeIfNotSymlink(paths.StopFlag)
						emit("stop_done", map[string]any{"pid": 0, "force_killed": false})
						return &StopResult{
							OK:         true,
							WasRunning: true,
							Elapsed:    time.Since(t0).Seconds(),
						}
					}
					time.Sleep(100 * time.Millisecond)
				}
				// Clean up stop.flag on timeout so a stale flag cannot abort a subsequent direct start.
				removeIfNotSymlink(paths.StopFlag)
			}
			return &StopResult{
				OK:         false,
				WasRunning: true,
				Elapsed:    time.Since(t0).Seconds(),
				Error:      "no valid PID file found, but instance lock is still held",
			}
		}
		// If a self-handoff restart or startup is currently mid-transition (restart.flag present or .start.lock held),
		// write stop.flag and wait briefly for transition to settle so the replacement daemon is either aborted or stopped cleanly.
		startLockPath := filepath.Join(paths.RunDir, ".start.lock")
		restartFlagExists := false
		if st, err := os.Lstat(paths.RestartFlag); err == nil && !isUnsafeLink(paths.RestartFlag) && st.Mode().IsRegular() {
			restartFlagExists = true
		}
		if restartFlagExists || IsLockHeld(startLockPath) {
			_ = atomicWrite(paths.StopFlag, []byte(fmt.Sprintf("%d\n", time.Now().Unix())), 0o600)
			waitEnd := time.Now().Add(3 * time.Second)
			for time.Now().Before(waitEnd) {
				if IsLockHeld(paths.LockFile) {
					// Replacement daemon already acquired the lock; leave stop.flag for it to exit cleanly and wait.
					if !IsLockHeld(startLockPath) {
						break
					}
				} else if !IsLockHeld(startLockPath) {
					if _, serr := os.Lstat(paths.RestartFlag); errors.Is(serr, os.ErrNotExist) {
						// Handoff aborted cleanly before acquiring instance lock; safe to remove stop.flag.
						removeIfNotSymlink(paths.StopFlag)
						emit("stop_not_running", nil)
						return &StopResult{OK: true, WasRunning: false, Elapsed: time.Since(t0).Seconds()}
					}
				}
				time.Sleep(100 * time.Millisecond)
			}
			if !IsLockHeld(paths.LockFile) {
				removeIfNotSymlink(paths.StopFlag)
				emit("stop_not_running", nil)
				return &StopResult{OK: true, WasRunning: false, Elapsed: time.Since(t0).Seconds()}
			}
			// Wait for the replacement daemon to honor stop.flag and release the instance lock.
			lockWait := timeout
			if lockWait <= 0 {
				lockWait = 5 * time.Second
			}
			lockDeadline := time.Now().Add(lockWait)
			for time.Now().Before(lockDeadline) {
				if !IsLockHeld(paths.LockFile) {
					removeIfNotSymlink(paths.StopFlag)
					emit("stop_done", map[string]any{"pid": 0, "force_killed": false})
					return &StopResult{OK: true, WasRunning: true, Elapsed: time.Since(t0).Seconds()}
				}
				time.Sleep(100 * time.Millisecond)
			}
			removeIfNotSymlink(paths.StopFlag)
			return &StopResult{
				OK:         false,
				WasRunning: true,
				Elapsed:    time.Since(t0).Seconds(),
				Error:      "replacement daemon during self-handoff did not stop within timeout",
			}
		}
		removeIfNotSymlink(paths.StopFlag)
		emit("stop_not_running", nil)
		return &StopResult{OK: true, WasRunning: false, Elapsed: time.Since(t0).Seconds()}
	}

	type childProc struct {
		pid   int
		ctime string
	}
	var children []childProc
	var knownHubPID int
	if st := ReadState(paths); st != nil && st.DaemonPID == pid {
		if st.AgyPID > 0 {
			knownHubPID = st.AgyPID
			if st.AgyPIDCTime != "" {
				children = append(children, childProc{pid: st.AgyPID, ctime: st.AgyPIDCTime})
			}
		}
	}

	// Write stop.flag atomically.
	if err := atomicWrite(paths.StopFlag, []byte(fmt.Sprintf("%d\n", time.Now().Unix())), 0o600); err != nil {
		return &StopResult{
			OK:         false,
			WasRunning: true,
			PID:        pid,
			Elapsed:    time.Since(t0).Seconds(),
			Error:      err.Error(),
		}
	}
	emit("stop_signal_sent", map[string]any{"pid": pid, "hub_pid": knownHubPID})

	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !procutil.PIDStillRunningForStop(pid, ctime) && !IsLockHeld(paths.LockFile) {
			removeIfNotSymlink(paths.PIDFile)
			removeIfNotSymlink(paths.StopFlag)
			emit("stop_done", map[string]any{"pid": pid, "force_killed": false, "elapsed": time.Since(t0).Seconds()})
			return &StopResult{OK: true, WasRunning: true, PID: pid, Elapsed: time.Since(t0).Seconds()}
		}
		time.Sleep(150 * time.Millisecond)
	}

	// Force kill fallback (only if a non-empty PID creation time fingerprint still matches!).
	forceKilled := false
	if procutil.PIDStillRunningForStop(pid, ctime) || IsLockHeld(paths.LockFile) {
		if ctime == "" || !procutil.PIDMatchesCreateTime(pid, ctime) {
			if IsLockHeld(paths.LockFile) || procutil.IsPIDAlive(pid) {
				return &StopResult{
					OK:         false,
					WasRunning: true,
					PID:        pid,
					Elapsed:    time.Since(t0).Seconds(),
					Error:      fmt.Sprintf("daemon (PID %d) is still running or lock is held, but create time fingerprint is missing/mismatched; refusing blind kill", pid),
				}
			}
		} else {
			// Re-read state.json right before force kill so any `agy --hub` spawned after stop.flag
			// was written is also included in the verified cleanup list.
			if stNow := ReadState(paths); stNow != nil && stNow.DaemonPID == pid && stNow.AgyPID > 0 && stNow.AgyPIDCTime != "" {
				seenChild := false
				for _, ch := range children {
					if ch.pid == stNow.AgyPID && ch.ctime == stNow.AgyPIDCTime {
						seenChild = true
						break
					}
				}
				if !seenChild {
					children = append(children, childProc{pid: stNow.AgyPID, ctime: stNow.AgyPIDCTime})
				}
			}
			stopManagedAutostartService(paths)
			emit("stop_force_kill", map[string]any{"pid": pid})
			procutil.KillProcessTreeVerified(pid, ctime)
			forceKilled = true
			for _, ch := range children {
				if ch.ctime != "" && procutil.PIDMatchesCreateTime(ch.pid, ch.ctime) {
					procutil.KillProcessTreeVerified(ch.pid, ch.ctime)
				}
			}
			killWait := time.Now().Add(3 * time.Second)
			for time.Now().Before(killWait) {
				if !procutil.PIDStillRunningForStop(pid, ctime) && !IsLockHeld(paths.LockFile) {
					break
				}
				time.Sleep(150 * time.Millisecond)
			}
		}
	} else {
		// Even if the daemon exited right before the fallback branch, still clean up any orphaned tracked children.
		for _, ch := range children {
			if ch.ctime != "" && procutil.PIDMatchesCreateTime(ch.pid, ch.ctime) {
				procutil.KillProcessTreeVerified(ch.pid, ch.ctime)
			}
		}
	}

	if procutil.PIDStillRunningForStop(pid, ctime) || IsLockHeld(paths.LockFile) {
		return &StopResult{
			OK:          false,
			WasRunning:  true,
			PID:         pid,
			ForceKilled: forceKilled,
			Elapsed:     time.Since(t0).Seconds(),
			Error:       fmt.Sprintf("failed to stop daemon (PID %d): process or instance lock still active", pid),
		}
	}

	removeIfNotSymlink(paths.PIDFile)
	removeIfNotSymlink(paths.StopFlag)
	emit("stop_done", map[string]any{"pid": pid, "force_killed": forceKilled, "elapsed": time.Since(t0).Seconds()})
	return &StopResult{OK: true, WasRunning: true, PID: pid, ForceKilled: forceKilled, Elapsed: time.Since(t0).Seconds()}
}

// ReadTailLines reads the last maxLines lines from file (reading at most maxBytes from EOF) and redacts secrets.
func ReadTailLines(path string, maxLines int, maxBytes int64) []string {
	if isUnsafeLink(path) {
		return nil
	}
	f, err := OpenReadOnlyShareDelete(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() == 0 {
		return nil
	}
	start := int64(0)
	if fi.Size() > maxBytes {
		start = fi.Size() - maxBytes
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return nil
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return nil
	}
	if start > 0 {
		if idx := bytes.IndexByte(b, '\n'); idx >= 0 {
			b = b[idx+1:]
		}
	}
	rawLines := strings.Split(strings.TrimRight(string(b), "\r\n"), "\n")
	if len(rawLines) > maxLines {
		rawLines = rawLines[len(rawLines)-maxLines:]
	}
	out := make([]string, 0, len(rawLines))
	for _, ln := range rawLines {
		ln = strings.TrimRight(ln, "\r")
		if strings.TrimSpace(ln) != "" {
			out = append(out, config.RedactSecrets(ln))
		}
	}
	return out
}

// ReadDiagnosticLogs collects recent redacted log & err log lines for failure diagnostics.
func ReadDiagnosticLogs(paths *config.ResolvedPaths) (logs, errLogs []string) {
	return ReadTailLines(paths.LogFile, 8, 32768), ReadTailLines(paths.ErrLogFile, 6, 32768)
}

// RemoveFileWithRetry removes a non-symlink regular file with brief backoff retries
// to tolerate transient file-handle locks on Windows (e.g. AV/indexer scanners).
func RemoveFileWithRetry(p string) error {
	if isUnsafeLink(p) {
		return fmt.Errorf("refusing to remove unsafe link: %s", p)
	}
	var lastErr error
	for i := 0; i < 5; i++ {
		err := os.Remove(p)
		if err == nil || errors.Is(err, os.ErrNotExist) {
			return nil
		}
		lastErr = err
		time.Sleep(30 * time.Millisecond)
	}
	return lastErr
}

var ErrAlreadyRunning = errors.New("agy-hub daemon is already running")

// IsAutostartDaemonArgs reports whether CLI arguments invoke `run` in `--daemon --autostart` mode.
// It accurately skips values of value-taking persistent/run flags and respects `--` and `--help`.
func IsAutostartDaemonArgs(args []string) bool {
	valueFlags := map[string]bool{
		"-c":            true,
		"--config":      true,
		"--home":        true,
		"--log-file":    true,
		"--log-level":   true,
		"--run-dir":     true,
		"--cache-dir":   true,
		"--agy-bin":     true,
		"--launch-mode": true,
		"--hub-port":    true,
		"--proxy-port":  true,
		"--proxy-host":  true,
	}
	subcmd := ""
	daemon := false
	autostart := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if arg == "-h" || arg == "--help" {
			return false
		}
		if arg == "--daemon" {
			daemon = true
			continue
		}
		if strings.HasPrefix(arg, "--daemon=") {
			v, err := strconv.ParseBool(strings.TrimPrefix(arg, "--daemon="))
			if err != nil {
				return false
			}
			daemon = v
			continue
		}
		if arg == "--autostart" {
			autostart = true
			continue
		}
		if strings.HasPrefix(arg, "--autostart=") {
			v, err := strconv.ParseBool(strings.TrimPrefix(arg, "--autostart="))
			if err != nil {
				return false
			}
			autostart = v
			continue
		}
		if valueFlags[arg] {
			i++
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if subcmd == "" {
			subcmd = arg
		}
	}
	return subcmd == "run" && daemon && autostart
}

// EarlyDetachAutostartConsole hides and detaches the Windows console at process entry
// for `run --daemon --autostart` launches, minimizing visible startup flicker without
// using LOLBin wrappers or altering manual `run --daemon` terminal error reporting.
func EarlyDetachAutostartConsole(args []string) bool {
	if runtime.GOOS != "windows" || !IsAutostartDaemonArgs(args) {
		return false
	}
	DetachConsoleForDaemon()
	return true
}
