package ptyproc

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/probe"
	"github.com/hughcube/agy-hub/internal/procutil"
)

const (
	slidingTailChars      = 128
	SoftRestartCooldown   = 5 * time.Second
	SoftRestartGrace      = 5 * time.Second
	PortReleaseWait       = 2 * time.Second
	StartupReadyTimeout   = 30 * time.Second
)

var (
	ansiCursorRightRe = regexp.MustCompile(`\x1b\[\d*C`)
	ansiCSIRe         = regexp.MustCompile(`\x1b\[[0-9;:?><= ]*[a-zA-Z~@]`)
	ansiOSCRe         = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	serverVersionRe   = regexp.MustCompile(`Server\s+version:\s*([0-9A-Za-z._-]+)`)
)

// AuthExchanger is the minimal interface needed from proxy.AuthStore.
type AuthExchanger interface {
	SetBootstrap(token string) bool
	MatchesBootstrap(token string) bool
	EnsureSessionToken(forceRefresh bool) string
	GetSession() string
	Clear()
	Snapshot() (bootstrapReady, sessionReady bool, updatedAt float64)
}

func StripANSI(s string) string {
	// Windows ConPTY often optimizes spaces into CSI cursor-forward sequences (\x1b[nC).
	// Preserve a single space so adjacent banner words (e.g. "Server version:") do not fuse.
	s = ansiOSCRe.ReplaceAllString(s, "")
	s = ansiCursorRightRe.ReplaceAllString(s, " ")
	return ansiCSIRe.ReplaceAllString(s, "")
}

// compactPTYLogLine collapses runs of ConPTY screen-padding spaces into a single space for clean logs.
func compactPTYLogLine(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inSpace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '\t' {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		inSpace = false
		b.WriteByte(c)
	}
	return strings.TrimSpace(b.String())
}

// isNoisyPTYProgressLine identifies repetitive high-frequency ConPTY stream redraw lines
// that should be demoted to DEBUG to preserve log rotation quota.
func isNoisyPTYProgressLine(s string) bool {
	if s == "Reading web response" {
		return true
	}
	return strings.Contains(s, "Reading response stream... (Number of bytes read:") &&
		!strings.Contains(s, "Open in your browser:")
}

// ResolveAgyExecutable finds the native `agy` binary across Windows/macOS/Linux.
func ResolveAgyExecutable(configuredBin, baseDir string) (string, error) {
	if strings.TrimSpace(configuredBin) != "" {
		p := config.ExpandPath(configuredBin, baseDir)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p, nil
		}
		return "", fmt.Errorf("configured agy_bin not found: %s", p)
	}

	home, _ := os.UserHomeDir()
	var names []string
	var fallbacks []string
	if runtime.GOOS == "windows" {
		names = []string{"agy.exe", "agy"}
		if lad := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); lad != "" {
			fallbacks = append(fallbacks, filepath.Join(lad, "agy", "bin", "agy.exe"))
		}
		if home != "" {
			fallbacks = append(fallbacks, filepath.Join(home, ".local", "bin", "agy.exe"))
		}
	} else {
		names = []string{"agy"}
		if home != "" {
			fallbacks = append(fallbacks, filepath.Join(home, ".local", "bin", "agy"))
		}
		fallbacks = append(fallbacks, "/opt/homebrew/bin/agy", "/usr/local/bin/agy")
	}

	for _, n := range names {
		if found, err := exec.LookPath(n); err == nil {
			return found, nil
		}
	}
	for _, fb := range fallbacks {
		if info, err := os.Stat(fb); err == nil && !info.IsDir() {
			return fb, nil
		}
	}
	return "", fmt.Errorf("agy executable not found in PATH; set agy_bin in config.json or --agy-bin")
}

// ProcessPTYBuffer strips ANSI sequences, emits complete lines, and preserves a 128-char sliding tail
// so tokens crossing read boundaries are never split.
func ProcessPTYBuffer(pending string, onLine func(string)) string {
	clean := StripANSI(pending)
	if strings.ContainsAny(clean, "\r\n") {
		var parts []string
		start := 0
		for i := 0; i < len(clean); i++ {
			if clean[i] == '\r' || clean[i] == '\n' {
				parts = append(parts, clean[start:i])
				for i+1 < len(clean) && (clean[i+1] == '\r' || clean[i+1] == '\n') {
					i++
				}
				start = i + 1
			}
		}
		tail := ""
		if start < len(clean) {
			tail = clean[start:]
		}
		for _, p := range parts {
			if s := strings.TrimSpace(p); s != "" {
				onLine(s)
			}
		}
		return trimLongTail(tail, onLine)
	}
	return trimLongTail(clean, onLine)
}

func trimLongTail(tail string, onLine func(string)) string {
	if len(tail) <= 1024 {
		return tail
	}
	cut := len(tail) - slidingTailChars
	if ws := strings.LastIndexByte(tail[:cut], ' '); ws > 0 {
		cut = ws
	} else {
		// Advance past any UTF-8 continuation bytes so multi-byte characters are never split.
		for cut < len(tail) && !utf8.RuneStart(tail[cut]) {
			cut++
		}
	}
	// Never flush through a short unterminated CSI/OSC escape sequence spanning read boundaries,
	// while keeping pending strictly bounded if the child emits non-CSI escapes (e.g. \x1b=) or huge unterminated OSC.
	if escIdx := strings.LastIndexByte(tail[:cut], '\x1b'); escIdx > 0 && cut-escIdx <= 256 {
		if escIdx+1 == len(tail) || tail[escIdx+1] == '[' || tail[escIdx+1] == ']' {
			cut = escIdx
		}
	}
	if flush := strings.TrimSpace(tail[:cut]); flush != "" {
		onLine(flush)
	}
	return tail[cut:]
}

// splitCompleteUTF8 splits buf into (validCompleteUTF8, incompleteTrailingBytes) so multi-byte UTF-8 runes
// spanning 4096-byte PTY read boundaries are never corrupted into U+FFFD.
func splitCompleteUTF8(buf []byte) ([]byte, []byte) {
	n := len(buf)
	if n == 0 {
		return nil, nil
	}
	// Walk backward at most utf8.UTFMax-1 (3) bytes to find the start of the last rune.
	start := n - 1
	limit := max(0, n-utf8.UTFMax)
	for start > limit && !utf8.RuneStart(buf[start]) {
		start--
	}
	if utf8.RuneStart(buf[start]) && !utf8.FullRune(buf[start:]) {
		return buf[:start], buf[start:]
	}
	return buf, nil
}

func waitPortReleased(ctx context.Context, host string, port int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	dialAddr := config.FormatHostPort(config.DialHost(host), port)
	for ctx.Err() == nil {
		conn, err := net.DialTimeout("tcp", dialAddr, 200*time.Millisecond)
		if err != nil {
			return true
		}
		_ = conn.Close()
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(50 * time.Millisecond):
		}
	}
	return false
}

// Supervisor manages the lifecycle of `agy --hub`, pre-flight probing, token exchange, and soft restarts.
type Supervisor struct {
	cfg            *config.Config
	paths          *config.ResolvedPaths
	auth           AuthExchanger
	prober         *probe.Prober
	onStateChange  func()
	onNetworkReady func()
	onSessionReady func()

	mu                   sync.Mutex
	pid                  int
	pidCreateTime        string
	proc                 *PTYProcess
	activeRunCancel      context.CancelFunc
	probeCancel          context.CancelFunc
	probeSkipped         bool
	state                string
	restarts             int
	serverVersion        string
	restartRequested     bool
	softRestartActive    bool
	lastRestartDone      time.Time
	enteredRunning       bool
	exitingRun           bool
	networkReadyNotified bool
	autostart            bool

	wakeCh chan struct{}
	doneCh chan struct{}
	ctx    context.Context
	cancel context.CancelFunc
}

func NewSupervisor(
	cfg *config.Config,
	paths *config.ResolvedPaths,
	auth AuthExchanger,
	prober *probe.Prober,
	onStateChange, onNetworkReady, onSessionReady func(),
) *Supervisor {
	if prober == nil {
		prober = probe.NewProber(cfg.NetworkProbe)
	}
	return &Supervisor{
		cfg:            cfg,
		paths:          paths,
		auth:           auth,
		prober:         prober,
		onStateChange:  onStateChange,
		onNetworkReady: onNetworkReady,
		onSessionReady: onSessionReady,
		state:          "init",
		wakeCh:         make(chan struct{}, 1),
	}
}

// SetAutostart marks whether this supervisor was launched via OS boot/login autostart
// so the initial network stability probe enforces full strict consecutive_successes.
func (s *Supervisor) SetAutostart(v bool) {
	s.mu.Lock()
	s.autostart = v
	s.mu.Unlock()
}

func (s *Supervisor) isAutostart() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.autostart
}

func (s *Supervisor) PID() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pid
}

func (s *Supervisor) PIDCreateTime() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pidCreateTime
}

func (s *Supervisor) State() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

func (s *Supervisor) Restarts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restarts
}

func (s *Supervisor) ServerVersion() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.serverVersion
}

func (s *Supervisor) ProbeSnapshot() probe.Status {
	return s.prober.Snapshot()
}

func (s *Supervisor) ReadinessStatus() (string, probe.Status) {
	return s.State(), s.prober.Snapshot()
}

func (s *Supervisor) notifyWake() {
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

func (s *Supervisor) setState(st string) {
	s.mu.Lock()
	changed := s.state != st
	s.state = st
	s.mu.Unlock()
	if changed && s.onStateChange != nil {
		s.onStateChange()
	}
}

func (s *Supervisor) markSessionReady(runCtx context.Context) {
	notifyReady := false
	s.mu.Lock()
	if runCtx.Err() != nil || s.restartRequested || s.exitingRun {
		s.mu.Unlock()
		return
	}
	if s.state == "starting" {
		s.state = "running"
		s.enteredRunning = true
		notifyReady = true
	}
	if s.softRestartActive {
		s.softRestartActive = false
		s.lastRestartDone = time.Now()
	}
	s.mu.Unlock()
	if s.onStateChange != nil {
		s.onStateChange()
	}
	if notifyReady && s.onSessionReady != nil {
		s.onSessionReady()
	}
}

func (s *Supervisor) isProbeSkipped() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.probeSkipped
}

// SkipNetworkProbe interrupts an active network stability probe (or probe_timeout backoff)
// and launches `agy --hub` immediately. Returns (accepted, reason).
func (s *Supervisor) SkipNetworkProbe() (bool, string) {
	s.mu.Lock()
	if s.ctx != nil && s.ctx.Err() != nil {
		s.mu.Unlock()
		return false, "stopping"
	}
	st := s.state
	if st != "waiting_network" && st != "probe_timeout" {
		s.mu.Unlock()
		return false, st
	}
	if s.probeSkipped {
		s.mu.Unlock()
		return true, "already_starting"
	}
	s.probeSkipped = true
	cancel := s.probeCancel
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	return true, "starting"
}

// RestartStatus returns (reloading, cooldownRemainingSecs).
func (s *Supervisor) RestartStatus() (bool, float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	reloading := s.restartRequested || s.softRestartActive ||
		s.state == "soft_restarting" || s.state == "starting" || s.state == "restarting"
	if reloading || s.lastRestartDone.IsZero() {
		return reloading, 0
	}
	rem := (SoftRestartCooldown - time.Since(s.lastRestartDone)).Seconds()
	if rem < 0 {
		rem = 0
	}
	return false, float64(int(rem*10+0.5)) / 10.0
}

// RequestRestart requests a thread-safe controlled soft restart of `agy --hub`.
func (s *Supervisor) RequestRestart() (bool, string, float64) {
	s.mu.Lock()
	if s.ctx != nil && s.ctx.Err() != nil {
		s.mu.Unlock()
		return false, "stopping", 0
	}
	if s.restartRequested || s.softRestartActive ||
		s.state == "soft_restarting" || s.state == "starting" || s.state == "restarting" {
		s.mu.Unlock()
		return false, "restarting", 0
	}
	if s.exitingRun || s.state != "running" || s.proc == nil {
		s.mu.Unlock()
		return false, "not_running", 0
	}
	if !s.lastRestartDone.IsZero() {
		rem := (SoftRestartCooldown - time.Since(s.lastRestartDone)).Seconds()
		if rem > 0 {
			s.mu.Unlock()
			return false, "cooldown", float64(int(rem*10+0.5)) / 10.0
		}
	}
	s.restartRequested = true
	s.softRestartActive = true
	s.state = "soft_restarting"
	s.mu.Unlock()

	s.auth.Clear()
	slog.Info("accepted controlled soft restart request for agy --hub")
	s.notifyWake()
	if s.onStateChange != nil {
		s.onStateChange()
	}
	return true, "restarting", 0
}

func (s *Supervisor) exchangeAsync(expectedBootstrap string, runCtx context.Context) {
	go func() {
		delays := []time.Duration{
			100 * time.Millisecond, 300 * time.Millisecond, 800 * time.Millisecond,
			1500 * time.Millisecond, 2 * time.Second, 3 * time.Second,
		}
		type ctxExchanger interface {
			EnsureSessionTokenCtx(ctx context.Context, forceRefresh, respectCooldown bool) string
		}
		for attempt := 0; ; attempt++ {
			if runCtx.Err() != nil {
				return
			}
			if expectedBootstrap != "" && !s.auth.MatchesBootstrap(expectedBootstrap) {
				return
			}
			var sess string
			if ce, ok := s.auth.(ctxExchanger); ok {
				sess = ce.EnsureSessionTokenCtx(runCtx, false, true)
			} else {
				sess = s.auth.EnsureSessionToken(false)
			}
			if sess != "" {
				slog.Info("exchanged hub bootstrapToken -> sessionToken (kept in memory only)")
				s.markSessionReady(runCtx)
				return
			}
			d := delays[len(delays)-1]
			if attempt < len(delays) {
				d = delays[attempt]
			}
			t := time.NewTimer(d)
			select {
			case <-runCtx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
	}()
}

func (s *Supervisor) buildBannerTokenRe() *regexp.Regexp {
	hostAlts := []string{"localhost", `127\.0\.0\.1`, `\[::1\]`}
	hh := strings.TrimSpace(s.cfg.HubHost)
	if hh != "" {
		esc := regexp.QuoteMeta(hh)
		hostAlts = append(hostAlts, esc)
		if strings.Contains(hh, ":") && !strings.HasPrefix(hh, "[") {
			hostAlts = append(hostAlts, regexp.QuoteMeta("["+hh+"]"))
		}
	}
	pat := fmt.Sprintf(`(?i)(?:Open in your browser:\s*|https?://(?:%s):%d/)\S*?#t=([a-zA-Z0-9_.\-=]{7,}[a-zA-Z0-9_\-=])`,
		strings.Join(hostAlts, "|"), s.cfg.HubPort)
	return regexp.MustCompile(pat)
}

func (s *Supervisor) runOnce(ctx context.Context, exe string, env []string) (int, time.Duration, error) {
	baseDir := ""
	if s.paths != nil {
		baseDir = s.paths.ConfigDir
	}
	args := s.cfg.Hub.BuildCLIArgs(exe, s.cfg.HubPort, baseDir)
	cwd, _ := os.UserHomeDir()
	if s.cfg.Hub.Cwd != "" {
		cwd = config.ExpandPath(s.cfg.Hub.Cwd, baseDir)
	}
	startedAt := time.Now()
	runCtx, runCancel := context.WithCancel(ctx)

	s.mu.Lock()
	s.enteredRunning = false
	s.exitingRun = false
	s.activeRunCancel = runCancel
	s.mu.Unlock()

	proc, err := SpawnPTY(args, env, cwd)
	if err != nil {
		runCancel()
		s.mu.Lock()
		s.activeRunCancel = nil
		s.mu.Unlock()
		slog.Error("spawn agy --hub PTY failed", "error", err)
		return -1, time.Since(startedAt), err
	}
	ctime := procutil.GetPIDCreateTime(proc.PID())

	s.mu.Lock()
	s.proc = proc
	s.pid = proc.PID()
	s.pidCreateTime = ctime
	s.mu.Unlock()

	bannerRe := s.buildBannerTokenRe()
	var bannerLocked, versionLocked bool

	onLine := func(line string) {
		if runCtx.Err() == nil {
			if !versionLocked {
				if m := serverVersionRe.FindStringSubmatch(line); len(m) == 2 {
					s.mu.Lock()
					s.serverVersion = m[1]
					s.mu.Unlock()
					versionLocked = true
				}
			}
			if !bannerLocked {
				if m := bannerRe.FindStringSubmatch(line); len(m) == 2 {
					tok := m[1]
					if s.auth.SetBootstrap(tok) {
						slog.Info("captured authoritative hub bootstrapToken from PTY banner")
						s.exchangeAsync(tok, runCtx)
						if s.onStateChange != nil {
							s.onStateChange()
						}
					}
					bannerLocked = true
				}
			}
		}
		logLine := compactPTYLogLine(config.RedactSecrets(line))
		if isNoisyPTYProgressLine(logLine) {
			slog.Debug("[agy:pty] " + logLine)
		} else {
			slog.Info("[agy:pty] " + logLine)
		}
	}

	s.setState("starting")
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		var pending string
		var leftover []byte
		for {
			chunk := proc.ReadChunk(4096)
			if len(chunk) == 0 {
				break
			}
			buf := append(leftover, chunk...)
			complete, rem := splitCompleteUTF8(buf)
			pending += string(complete)
			leftover = append(leftover[:0], rem...)
			pending = ProcessPTYBuffer(pending, onLine)
		}
		if len(leftover) > 0 {
			pending += string(leftover)
		}
		if tail := strings.TrimSpace(StripANSI(pending)); tail != "" {
			onLine(tail)
		}
	}()

	rc := -1
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

loop:
	for ctx.Err() == nil {
		s.mu.Lock()
		reqRestart := s.restartRequested
		isStarting := s.state == "starting"
		s.mu.Unlock()
		if reqRestart {
			break
		}
		if isStarting && s.auth.GetSession() != "" {
			s.markSessionReady(runCtx)
			isStarting = false
		}
		if isStarting && time.Since(startedAt) >= StartupReadyTimeout {
			bootReady, sessReady, _ := s.auth.Snapshot()
			slog.Error("agy hub startup watchdog timeout; terminating and retrying",
				"elapsed", time.Since(startedAt).Round(time.Millisecond),
				"bootstrap_ready", bootReady, "session_ready", sessReady)
			rc = -2
			break
		}
		if code, exited := proc.Poll(); exited {
			rc = code
			s.mu.Lock()
			s.exitingRun = true
			if s.state == "running" && !s.restartRequested {
				s.state = "restarting"
			}
			s.mu.Unlock()
			break
		}
		select {
		case <-ctx.Done():
			break loop
		case <-s.wakeCh:
		case <-ticker.C:
		}
	}

	runCancel()
	s.mu.Lock()
	s.exitingRun = true
	if s.state == "running" && !s.restartRequested {
		s.state = "restarting"
	}
	grace := 2500 * time.Millisecond
	if s.restartRequested && ctx.Err() == nil {
		grace = SoftRestartGrace
	}
	s.mu.Unlock()

	proc.TerminateTree(grace)
	select {
	case <-drainDone:
	case <-time.After(3 * time.Second):
	}

	s.mu.Lock()
	s.proc = nil
	s.pid = 0
	s.pidCreateTime = ""
	s.activeRunCancel = nil
	s.mu.Unlock()

	return rc, time.Since(startedAt), nil
}

func (s *Supervisor) runLoop(ctx context.Context) {
	defer close(s.doneCh)
	backoffIdx := 0
	attemptIdx := 0
	skipProbeOnce := false
	baseDir := ""
	if s.paths != nil {
		baseDir = s.paths.ConfigDir
	}

	for ctx.Err() == nil {
		exe, err := ResolveAgyExecutable(s.cfg.AgyBin, baseDir)
		if err != nil {
			slog.Error(err.Error())
			s.mu.Lock()
			s.restartRequested = false
			if s.softRestartActive {
				s.softRestartActive = false
				s.lastRestartDone = time.Now()
			}
			s.mu.Unlock()
			s.setState("error")
			sleepCtx(ctx, 15*time.Second)
			continue
		}

		envSlice := s.cfg.Hub.BuildEnv(nil)
		envMap := config.EnvSliceToMap(envSlice)

		skipThisProbe := skipProbeOnce
		skipProbeOnce = false

		shouldProbe := !skipThisProbe && s.cfg.NetworkProbe.Enabled && (attemptIdx == 0 || s.cfg.NetworkProbe.OnRestart)
		if shouldProbe {
			probeCtx, probeCancel := context.WithCancel(ctx)
			s.mu.Lock()
			changed := s.state != "waiting_network"
			s.state = "waiting_network"
			s.probeCancel = probeCancel
			s.probeSkipped = false
			s.mu.Unlock()
			if changed && s.onStateChange != nil {
				s.onStateChange()
			}

			warmFast := !s.isAutostart() && attemptIdx == 0
			ok := s.prober.WaitUntilStableWithMode(probeCtx, envMap, warmFast, func(probe.Status) {
				if s.isProbeSkipped() {
					return
				}
				if s.onStateChange != nil {
					s.onStateChange()
				}
			})
			probeCancel()

			s.mu.Lock()
			skipped := s.probeSkipped
			if ctx.Err() != nil {
				s.probeCancel = nil
				s.probeSkipped = false
				s.mu.Unlock()
				break
			}
			if !ok && skipped {
				s.probeCancel = nil
				s.probeSkipped = false
				s.mu.Unlock()
				s.prober.MarkSkipped()
				slog.Info("network stability probe bypassed by operator; starting agy hub immediately")
				if s.onStateChange != nil {
					s.onStateChange()
				}
			} else if !ok {
				backoffCtx, backoffCancel := context.WithCancel(ctx)
				changed = s.state != "probe_timeout"
				s.state = "probe_timeout"
				s.probeCancel = backoffCancel
				s.probeSkipped = false
				s.mu.Unlock()
				if changed && s.onStateChange != nil {
					s.onStateChange()
				}

				sleepCtx(backoffCtx, time.Duration(config.BackoffSteps[len(config.BackoffSteps)-1])*time.Second)
				backoffCancel()

				s.mu.Lock()
				skippedBackoff := s.probeSkipped
				s.probeCancel = nil
				s.probeSkipped = false
				s.mu.Unlock()

				if ctx.Err() != nil {
					break
				}
				if skippedBackoff {
					s.prober.MarkSkipped()
					slog.Info("probe timeout backoff bypassed by operator; starting agy hub immediately")
					if s.onStateChange != nil {
						s.onStateChange()
					}
					skipProbeOnce = true
				}
				continue
			} else {
				s.probeCancel = nil
				s.probeSkipped = false
				s.mu.Unlock()
			}
		}

		probeState := s.prober.Snapshot().State
		probeTrulyReady := (!shouldProbe && probeState != "skipped") || probeState == "ready"
		if probeTrulyReady && !s.networkReadyNotified {
			s.networkReadyNotified = true
			if s.onNetworkReady != nil {
				s.onNetworkReady()
			}
		}

		attemptIdx++
		cliArgs := s.cfg.Hub.BuildCLIArgs(exe, s.cfg.HubPort, baseDir)
		slog.Info("starting agy hub",
			"cmd", strings.Join(config.RedactCLIArgs(cliArgs), " "),
			"mode", s.cfg.Hub.Mode,
			"permission_mode", s.cfg.Hub.PermissionMode,
			"sandbox", s.cfg.Hub.Sandbox,
		)

		s.setState("starting")
		s.auth.Clear()
		s.mu.Lock()
		s.serverVersion = ""
		s.mu.Unlock()

		rc, uptime, spawnErr := s.runOnce(ctx, exe, envSlice)
		if ctx.Err() != nil {
			break
		}
		if spawnErr != nil {
			s.mu.Lock()
			s.restartRequested = false
			if s.softRestartActive {
				s.softRestartActive = false
				s.lastRestartDone = time.Now()
			}
			s.serverVersion = ""
			s.mu.Unlock()
			s.auth.Clear()
			s.setState("error")
			delay := config.BackoffSteps[min(backoffIdx, len(config.BackoffSteps)-1)]
			backoffIdx++
			sleepCtx(ctx, time.Duration(delay)*time.Second)
			continue
		}

		s.mu.Lock()
		wasSoftRestart := s.restartRequested
		enteredRunning := s.enteredRunning
		s.restartRequested = false
		if !wasSoftRestart && s.softRestartActive {
			s.softRestartActive = false
			s.lastRestartDone = time.Now()
		}
		s.serverVersion = ""
		if !wasSoftRestart {
			s.restarts++
		}
		s.mu.Unlock()
		s.auth.Clear()

		if wasSoftRestart {
			s.setState("soft_restarting")
			if !waitPortReleased(ctx, s.cfg.HubHost, s.cfg.HubPort, PortReleaseWait) && ctx.Err() == nil {
				slog.Warn("hub port still occupied after soft restart wait; proceeding", "port", s.cfg.HubPort)
			}
			backoffIdx = 0
			skipProbeOnce = true
			slog.Info("soft restart old hub exited; launching fresh hub", "rc", rc, "uptime", uptime.Round(time.Millisecond))
			continue
		}

		if rc != -2 && enteredRunning && uptime.Seconds() >= config.HealthyUptime {
			backoffIdx = 0
		}
		delay := config.BackoffSteps[min(backoffIdx, len(config.BackoffSteps)-1)]
		backoffIdx++
		slog.Warn("agy hub exited; restarting", "rc", rc, "uptime", uptime.Round(time.Millisecond), "retry_in_secs", delay)
		s.setState("restarting")
		sleepCtx(ctx, time.Duration(delay)*time.Second)
	}

	s.mu.Lock()
	s.restartRequested = false
	s.softRestartActive = false
	s.mu.Unlock()
	s.setState("stopped")
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func (s *Supervisor) Start(parent context.Context) {
	ctx, cancel := context.WithCancel(parent)
	s.mu.Lock()
	s.ctx = ctx
	s.cancel = cancel
	s.doneCh = make(chan struct{})
	s.mu.Unlock()
	go s.runLoop(ctx)
}

func (s *Supervisor) Stop() {
	s.mu.Lock()
	cancel := s.cancel
	doneCh := s.doneCh
	s.mu.Unlock()
	if cancel != nil {
		cancel()
		s.notifyWake()
	}
	if doneCh != nil {
		select {
		case <-doneCh:
		case <-time.After(8 * time.Second):
			s.mu.Lock()
			proc := s.proc
			s.mu.Unlock()
			if proc != nil {
				proc.TerminateTree(2 * time.Second)
			}
			select {
			case <-doneCh:
			case <-time.After(3 * time.Second):
			}
		}
	}
}
