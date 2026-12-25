package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/keys"
	"github.com/hughcube/agy-hub/internal/procutil"
	"github.com/hughcube/agy-hub/internal/ptyproc"
)

var (
	sshConnectedHints = []string{
		"remote forward success for:",
		"allocated port",
	}
	sshFatalHints = []string{
		"remote port forwarding failed",
		"permission denied",
		"connection refused",
		"connection timed out",
		"could not resolve hostname",
		"host key verification failed",
		"unprotected private key file",
	}
)

// ResolveSSHExecutable locates the native OpenSSH client dynamically without hardcoded drive paths.
func ResolveSSHExecutable(configured ...string) string {
	if len(configured) > 0 && strings.TrimSpace(configured[0]) != "" {
		p := config.ExpandPath(configured[0], "")
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
		if found, err := exec.LookPath(configured[0]); err == nil {
			return found
		}
		return ""
	}
	if runtime.GOOS == "windows" {
		// Prefer OS-native System32 OpenSSH (via SystemRoot/WINDIR env) to avoid MSYS/Git-Bash PTY quirks.
		for _, envKey := range []string{"SystemRoot", "WINDIR"} {
			if root := strings.TrimSpace(os.Getenv(envKey)); root != "" {
				p := filepath.Join(root, "System32", "OpenSSH", "ssh.exe")
				if info, err := os.Stat(p); err == nil && !info.IsDir() {
					return p
				}
			}
		}
		if found, err := exec.LookPath("ssh.exe"); err == nil {
			return found
		}
	}
	if found, err := exec.LookPath("ssh"); err == nil {
		return found
	}
	return ""
}

// SelectBackend resolves "auto" | "openssh" | "gossh".
func SelectBackend(requested string, configuredExe ...string) (string, error) {
	req := strings.ToLower(strings.TrimSpace(requested))
	if req == "" || req == "auto" {
		if ResolveSSHExecutable(configuredExe...) != "" {
			return "openssh", nil
		}
		return "gossh", nil
	}
	switch req {
	case "openssh":
		if ResolveSSHExecutable(configuredExe...) == "" {
			return "", errors.New("openssh backend requested but ssh executable was not found")
		}
		return "openssh", nil
	case "gossh":
		return "gossh", nil
	default:
		return "", fmt.Errorf("unsupported ssh backend %q (allowed: auto, openssh, gossh)", requested)
	}
}

// Supervisor maintains a resilient single-port SSH reverse tunnel isolated from `agy --hub`.
type Supervisor struct {
	cfg           *config.Config
	paths         *config.ResolvedPaths
	backend       string
	onStateChange func()

	mu            sync.Mutex
	activeCmd     *exec.Cmd
	activePID     int
	pidCreateTime string
	state         string
	reconnects    int

	cancel context.CancelFunc
	doneCh chan struct{}
}

func NewSupervisor(cfg *config.Config, paths *config.ResolvedPaths, backendOverride string, onStateChange func()) (*Supervisor, error) {
	chosen := backendOverride
	if chosen == "" {
		chosen = cfg.SSH.Backend
	}
	backend, err := SelectBackend(chosen, cfg.SSH.Executable)
	if err != nil {
		return nil, err
	}
	return &Supervisor{
		cfg:           cfg,
		paths:         paths,
		backend:       backend,
		onStateChange: onStateChange,
		state:         "init",
	}, nil
}

func (s *Supervisor) Backend() string { return s.backend }

func (s *Supervisor) PID() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activePID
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

func (s *Supervisor) Reconnects() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reconnects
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

func (s *Supervisor) buildOpenSSHCmd(sshExe string) []string {
	sc := &s.cfg.SSH
	keyStr := filepath.ToSlash(s.paths.SSHKeyPath)
	khStr := filepath.ToSlash(s.paths.SSHKnownHostsPath)
	khOpt := khStr
	if strings.ContainsAny(khStr, " \t") {
		khOpt = `"` + khStr + `"`
	}
	nullCfg := "/dev/null"
	if runtime.GOOS == "windows" {
		nullCfg = "NUL"
	}
	args := []string{
		"-F", nullCfg,
		"-N",
		"-T",
		"-i", keyStr,
		"-o", "IdentitiesOnly=yes",
		"-o", "BatchMode=yes",
		"-o", "Compression=no",
		"-o", "IPQoS=lowdelay",
		"-o", "UserKnownHostsFile=" + khOpt,
		"-o", "StrictHostKeyChecking=yes",
		"-o", fmt.Sprintf("ServerAliveInterval=%d", sc.KeepaliveInterval),
		"-o", fmt.Sprintf("ServerAliveCountMax=%d", sc.KeepaliveCountMax),
		"-o", "ExitOnForwardFailure=yes",
		"-o", "TCPKeepAlive=yes",
		"-o", fmt.Sprintf("ConnectTimeout=%d", sc.ConnectTimeout),
		// Windows OpenSSH only emits "remote forward success" at DEBUG1+; routine debug1 lines are downgraded to slog.Debug.
		"-o", "LogLevel=DEBUG1",
	}
	if sc.Ciphers != "" {
		args = append(args, "-o", "Ciphers="+sc.Ciphers)
	}
	localTarget := config.FormatHostPort(config.DialHost(s.cfg.ProxyHost), s.cfg.ProxyPort)
	args = append(args,
		"-R", fmt.Sprintf("127.0.0.1:%d:%s", sc.RemotePort, localTarget),
		"-p", strconv.Itoa(sc.Port),
		"--",
		fmt.Sprintf("%s@%s", sc.User, sc.Host),
	)
	return append([]string{sshExe}, args...)
}

func (s *Supervisor) runOpenSSHOnce(ctx context.Context) (int, time.Duration) {
	sshExe := ResolveSSHExecutable(s.cfg.SSH.Executable)
	if sshExe == "" {
		slog.Error("openssh executable disappeared")
		return -1, 0
	}
	full := s.buildOpenSSHCmd(sshExe)
	started := time.Now()
	slog.Info("opening openssh reverse tunnel",
		"target", fmt.Sprintf("%s@%s:%d", s.cfg.SSH.User, s.cfg.SSH.Host, s.cfg.SSH.Port),
		"forward", fmt.Sprintf("R %d->%d", s.cfg.SSH.RemotePort, s.cfg.ProxyPort))

	cmd := exec.Command(full[0], full[1:]...)
	configureSSHProcAttr(cmd)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return -1, time.Since(started)
	}
	if err := cmd.Start(); err != nil {
		slog.Warn("failed to start ssh", "error", config.RedactSecrets(err.Error()))
		return -1, time.Since(started)
	}
	pid := cmd.Process.Pid
	ptyproc.AssignPIDToJob(pid)
	ctime := procutil.GetPIDCreateTime(pid)

	s.mu.Lock()
	s.activeCmd = cmd
	s.activePID = pid
	s.pidCreateTime = ctime
	s.mu.Unlock()
	s.setState("connecting")

	connectedCh := make(chan struct{}, 1)
	fatalCh := make(chan struct{}, 1)
	errDone := make(chan struct{})

	go func() {
		defer close(errDone)
		sc := bufio.NewScanner(stderr)
		sc.Buffer(make([]byte, 4096), 512*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			low := strings.ToLower(line)
			matchedConnected := false
			for _, h := range sshConnectedHints {
				if strings.Contains(low, h) {
					matchedConnected = true
					break
				}
			}
			if matchedConnected {
				select {
				case connectedCh <- struct{}{}:
				default:
				}
				slog.Info("[ssh] " + config.RedactSecrets(line))
				continue
			}
			matchedFatal := false
			for _, h := range sshFatalHints {
				if strings.Contains(low, h) {
					matchedFatal = true
					break
				}
			}
			if matchedFatal {
				select {
				case fatalCh <- struct{}{}:
				default:
				}
				slog.Warn("[ssh] " + config.RedactSecrets(line))
				continue
			}
			if strings.HasPrefix(low, "debug1:") || strings.HasPrefix(low, "debug2:") || strings.HasPrefix(low, "debug3:") ||
				strings.HasPrefix(low, "authenticated to ") || strings.HasPrefix(low, "transferred: sent ") || strings.HasPrefix(low, "bytes per second:") {
				slog.Debug("[ssh] " + config.RedactSecrets(line))
			} else {
				slog.Warn("[ssh] " + config.RedactSecrets(line))
			}
		}
	}()

	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	fallbackSecs := float64(s.cfg.SSH.ConnectTimeout) + float64(s.cfg.SSH.KeepaliveInterval*s.cfg.SSH.KeepaliveCountMax) + 2.0
	if fallbackSecs < 20.0 {
		fallbackSecs = 20.0
	}
	fallbackTimer := time.NewTimer(time.Duration(fallbackSecs * float64(time.Second)))
	defer fallbackTimer.Stop()

	confirmed := false
	fatalSeen := false
	rc := 0

loop:
	for {
		select {
		case <-ctx.Done():
			cancelTimer := s.terminateCmd(cmd, ctime)
			<-waitCh
			if cancelTimer != nil {
				cancelTimer()
			}
			break loop
		case err := <-waitCh:
			if err != nil {
				if ee, ok := err.(*exec.ExitError); ok {
					rc = ee.ExitCode()
				} else {
					rc = -1
				}
			}
			break loop
		case <-fatalCh:
			fatalSeen = true
		case <-connectedCh:
			// Give fatalCh strict priority if both channels become ready simultaneously.
			select {
			case <-fatalCh:
				fatalSeen = true
			default:
			}
			if !confirmed && !fatalSeen {
				confirmed = true
				s.setState("connected")
			}
		case <-fallbackTimer.C:
			select {
			case <-fatalCh:
				fatalSeen = true
			default:
			}
			if !confirmed && !fatalSeen {
				confirmed = true
				s.setState("connected")
			}
		}
	}

	select {
	case <-errDone:
	case <-time.After(2 * time.Second):
	}
	s.mu.Lock()
	s.activeCmd = nil
	s.activePID = 0
	s.pidCreateTime = ""
	s.mu.Unlock()
	return rc, time.Since(started)
}

func (s *Supervisor) terminateCmd(cmd *exec.Cmd, ctime string) func() {
	if cmd == nil || cmd.Process == nil {
		return func() {}
	}
	return terminateSSHProcess(cmd, ctime)
}

// knownHostsAlgorithms extracts unique host key algorithms from known_hosts matching dialHost / [dialHost]:port.
func knownHostsAlgorithms(knownHostsPath, dialHost string, port int) []string {
	data, err := os.ReadFile(knownHostsPath)
	if err != nil || len(data) == 0 {
		return nil
	}
	cleanHost := strings.Trim(strings.TrimSpace(dialHost), "[]")
	if cleanHost == "" {
		return nil
	}
	bracketed := fmt.Sprintf("[%s]:%d", cleanHost, port)
	normalized := knownhosts.Normalize(net.JoinHostPort(cleanHost, strconv.Itoa(port)))

	seen := make(map[string]bool)
	var algos []string
	addAlgo := func(a string) {
		if a != "" && !seen[a] {
			seen[a] = true
			algos = append(algos, a)
		}
	}

	rest := data
	for len(rest) > 0 {
		marker, hosts, pubKey, _, next, perr := ssh.ParseKnownHosts(rest)
		if perr != nil {
			if errors.Is(perr, io.EOF) {
				break
			}
			if nl := bytes.IndexByte(rest, '\n'); nl >= 0 {
				rest = rest[nl+1:]
				continue
			}
			break
		}
		rest = next
		if marker == "@revoked" || pubKey == nil {
			continue
		}
		matched := false
		for _, h := range hosts {
			if strings.EqualFold(h, cleanHost) || strings.EqualFold(h, bracketed) || strings.EqualFold(h, normalized) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		kt := pubKey.Type()
		if kt == ssh.KeyAlgoRSA {
			addAlgo(ssh.KeyAlgoRSASHA512)
			addAlgo(ssh.KeyAlgoRSASHA256)
			addAlgo(ssh.KeyAlgoRSA)
		} else {
			addAlgo(kt)
		}
	}
	return algos
}

func filterSupportedGoSSHCiphers(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	algos := ssh.SupportedAlgorithms()
	supported := make(map[string]bool, len(algos.Ciphers))
	for _, c := range algos.Ciphers {
		supported[c] = true
	}
	var out []string
	for _, c := range strings.Split(raw, ",") {
		ct := strings.TrimSpace(c)
		if ct != "" && supported[ct] {
			out = append(out, ct)
		}
	}
	return out
}

func (s *Supervisor) runGoSSHOnce(ctx context.Context) (int, time.Duration) {
	sc := &s.cfg.SSH
	started := time.Now()
	slog.Info("opening gossh reverse tunnel",
		"target", fmt.Sprintf("%s@%s:%d", sc.User, sc.Host, sc.Port),
		"forward", fmt.Sprintf("R %d->%d", sc.RemotePort, s.cfg.ProxyPort))

	keyBytes, err := os.ReadFile(s.paths.SSHKeyPath)
	if err != nil {
		slog.Warn("gossh read private key failed", "error", err)
		return -1, time.Since(started)
	}
	signer, err := ssh.ParsePrivateKey(keyBytes)
	if err != nil {
		slog.Warn("gossh parse private key failed", "error", config.RedactSecrets(err.Error()))
		return -1, time.Since(started)
	}
	hostKeyCb, err := knownhosts.New(s.paths.SSHKnownHostsPath)
	if err != nil {
		slog.Warn("gossh load known_hosts failed", "error", err)
		return -1, time.Since(started)
	}

	sshCfg := &ssh.ClientConfig{
		User:            sc.User,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hostKeyCb,
		Timeout:         time.Duration(sc.ConnectTimeout) * time.Second,
	}
	if algos := knownHostsAlgorithms(s.paths.SSHKnownHostsPath, sc.Host, sc.Port); len(algos) > 0 {
		sshCfg.HostKeyAlgorithms = algos
	}
	if ciph := filterSupportedGoSSHCiphers(sc.Ciphers); len(ciph) > 0 {
		sshCfg.Config.Ciphers = ciph
	}

	dialer := &net.Dialer{
		Timeout:   time.Duration(sc.ConnectTimeout) * time.Second,
		KeepAlive: 30 * time.Second,
	}
	addr := config.FormatHostPort(sc.Host, sc.Port)
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		if ctx.Err() != nil {
			return 0, time.Since(started)
		}
		slog.Warn("gossh dial failed", "error", config.RedactSecrets(err.Error()))
		return -1, time.Since(started)
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	// Abort the SSH handshake/listen immediately when ctx is canceled instead of blocking on ConnectTimeout.
	preConnDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = rawConn.Close()
		case <-preConnDone:
		}
	}()

	cconn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		close(preConnDone)
		_ = rawConn.Close()
		if ctx.Err() != nil {
			return 0, time.Since(started)
		}
		slog.Warn("gossh handshake failed", "error", config.RedactSecrets(err.Error()))
		return -1, time.Since(started)
	}
	client := ssh.NewClient(cconn, chans, reqs)
	defer client.Close()

	ln, err := client.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", sc.RemotePort))
	close(preConnDone)
	if err != nil {
		if ctx.Err() != nil {
			return 0, time.Since(started)
		}
		slog.Warn("gossh remote port forward failed", "remote_port", sc.RemotePort, "error", err)
		return -1, time.Since(started)
	}
	defer ln.Close()

	s.setState("connected")
	localTarget := config.FormatHostPort(config.DialHost(s.cfg.ProxyHost), s.cfg.ProxyPort)

	connCtx, connCancel := context.WithCancel(ctx)
	defer connCancel()

	// Keepalive loop mirroring OpenSSH ServerAliveInterval * ServerAliveCountMax.
	go func() {
		interval := time.Duration(sc.KeepaliveInterval) * time.Second
		if interval < time.Second {
			interval = 5 * time.Second
		}
		maxMiss := sc.KeepaliveCountMax
		if maxMiss < 1 {
			maxMiss = 3
		}
		misses := 0
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-connCtx.Done():
				return
			case <-ticker.C:
				done := make(chan error, 1)
				go func() {
					_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
					done <- err
				}()
				select {
				case err := <-done:
					if err != nil {
						misses++
					} else {
						misses = 0
					}
				case <-time.After(interval):
					misses++
				case <-connCtx.Done():
					return
				}
				if misses >= maxMiss {
					slog.Warn("gossh keepalive timeout; closing connection", "misses", misses)
					_ = client.Close()
					return
				}
			}
		}
	}()

	// Close client/listener when parent ctx cancels (exits cleanly when connCtx ends to avoid goroutine leak).
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
			_ = client.Close()
		case <-connCtx.Done():
		}
	}()

	for {
		remConn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return 0, time.Since(started)
			}
			slog.Warn("gossh listener closed", "error", err)
			return 1, time.Since(started)
		}
		go func(rc net.Conn) {
			defer rc.Close()
			lc, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(connCtx, "tcp", localTarget)
			if err != nil {
				return
			}
			defer lc.Close()
			if tc, ok := lc.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(lc, rc)
				if tc, ok := lc.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			go func() {
				defer wg.Done()
				_, _ = io.Copy(rc, lc)
				if cw, ok := rc.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			}()
			wg.Wait()
		}(remConn)
	}
}

func (s *Supervisor) runLoop(ctx context.Context) {
	defer close(s.doneCh)
	backoffIdx := 0
	keyMissingLogged := false

	for ctx.Err() == nil {
		if _, err := keys.EnsureKnownHosts(s.cfg, s.paths); err != nil {
			slog.Warn("refresh known_hosts failed", "error", err)
		}
		if err := keys.CheckPrivateKeySafe(s.paths.SSHKeyPath); err != nil {
			if !keyMissingLogged {
				slog.Error("tunnel private key unavailable or unsafe; run `agy-hub init`", "path", s.paths.SSHKeyPath, "error", err)
				keyMissingLogged = true
			}
			s.setState("error_no_key")
			sleepCtx(ctx, 15*time.Second)
			continue
		}
		keyMissingLogged = false

		s.setState("connecting")
		var rc int
		var uptime time.Duration
		if s.backend == "openssh" {
			rc, uptime = s.runOpenSSHOnce(ctx)
		} else {
			rc, uptime = s.runGoSSHOnce(ctx)
		}
		if ctx.Err() != nil {
			break
		}

		s.mu.Lock()
		s.reconnects++
		s.mu.Unlock()

		if uptime.Seconds() >= config.HealthyUptime {
			backoffIdx = 0
		}
		delay := config.BackoffSteps[min(backoffIdx, len(config.BackoffSteps)-1)]
		backoffIdx++
		slog.Warn("tunnel disconnected; retrying",
			"backend", s.backend, "rc", rc, "uptime", uptime.Round(time.Millisecond), "retry_in_secs", delay)
		s.setState("reconnecting")
		sleepCtx(ctx, time.Duration(delay)*time.Second)
	}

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
	doneCh := make(chan struct{})
	s.mu.Lock()
	s.cancel = cancel
	s.doneCh = doneCh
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
	}
	if doneCh != nil {
		select {
		case <-doneCh:
		case <-time.After(5 * time.Second):
			s.mu.Lock()
			pid := s.activePID
			ctime := s.pidCreateTime
			s.mu.Unlock()
			if pid > 0 && (ctime == "" || procutil.PIDMatchesCreateTime(pid, ctime)) {
				procutil.KillProcessTree(pid)
			}
			select {
			case <-doneCh:
			case <-time.After(2 * time.Second):
			}
		}
	}
}
