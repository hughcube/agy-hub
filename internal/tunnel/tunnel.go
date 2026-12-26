package tunnel

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/fsguard"
	"github.com/hughcube/agy-hub/internal/keys"
)

const (
	permanentFailureBackoff = 30 * time.Second
	maxTunnelConns          = 256
)

// Supervisor maintains a resilient single-port pure-Go SSH reverse tunnel isolated from `agy --hub`.
type Supervisor struct {
	cfg           *config.Config
	paths         *config.ResolvedPaths
	onStateChange func()
	sleepFn       func(context.Context, time.Duration)

	mu         sync.Mutex
	state      string
	reconnects int
	lastError  string

	cancel context.CancelFunc
	doneCh chan struct{}
}

// activityConn wraps a net.Conn and records monotonic read offsets relative to creation time
// so SSH keepalive honors real traffic activity and is immune to backward wall-clock/NTP jumps.
type activityConn struct {
	net.Conn
	base           time.Time
	lastReadOffset atomic.Int64
}

func newActivityConn(c net.Conn) *activityConn {
	return &activityConn{
		Conn: c,
		base: time.Now(), // carries monotonic clock reading in Go
	}
}

func (a *activityConn) Read(p []byte) (int, error) {
	n, err := a.Conn.Read(p)
	if n > 0 {
		off := int64(time.Since(a.base))
		if off < 0 {
			off = 0
		}
		a.lastReadOffset.Store(off)
	}
	return n, err
}

func (a *activityConn) lastReadAge() time.Duration {
	nowOff := int64(time.Since(a.base))
	lastOff := a.lastReadOffset.Load()
	if nowOff <= lastOff {
		return 0
	}
	return time.Duration(nowOff - lastOff)
}

// NewSupervisor creates a pure-Go SSH reverse tunnel supervisor.
func NewSupervisor(cfg *config.Config, paths *config.ResolvedPaths, onChange func()) *Supervisor {
	return &Supervisor{
		cfg:           cfg,
		paths:         paths,
		onStateChange: onChange,
		state:         "init",
	}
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

func (s *Supervisor) LastError() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastError
}

func (s *Supervisor) setLastError(msg string) {
	redacted := ""
	if msg != "" {
		redacted = config.RedactSecrets(msg)
	}
	s.mu.Lock()
	s.lastError = redacted
	s.mu.Unlock()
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

// matchHashedKnownHost checks an OpenSSH "|1|<b64-salt>|<b64-hmac>" hashed known_hosts entry.
func matchHashedKnownHost(pattern, candidate string) bool {
	if !strings.HasPrefix(pattern, "|1|") {
		return false
	}
	parts := strings.Split(pattern[3:], "|")
	if len(parts) != 2 {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil || len(salt) == 0 {
		return false
	}
	want, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil || len(want) == 0 {
		return false
	}
	mac := hmac.New(sha1.New, salt)
	_, _ = mac.Write([]byte(candidate))
	return hmac.Equal(mac.Sum(nil), want)
}

// knownHostsAlgorithms extracts unique host key algorithms from known_hosts matching dialHost / [dialHost]:port.
func knownHostsAlgorithms(knownHostsPath, dialHost string, port int) []string {
	data, err := fsguard.ReadRegularFileNoFollow(knownHostsPath, 512*1024)
	if err != nil || len(data) == 0 {
		return nil
	}
	cleanHost := strings.ToLower(strings.Trim(strings.TrimSpace(dialHost), "[]"))
	if cleanHost == "" {
		return nil
	}
	bracketed := fmt.Sprintf("[%s]:%d", cleanHost, port)
	normalized := strings.ToLower(knownhosts.Normalize(net.JoinHostPort(cleanHost, strconv.Itoa(port))))
	candidates := []string{bracketed, normalized}
	if port == 22 {
		candidates = append(candidates, cleanHost)
	}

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
		if marker == "revoked" || marker == "@revoked" || marker == "cert-authority" || marker == "@cert-authority" || pubKey == nil {
			continue
		}
		matched := false
		for _, h := range hosts {
			for _, cand := range candidates {
				if strings.EqualFold(h, cand) || matchHashedKnownHost(h, cand) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			continue
		}
		kt := pubKey.Type()
		if kt == ssh.KeyAlgoRSA {
			// Enforce SHA-2 RSA signatures only; never negotiate deprecated SHA-1 ssh-rsa.
			addAlgo(ssh.KeyAlgoRSASHA512)
			addAlgo(ssh.KeyAlgoRSASHA256)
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

func isPermanentHandshakeError(err error) bool {
	if err == nil {
		return false
	}
	var khErr *knownhosts.KeyError
	if errors.As(err, &khErr) {
		return true
	}
	var sae *ssh.ServerAuthError
	if errors.As(err, &sae) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "unable to authenticate") || strings.Contains(low, "permission denied")
}

func (s *Supervisor) runGoSSHOnce(ctx context.Context) (int, time.Duration, bool) {
	sc := &s.cfg.SSH
	started := time.Now()
	slog.Info("opening gossh reverse tunnel",
		"target", fmt.Sprintf("%s@%s:%d", sc.User, sc.Host, sc.Port),
		"forward", fmt.Sprintf("R %d->%d", sc.RemotePort, s.cfg.ProxyPort))

	keyBytes, err := keys.ReadPrivateKeySafe(s.paths.SSHKeyPath)
	if err != nil {
		s.setLastError("read private key failed: " + err.Error())
		slog.Warn("gossh read private key failed", "error", config.RedactSecrets(err.Error()))
		return -1, time.Since(started), true
	}
	signer, err := ssh.ParsePrivateKey(keyBytes)
	if err != nil {
		s.setLastError("parse private key failed: " + err.Error())
		slog.Warn("gossh parse private key failed", "error", config.RedactSecrets(err.Error()))
		return -1, time.Since(started), true
	}
	if khF, _, khErr := fsguard.OpenRegularNoFollow(s.paths.SSHKnownHostsPath); khErr != nil {
		s.setLastError("unsafe or unreadable known_hosts: " + khErr.Error())
		slog.Warn("gossh known_hosts safety check failed", "error", config.RedactSecrets(khErr.Error()))
		return -1, time.Since(started), true
	} else {
		_ = khF.Close()
	}
	hostKeyCb, err := knownhosts.New(s.paths.SSHKnownHostsPath)
	if err != nil {
		s.setLastError("load known_hosts failed: " + err.Error())
		slog.Warn("gossh load known_hosts failed", "error", config.RedactSecrets(err.Error()))
		return -1, time.Since(started), true
	}

	connectTimeout := time.Duration(sc.ConnectTimeout) * time.Second
	if connectTimeout <= 0 {
		connectTimeout = 10 * time.Second
	}
	sshCfg := &ssh.ClientConfig{
		User:            sc.User,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hostKeyCb,
		Timeout:         connectTimeout,
	}
	if algos := knownHostsAlgorithms(s.paths.SSHKnownHostsPath, sc.Host, sc.Port); len(algos) > 0 {
		sshCfg.HostKeyAlgorithms = algos
	}
	if ciph := filterSupportedGoSSHCiphers(sc.Ciphers); len(ciph) > 0 {
		sshCfg.Config.Ciphers = ciph
	}

	dialer := &net.Dialer{
		Timeout:   connectTimeout,
		KeepAlive: 30 * time.Second,
	}
	addr := config.FormatHostPort(sc.Host, sc.Port)
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		if ctx.Err() != nil {
			return 0, 0, false
		}
		s.setLastError("dial failed: " + err.Error())
		slog.Warn("gossh dial failed", "error", config.RedactSecrets(err.Error()))
		return -1, 0, false
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	setLowDelayQoS(rawConn)

	// Abort the SSH handshake/listen immediately when ctx is canceled instead of blocking on ConnectTimeout.
	preConnDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = rawConn.Close()
		case <-preConnDone:
		}
	}()

	actConn := newActivityConn(rawConn)
	cconn, chans, reqs, err := ssh.NewClientConn(actConn, addr, sshCfg)
	if err != nil {
		close(preConnDone)
		_ = rawConn.Close()
		if ctx.Err() != nil {
			return 0, 0, false
		}
		perm := isPermanentHandshakeError(err)
		s.setLastError("handshake failed: " + err.Error())
		slog.Warn("gossh handshake failed", "permanent", perm, "error", config.RedactSecrets(err.Error()))
		return -1, 0, perm
	}
	client := ssh.NewClient(cconn, chans, reqs)
	defer client.Close()

	// Bound client.Listen ("tcpip-forward") with ConnectTimeout so a stalled server cannot hang forever before keepalive starts.
	listenTimeout := time.Duration(sc.ConnectTimeout) * time.Second
	if listenTimeout < 5*time.Second {
		listenTimeout = 10 * time.Second
	}
	listenTimer := time.AfterFunc(listenTimeout, func() {
		_ = rawConn.Close()
	})
	ln, err := client.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", sc.RemotePort))
	listenTimer.Stop()
	close(preConnDone)
	if err != nil {
		if ctx.Err() != nil {
			return 0, 0, false
		}
		s.setLastError(fmt.Sprintf("remote port forward failed (port %d): %v", sc.RemotePort, err))
		slog.Warn("gossh remote port forward failed", "remote_port", sc.RemotePort, "error", config.RedactSecrets(err.Error()))
		return -1, 0, false
	}
	connCtx, connCancel := context.WithCancel(ctx)
	var fwdWG sync.WaitGroup
	fwdSem := make(chan struct{}, maxTunnelConns)
	// Register fwdWG drain BEFORE closing client/ln so LIFO defer order closes the SSH client first
	// (immediately unblocking active tunnel streams) and then waits for forwarding goroutines to exit.
	defer func() {
		connCancel()
		fwdDone := make(chan struct{})
		go func() {
			fwdWG.Wait()
			close(fwdDone)
		}()
		select {
		case <-fwdDone:
		case <-time.After(3 * time.Second):
		}
	}()
	defer func() {
		// Close client before ln so ln.Close never blocks waiting for a cancel-tcpip-forward reply on a dead peer.
		_ = client.Close()
		_ = ln.Close()
	}()

	connectedAt := time.Now()
	s.setLastError("")
	s.setState("connected")
	localTarget := config.FormatHostPort(config.DialHost(s.cfg.ProxyHost), s.cfg.ProxyPort)

	// Keepalive loop mirroring OpenSSH ServerAliveInterval * ServerAliveCountMax:
	// - Recent inbound SSH/data traffic resets misses and skips redundant probes.
	// - At most one keepalive probe is in flight at a time, and late replies are never discarded.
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
		var probeCh chan error
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-connCtx.Done():
				return
			case err := <-probeCh:
				probeCh = nil
				if err == nil {
					misses = 0
					continue
				}
				misses++
				if misses >= maxMiss {
					slog.Warn("gossh keepalive request failed; closing connection", "misses", misses, "error", config.RedactSecrets(err.Error()))
					_ = client.Close()
					return
				}
			case <-ticker.C:
				if actConn.lastReadAge() < interval {
					misses = 0
					continue
				}
				if probeCh != nil {
					// Drain an already-ready probe reply before counting a miss so a boundary race
					// between ticker.C and a valid reply never disconnects a healthy tunnel.
					select {
					case err := <-probeCh:
						probeCh = nil
						if err == nil {
							misses = 0
							continue
						}
						misses++
						if misses >= maxMiss {
							slog.Warn("gossh keepalive request failed; closing connection", "misses", misses, "error", config.RedactSecrets(err.Error()))
							_ = client.Close()
							return
						}
						continue
					default:
					}
					misses++
					if misses >= maxMiss {
						slog.Warn("gossh keepalive timeout; closing connection", "misses", misses)
						_ = client.Close()
						return
					}
					continue
				}
				ch := make(chan error, 1)
				probeCh = ch
				go func() {
					_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
					ch <- err
				}()
			}
		}
	}()

	// Close client/listener deterministically when parent ctx cancels (doneWatch is independent of ctx to avoid select race).
	doneWatch := make(chan struct{})
	defer close(doneWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = client.Close()
			_ = ln.Close()
		case <-doneWatch:
		}
	}()

	for {
		remConn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return 0, time.Since(connectedAt), false
			}
			s.setLastError("listener closed: " + err.Error())
			slog.Warn("gossh listener closed", "error", config.RedactSecrets(err.Error()))
			return 1, time.Since(connectedAt), false
		}
		select {
		case fwdSem <- struct{}{}:
		default:
			slog.Warn("gossh tunnel max concurrent connections reached; rejecting connection", "limit", maxTunnelConns)
			_ = remConn.Close()
			continue
		}
		fwdWG.Add(1)
		go func(rc net.Conn) {
			defer fwdWG.Done()
			defer func() { <-fwdSem }()
			defer rc.Close()
			lc, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(connCtx, "tcp", localTarget)
			if err != nil {
				return
			}
			defer lc.Close()
			if tc, ok := lc.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			streamDone := make(chan struct{})
			defer close(streamDone)
			go func() {
				select {
				case <-connCtx.Done():
					_ = rc.Close()
					_ = lc.Close()
				case <-streamDone:
				}
			}()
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

func (s *Supervisor) runLoop(ctx context.Context, doneCh chan struct{}) {
	defer close(doneCh)
	backoffIdx := 0
	keyMissingLogged := false

	sleep := s.sleepFn
	if sleep == nil {
		sleep = sleepCtx
	}

	for ctx.Err() == nil {
		if _, err := keys.EnsureKnownHosts(s.cfg, s.paths); err != nil {
			slog.Error("refresh known_hosts failed; refusing to connect", "path", s.paths.SSHKnownHostsPath, "error", config.RedactSecrets(err.Error()))
			s.setLastError("known_hosts error: " + err.Error())
			s.setState("error_known_hosts")
			sleep(ctx, permanentFailureBackoff)
			continue
		}
		if err := keys.CheckPrivateKeySafe(s.paths.SSHKeyPath); err != nil {
			if !keyMissingLogged {
				slog.Error("tunnel private key unavailable or unsafe; run `agy-hub init`", "path", s.paths.SSHKeyPath, "error", err)
				keyMissingLogged = true
			}
			s.setLastError(err.Error())
			s.setState("error_no_key")
			sleep(ctx, 15*time.Second)
			continue
		}
		keyMissingLogged = false

		s.setState("connecting")
		rc, uptime, permanent := s.runGoSSHOnce(ctx)
		if ctx.Err() != nil {
			break
		}

		s.mu.Lock()
		s.reconnects++
		s.mu.Unlock()

		if uptime.Seconds() >= config.HealthyUptime {
			backoffIdx = 0
		}

		var delay time.Duration
		if permanent {
			delay = permanentFailureBackoff
		} else {
			secs := config.BackoffSteps[min(backoffIdx, len(config.BackoffSteps)-1)]
			delay = time.Duration(secs) * time.Second
			backoffIdx++
		}
		slog.Warn("tunnel disconnected; retrying",
			"rc", rc, "permanent", permanent, "uptime", uptime.Round(time.Millisecond), "retry_in", delay)
		s.setState("reconnecting")
		sleep(ctx, delay)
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
	go s.runLoop(ctx, doneCh)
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
		}
	}
}
