package ptyproc

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hughcube/agy-hub/internal/config"
)

type mockAuth struct {
	mu        sync.Mutex
	bootstrap string
	session   string
	cleared   int
}

func (m *mockAuth) SetBootstrap(token string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bootstrap = token
	return true
}

func (m *mockAuth) MatchesBootstrap(token string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.bootstrap == token
}

func (m *mockAuth) EnsureSessionToken(bool) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.session
}

func (m *mockAuth) GetSession() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.session
}

func (m *mockAuth) Clear() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bootstrap = ""
	m.session = ""
	m.cleared++
}

func (m *mockAuth) Snapshot() (bool, bool, float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.bootstrap != "", m.session != "", 0
}

func TestProcessPTYBufferSlidingTailAndANSI(t *testing.T) {
	var lines []string
	// Token split across two chunks without newline until chunk 2
	chunk1 := "\x1b[32mOpen in your browser: http://localhost:4400/#t=abcDEF123"
	chunk2 := "456789xyz\x1b[0m\r\nServer version: 1.9.4\r\n"

	tail := ProcessPTYBuffer(chunk1, func(l string) { lines = append(lines, l) })
	if len(lines) != 0 {
		t.Fatalf("expected no premature line flush, got %v", lines)
	}
	tail = ProcessPTYBuffer(tail+chunk2, func(l string) { lines = append(lines, l) })
	if tail != "" {
		t.Fatalf("expected empty tail after CRLF, got %q", tail)
	}
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %v", lines)
	}
	if !strings.Contains(lines[0], "#t=abcDEF123456789xyz") {
		t.Fatalf("split token not reassembled cleanly: %q", lines[0])
	}
	if lines[1] != "Server version: 1.9.4" {
		t.Fatalf("version line mismatch: %q", lines[1])
	}
}

func TestSplitCompleteUTF8AcrossChunkBoundaries(t *testing.T) {
	// 3-byte CJK runes (6 bytes) + 4-byte emoji (4 bytes) split at EVERY possible byte boundary
	full := []byte("hello你好🚀world")
	for split := 1; split < len(full); split++ {
		c1, rem := splitCompleteUTF8(full[:split])
		c2, rem2 := splitCompleteUTF8(append(rem, full[split:]...))
		got := string(c1) + string(c2) + string(rem2)
		if got != string(full) {
			t.Fatalf("UTF-8 corrupted at split=%d: got %q, want %q", split, got, string(full))
		}
	}
}

func TestResolveAgyExecutableExplicitAndPATHAndFallback(t *testing.T) {
	tmp := t.TempDir()
	exeName := "agy"
	if runtime.GOOS == "windows" {
		exeName = "agy.exe"
	}

	// 1. Explicit configuredBin (relative to baseDir)
	explicit := filepath.Join(tmp, "custom", exeName)
	if err := os.MkdirAll(filepath.Dir(explicit), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(explicit, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := ResolveAgyExecutable(filepath.Join("custom", exeName), tmp)
	if err != nil {
		t.Fatalf("ResolveAgyExecutable explicit failed: %v", err)
	}
	if got != explicit {
		t.Fatalf("got %q, want %q", got, explicit)
	}

	// 2. Non-existent configuredBin must fail immediately without searching PATH
	if _, err := ResolveAgyExecutable(filepath.Join(tmp, "missing-agy"), tmp); err == nil {
		t.Fatalf("expected error for missing configuredBin")
	}

	// 3. PATH lookup
	pathDir := filepath.Join(tmp, "pathbin")
	if err := os.MkdirAll(pathDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pathExe := filepath.Join(pathDir, exeName)
	if err := os.WriteFile(pathExe, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", pathDir)
	got, err = ResolveAgyExecutable("", tmp)
	if err != nil {
		t.Fatalf("ResolveAgyExecutable PATH failed: %v", err)
	}
	if !strings.EqualFold(filepath.Clean(got), filepath.Clean(pathExe)) {
		t.Fatalf("PATH resolved %q, want %q", got, pathExe)
	}

	// 4. Fallback lookup when PATH is empty
	emptyDir := filepath.Join(tmp, "empty")
	if err := os.MkdirAll(emptyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", emptyDir)
	if runtime.GOOS == "windows" {
		localApp := filepath.Join(tmp, "localapp")
		fb := filepath.Join(localApp, "agy", "bin", "agy.exe")
		if err := os.MkdirAll(filepath.Dir(fb), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fb, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("LOCALAPPDATA", localApp)
		got, err = ResolveAgyExecutable("", tmp)
		if err != nil {
			t.Fatalf("ResolveAgyExecutable Windows fallback failed: %v", err)
		}
		if got != fb {
			t.Fatalf("Windows fallback got %q, want %q", got, fb)
		}
	} else {
		fakeHome := filepath.Join(tmp, "home")
		fb := filepath.Join(fakeHome, ".local", "bin", "agy")
		if err := os.MkdirAll(filepath.Dir(fb), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fb, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", fakeHome)
		got, err = ResolveAgyExecutable("", tmp)
		if err != nil {
			t.Fatalf("ResolveAgyExecutable Unix fallback failed: %v", err)
		}
		if got != fb {
			t.Fatalf("Unix fallback got %q, want %q", got, fb)
		}
	}
}

func TestRequestRestartChecksContextAndState(t *testing.T) {
	cfg := config.Default()
	auth := &mockAuth{}
	sup := NewSupervisor(cfg, nil, auth, nil, nil, nil, nil)

	// Not running initially
	ok, reason, _ := sup.RequestRestart()
	if ok || reason != "not_running" {
		t.Fatalf("expected (false, not_running), got (%v, %q)", ok, reason)
	}

	// Simulate running state with active context
	ctx, cancel := context.WithCancel(context.Background())
	sup.mu.Lock()
	sup.ctx = ctx
	sup.state = "running"
	sup.proc = &PTYProcess{}
	sup.mu.Unlock()

	ok, reason, _ = sup.RequestRestart()
	if !ok || reason != "restarting" {
		t.Fatalf("expected (true, restarting), got (%v, %q)", ok, reason)
	}
	if auth.cleared == 0 {
		t.Fatalf("expected auth.Clear() to be called")
	}

	// Reset to running but cancel context -> must refuse with "stopping"
	sup.mu.Lock()
	sup.restartRequested = false
	sup.softRestartActive = false
	sup.state = "running"
	sup.proc = &PTYProcess{}
	sup.mu.Unlock()
	cancel()

	ok, reason, _ = sup.RequestRestart()
	if ok || reason != "stopping" {
		t.Fatalf("expected (false, stopping) after ctx cancel, got (%v, %q)", ok, reason)
	}
}

func TestRunOnceSpawnFailureSetsErrorAndSkipsRestartCounter(t *testing.T) {
	tmp := t.TempDir()
	// Create a non-executable dummy file so ResolveAgyExecutable succeeds,
	// while SpawnPTY fails to launch it.
	badExe := filepath.Join(tmp, "not_executable_agy")
	if err := os.WriteFile(badExe, []byte("not a valid binary"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.AgyBin = badExe
	cfg.NetworkProbe.Enabled = false

	auth := &mockAuth{}
	var netReadyCount int
	var mu sync.Mutex
	errCh := make(chan struct{}, 1)
	var sup *Supervisor
	sup = NewSupervisor(
		cfg,
		&config.ResolvedPaths{ConfigDir: tmp},
		auth,
		nil,
		func() {
			if sup != nil && sup.State() == "error" {
				select {
				case errCh <- struct{}{}:
				default:
				}
			}
		},
		func() {
			mu.Lock()
			netReadyCount++
			mu.Unlock()
		},
		nil,
	)

	// Direct runOnce check
	_, _, spawnErr := sup.runOnce(context.Background(), badExe, nil)
	if spawnErr == nil {
		t.Fatalf("expected runOnce to return non-nil error on SpawnPTY failure")
	}

	// Full supervisor loop check
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sup.Start(ctx)

	select {
	case <-errCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for supervisor state=error; current state=%q", sup.State())
	}

	if got := sup.Restarts(); got != 0 {
		t.Fatalf("expected restarts=0 on SpawnPTY failure, got %d", got)
	}
	mu.Lock()
	nr := netReadyCount
	mu.Unlock()
	if nr != 1 {
		t.Fatalf("expected onNetworkReady to fire once when NetworkProbe disabled, got %d", nr)
	}

	cancel()
	sup.Stop()
}

func TestPTYConcurrentReadAndTerminateTree(t *testing.T) {
	if os.Getenv("AGY_TEST_PTY_HELPER") == "sleep" {
		time.Sleep(30 * time.Second)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	proc, err := SpawnPTY([]string{exe, "-test.run=^TestPTYConcurrentReadAndTerminateTree$"}, append(os.Environ(), "AGY_TEST_PTY_HELPER=sleep"), "")
	if err != nil {
		t.Fatalf("SpawnPTY failed: %v", err)
	}

	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		for {
			if chunk := proc.ReadChunk(4096); len(chunk) == 0 {
				return
			}
		}
	}()

	// Let ReadChunk enter its blocking Poll / ReadFile wait with activeReads > 0.
	time.Sleep(80 * time.Millisecond)
	t0 := time.Now()
	proc.TerminateTree(100 * time.Millisecond)

	select {
	case <-drainDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("ReadChunk did not exit promptly after TerminateTree (elapsed=%v)", time.Since(t0))
	}
	if chunk := proc.ReadChunk(4096); len(chunk) != 0 {
		t.Fatalf("expected nil ReadChunk after TerminateTree, got %q", string(chunk))
	}
}

func TestPTYDrainAfterExit(t *testing.T) {
	if os.Getenv("AGY_TEST_PTY_HELPER") == "echo" {
		_, _ = os.Stdout.WriteString("pty_drain_ok\n")
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	proc, err := SpawnPTY([]string{exe, "-test.run=^TestPTYDrainAfterExit$"}, append(os.Environ(), "AGY_TEST_PTY_HELPER=echo"), "")
	if err != nil {
		t.Fatalf("SpawnPTY failed: %v", err)
	}

	var out strings.Builder
	drainDone := make(chan struct{})
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		// On Windows ConPTY, conhost keeps rOut open until ClosePseudoConsole in TerminateTree.
		// On macOS (Darwin), XNU session-leader exit invokes VNOP_REVOKE -> ttyclose() ->
		// ttyflush(FREAD|FWRITE), discarding unread t_outq bytes before exit completes unless
		// an active reader drains the master PTY concurrently (as Supervisor.runOnce does).
		go func() {
			defer close(drainDone)
			for {
				chunk := proc.ReadChunk(4096)
				if len(chunk) == 0 {
					return
				}
				out.Write(chunk)
			}
		}()
	}

	deadline := time.Now().Add(5 * time.Second)
	exited := false
	for time.Now().Before(deadline) {
		if _, ok := proc.Poll(); ok {
			exited = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !exited {
		proc.TerminateTree(100 * time.Millisecond)
		t.Fatal("child process did not exit in time")
	}

	switch runtime.GOOS {
	case "windows":
		proc.TerminateTree(100 * time.Millisecond)
		<-drainDone
	case "darwin":
		// On Darwin, the active reader must finish draining and observe EOF cleanly
		// after child exit even before TerminateTree is called.
		select {
		case <-drainDone:
		case <-time.After(3 * time.Second):
			proc.TerminateTree(100 * time.Millisecond)
			t.Fatal("darwin ReadChunk did not finish cleanly after child exit")
		}
		if chunk := proc.ReadChunk(4096); len(chunk) != 0 {
			proc.TerminateTree(100 * time.Millisecond)
			t.Fatalf("expected nil ReadChunk after EOF on darwin, got %q", string(chunk))
		}
		proc.TerminateTree(100 * time.Millisecond)
	default:
		// On Linux, unread bytes remain buffered after slave close; ReadChunk after exit
		// must drain them and return nil cleanly.
		for {
			chunk := proc.ReadChunk(4096)
			if len(chunk) == 0 {
				break
			}
			out.Write(chunk)
		}
		proc.TerminateTree(100 * time.Millisecond)
	}
	if !strings.Contains(out.String(), "pty_drain_ok") {
		t.Fatalf("expected drained output to contain pty_drain_ok, got %q", out.String())
	}
}

func TestTrimLongTailPreservesBannerTokenAcross1024Boundary(t *testing.T) {
	// Place a long URL token right across the 1024-byte boundary without newlines;
	// trimLongTail must back off to the preceding space so the token is never split.
	prefix := strings.Repeat("a", 950)
	tokenURL := "http://127.0.0.1:4400/#t=very_long_bootstrap_token_1234567890_abcdef"
	input := prefix + " " + tokenURL + strings.Repeat(" ", 40)

	var lines []string
	tail := ProcessPTYBuffer(input, func(line string) {
		lines = append(lines, line)
	})
	if !strings.Contains(tail, tokenURL) {
		// If it was flushed as a complete line, that's also fine as long as it wasn't split.
		found := false
		for _, ln := range lines {
			if strings.Contains(ln, tokenURL) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("banner token was split across 1024 boundary: lines=%v tail=%q", lines, tail)
		}
	}
}

func TestRequestRestartRejectedDuringExitingRun(t *testing.T) {
	cfg := config.Default()
	sup := NewSupervisor(cfg, &config.ResolvedPaths{}, &mockAuth{}, nil, nil, nil, nil)
	sup.mu.Lock()
	sup.ctx = context.Background()
	sup.state = "running"
	sup.proc = &PTYProcess{}
	sup.exitingRun = true
	sup.mu.Unlock()

	ok, reason, _ := sup.RequestRestart()
	if ok || reason != "not_running" {
		t.Fatalf("expected RequestRestart to reject when exitingRun=true, got ok=%v reason=%q", ok, reason)
	}
}

func TestPTYHighVolumeExitNoDeadlockAndReentrantTerminate(t *testing.T) {
	if os.Getenv("AGY_TEST_PTY_HELPER") == "highvol" {
		// Emit >28KB of output to fill ConPTY / PTY pipe buffers before exiting.
		line := strings.Repeat("X", 200) + "\n"
		for i := 0; i < 150; i++ {
			_, _ = os.Stdout.WriteString(line)
		}
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	proc, err := SpawnPTY([]string{exe, "-test.run=^TestPTYHighVolumeExitNoDeadlockAndReentrantTerminate$"}, append(os.Environ(), "AGY_TEST_PTY_HELPER=highvol"), "")
	if err != nil {
		t.Fatalf("SpawnPTY failed: %v", err)
	}
	var totalBytes int
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		for {
			chunk := proc.ReadChunk(4096)
			if len(chunk) == 0 {
				return
			}
			totalBytes += len(chunk)
		}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := proc.Poll(); ok {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Invoke concurrent TerminateTree calls to verify re-entrant wait completes cleanly without deadlock.
	done1 := make(chan struct{})
	done2 := make(chan struct{})
	t0 := time.Now()
	go func() { proc.TerminateTree(200 * time.Millisecond); close(done1) }()
	go func() { proc.TerminateTree(100 * time.Millisecond); close(done2) }()
	select {
	case <-done1:
	case <-time.After(4 * time.Second):
		t.Fatalf("primary TerminateTree deadlocked (elapsed=%v)", time.Since(t0))
	}
	select {
	case <-done2:
	case <-time.After(4 * time.Second):
		t.Fatalf("reentrant TerminateTree deadlocked (elapsed=%v)", time.Since(t0))
	}
	select {
	case <-drainDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("drain goroutine did not exit after TerminateTree")
	}
	if totalBytes < 20000 {
		t.Fatalf("expected high-volume output to drain (>20KB), got %d bytes", totalBytes)
	}
}

func TestStripANSIPreservesCursorRightAndBannerRegexMatchesSpace(t *testing.T) {
	// ConPTY often replaces spaces with CSI cursor-forward (\x1b[1C).
	raw := "Server\x1b[1Cversion:\x1b[1C2.43.0"
	cleaned := StripANSI(raw)
	m := serverVersionRe.FindStringSubmatch(cleaned)
	if len(m) < 2 || m[1] != "2.43.0" {
		t.Fatalf("expected serverVersionRe to match after StripANSI, cleaned=%q match=%v", cleaned, m)
	}

	cfg := config.Default()
	cfg.HubHost = "127.0.0.1"
	cfg.HubPort = 4400
	sup := NewSupervisor(cfg, nil, &mockAuth{}, nil, nil, nil, nil)
	re := sup.buildBannerTokenRe()

	// Even when the URL host differs from HubHost (e.g. 0.0.0.0), the "Open in your browser:" branch must match.
	line := "Open in your browser: http://0.0.0.0:4400/#t=AbCdEfGh123456"
	bm := re.FindStringSubmatch(line)
	if len(bm) < 2 || bm[1] != "AbCdEfGh123456" {
		t.Fatalf("expected banner regex to match with space after colon, line=%q match=%v", line, bm)
	}
}

func TestCompactPTYLogLineAndNoisyFilter(t *testing.T) {
	padded := "Server version:  2.43.0" + strings.Repeat(" ", 120) + "CLI version:  1.6.4"
	got := compactPTYLogLine(padded)
	if got != "Server version: 2.43.0 CLI version: 1.6.4" {
		t.Fatalf("unexpected compacted line: %q", got)
	}
	if !isNoisyPTYProgressLine("Reading web response") {
		t.Fatal("expected Reading web response to be classified as noisy")
	}
	if !isNoisyPTYProgressLine("Reading web response Reading response stream... (Number of bytes read: 3321)") {
		t.Fatal("expected Reading response stream line to be classified as noisy")
	}
	if isNoisyPTYProgressLine("Open in your browser: http://localhost:4400/#t=abc Reading response stream... (Number of bytes read: 0)") {
		t.Fatal("banner line must never be classified as noisy")
	}
}

func TestSkipNetworkProbeInterruptsWaitingAndProceedsToStart(t *testing.T) {
	tmp := t.TempDir()
	// Non-executable stub lets ResolveAgyExecutable succeed so we can observe the transition
	// from waiting_network -> starting (and then spawn error) without needing a real agy binary.
	badExe := filepath.Join(tmp, "stub_agy_skip_probe")
	if err := os.WriteFile(badExe, []byte("stub"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.AgyBin = badExe
	cfg.NetworkProbe.Enabled = true
	cfg.NetworkProbe.URL = "http://127.0.0.1:1/unreachable"
	cfg.NetworkProbe.Method = "HEAD"
	cfg.NetworkProbe.ConsecutiveSuccesses = 40
	cfg.NetworkProbe.SuccessIntervalSecs = 10
	cfg.NetworkProbe.FailIntervalSecs = 10
	cfg.NetworkProbe.TimeoutSecs = 1
	cfg.NetworkProbe.MaxWaitSecs = 60
	cfg.NetworkProbe.Proxy = "direct"

	waitingCh := make(chan struct{}, 1)
	startingCh := make(chan struct{}, 1)
	var sup *Supervisor
	sup = NewSupervisor(cfg, nil, &mockAuth{}, nil, func() {
		switch sup.State() {
		case "waiting_network":
			select {
			case waitingCh <- struct{}{}:
			default:
			}
		case "starting":
			select {
			case startingCh <- struct{}{}:
			default:
			}
		}
	}, nil, nil)
	sup.SetAutostart(true) // force strict probing mode

	// Before Start: state is "init", must reject skip.
	if ok, reason := sup.SkipNetworkProbe(); ok || reason != "init" {
		t.Fatalf("expected (false, init) before start, got (%v, %q)", ok, reason)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		sup.Stop()
	}()
	sup.Start(ctx)

	select {
	case <-waitingCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("supervisor did not enter waiting_network, state=%q", sup.State())
	}

	t0 := time.Now()
	if ok, reason := sup.SkipNetworkProbe(); !ok || reason != "starting" {
		t.Fatalf("expected (true, starting) during waiting_network, got (%v, %q)", ok, reason)
	}

	select {
	case <-startingCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("supervisor did not leave waiting_network after SkipNetworkProbe, state=%q", sup.State())
	}
	if time.Since(t0) > 2500*time.Millisecond {
		t.Fatalf("SkipNetworkProbe took too long to interrupt probe: %v", time.Since(t0))
	}
	if ps := sup.ProbeSnapshot(); ps.State != "skipped" {
		t.Fatalf("expected probe state=skipped after bypass, got %q", ps.State)
	}

	// Simulate running state: SkipNetworkProbe must never disrupt a running hub.
	sup.mu.Lock()
	sup.state = "running"
	sup.mu.Unlock()
	if ok, reason := sup.SkipNetworkProbe(); ok || reason != "running" {
		t.Fatalf("expected (false, running) when already running, got (%v, %q)", ok, reason)
	}
}
