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
	// 3-byte Chinese "你好" (6 bytes) + 4-byte emoji "🚀" (4 bytes) split at EVERY possible byte boundary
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
