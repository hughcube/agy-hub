package takeover

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/procutil"
)

func TestL1LockSnapshotBlockingSingleflight(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, "", config.Overrides{})
	coord := NewCoordinator(paths, Callbacks{})

	cid := "22222222-2222-4222-8222-222222222222"
	var scans atomic.Int32
	coord.l1ScanHookFn = func(cands []string) []string {
		scans.Add(1)
		time.Sleep(80 * time.Millisecond)
		return []string{cid}
	}

	const workers = 6
	var wg sync.WaitGroup
	wg.Add(workers)
	results := make([][]string, workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			list, _ := coord.L1LockSnapshot([]string{cid}, "", false)
			results[idx] = list
		}(i)
	}
	wg.Wait()

	if got := scans.Load(); got != 1 {
		t.Fatalf("expected blocking L1LockSnapshot singleflight to run 1 scan, got %d", got)
	}
	for i, list := range results {
		if len(list) != 1 || list[0] != cid {
			t.Fatalf("worker %d: unexpected snapshot %v", i, list)
		}
	}
}

func TestL1LockSnapshotBlockingSingleflightDisjointAndInvalidate(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, "", config.Overrides{})
	coord := NewCoordinator(paths, Callbacks{})

	cidA := "33333333-3333-4333-8333-333333333333"
	cidB := "44444444-4444-4444-8444-444444444444"
	startedA := make(chan struct{})
	releaseA := make(chan struct{})

	coord.l1ScanHookFn = func(cands []string) []string {
		if len(cands) == 1 && cands[0] == cidA {
			select {
			case <-startedA:
			default:
				close(startedA)
			}
			<-releaseA
			return []string{cidA}
		}
		return cands
	}

	var resA, resB []string
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		resA, _ = coord.L1LockSnapshot([]string{cidA}, "", false)
	}()
	<-startedA
	go func() {
		defer wg.Done()
		resB, _ = coord.L1LockSnapshot([]string{cidB}, "", false)
	}()
	time.Sleep(40 * time.Millisecond)
	close(releaseA)
	wg.Wait()

	if !slices.Contains(resA, cidA) {
		t.Fatalf("expected caller A to observe cidA, got %v", resA)
	}
	if !slices.Contains(resB, cidB) {
		t.Fatalf("expected caller B with disjoint candidate to observe cidB (no miss), got %v", resB)
	}

	// Verify mid-flight InvalidateL1Cache causes waiter to retry instead of returning empty nil.
	coord.InvalidateL1Cache()
	started2 := make(chan struct{})
	release2 := make(chan struct{})
	var callNum atomic.Int32
	coord.l1ScanHookFn = func(cands []string) []string {
		n := callNum.Add(1)
		if n == 1 {
			close(started2)
			<-release2
		}
		return []string{cidA}
	}

	var resWaiter []string
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = coord.L1LockSnapshot([]string{cidA}, "", false)
	}()
	<-started2
	go func() {
		defer wg.Done()
		resWaiter, _ = coord.L1LockSnapshot([]string{cidA}, "", false)
	}()
	time.Sleep(40 * time.Millisecond)
	coord.InvalidateL1Cache()
	close(release2)
	wg.Wait()

	if !slices.Contains(resWaiter, cidA) {
		t.Fatalf("expected waiter after mid-flight InvalidateL1Cache to retry and observe cidA, got %v", resWaiter)
	}
}

func TestIsBenignExtraOwnerRequiresTrustedPathEvenWithCmdline(t *testing.T) {
	// Untrusted directory with matching scanner name and non-empty cmdline must be rejected.
	spoof := &procutil.ProcessIdentity{
		PID:     9999,
		ExeName: "searchindexer.exe",
		ExePath: `C:\Users\attacker\searchindexer.exe`,
		Cmdline: `"C:\Users\attacker\searchindexer.exe" /Embedding`,
	}
	if isBenignExtraOwner(spoof, nil) {
		t.Fatalf("expected untrusted searchindexer.exe with cmdline to be rejected")
	}

	// Trusted SystemRoot path with clean cmdline is allowed.
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
		t.Setenv("SystemRoot", sysRoot)
	}
	trustedPath := filepath.Join(sysRoot, "System32", "SearchIndexer.exe")
	legit := &procutil.ProcessIdentity{
		PID:     9998,
		ExeName: "SearchIndexer.exe",
		ExePath: trustedPath,
		Cmdline: `"` + trustedPath + `" /Embedding`,
	}
	if !isBenignExtraOwner(legit, nil) {
		t.Fatalf("expected trusted System32 SearchIndexer.exe to be allowed (path=%s)", trustedPath)
	}
	// Writable/nested subdirectories under System32 or Defender Platform must be rejected.
	nestedSys32 := filepath.Join(sysRoot, "System32", "Tasks", "SearchIndexer.exe")
	if isBenignExtraOwner(&procutil.ProcessIdentity{
		PID:     9997,
		ExeName: "SearchIndexer.exe",
		ExePath: nestedSys32,
		Cmdline: `"` + nestedSys32 + `"`,
	}, nil) {
		t.Fatalf("expected nested System32 subdirectory scanner to be rejected (path=%s)", nestedSys32)
	}
	progData := os.Getenv("ProgramData")
	if progData == "" {
		progData = `C:\ProgramData`
		t.Setenv("ProgramData", progData)
	}
	nestedDef := filepath.Join(progData, "Microsoft", "Windows Defender", "Platform", "4.18.0", "sub", "MsMpEng.exe")
	if isBenignExtraOwner(&procutil.ProcessIdentity{
		PID:     9996,
		ExeName: "MsMpEng.exe",
		ExePath: nestedDef,
	}, nil) {
		t.Fatalf("expected deeply nested Defender platform path to be rejected (path=%s)", nestedDef)
	}
}

func TestExecuteFailClosedWhenPrewarmAndLoadBothUnloaded(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, "", config.Overrides{})
	_ = os.MkdirAll(paths.PresenceDir, 0o700)

	cid := "55555555-5555-4555-8555-555555555555"
	coord := NewCoordinator(paths, Callbacks{
		GetHubPID:   func() int { return 100 },
		HubState:    func() string { return "running" },
		IsCIDLoaded: func(string) bool { return false },
		PrewarmCID:  func(context.Context, string) bool { return false },
		RefreshAndInspect: func(context.Context) map[string]any {
			return map[string]any{"ok": true, "synced": 0, "stale_count": 0, "hub_busy_count": 0}
		},
	})
	coord.isPresenceLockedFn = func(string) bool { return false }

	tok := "tk_unloaded_failclosed"
	coord.tokenMu.Lock()
	coord.tokens[tok] = &confirmEntry{
		CID:        cid,
		PID:        200,
		CreateTime: "test:1",
		Status:     "CASCADE_RUN_STATUS_IDLE",
		CreatedAt:  time.Now(),
		ExpiresAt:  time.Now().Add(ConfirmTokenTTL),
	}
	coord.tokenMu.Unlock()

	code, body := coord.Execute(context.Background(), cid, tok, false, false)
	if code != 503 || body["reason"] != "sync_failed_after_unlock" {
		t.Fatalf("expected 503 sync_failed_after_unlock when prewarm failed and CID unloaded, got %d %v", code, body)
	}

	// When force_hub_restart=true, recovery via Hub restart must not be blocked by the unloaded 503 check.
	restartCalled := false
	coord.cb.RequestHubRestart = func() (bool, string, float64) {
		restartCalled = true
		return true, "", 0
	}
	tok2 := "tk_unloaded_force_restart"
	coord.tokenMu.Lock()
	coord.tokens[tok2] = &confirmEntry{
		CID:        cid,
		PID:        200,
		CreateTime: "test:1",
		Status:     "CASCADE_RUN_STATUS_IDLE",
		CreatedAt:  time.Now(),
		ExpiresAt:  time.Now().Add(ConfirmTokenTTL),
	}
	coord.tokenMu.Unlock()
	code2, body2 := coord.Execute(context.Background(), cid, tok2, false, true)
	if code2 != 202 || body2["action"] != "restarting_hub" || !restartCalled {
		t.Fatalf("expected force_hub_restart to proceed with 202 restarting_hub, got %d %v (called=%v)", code2, body2, restartCalled)
	}

	// If PrewarmCID succeeds but RefreshAndInspect then fails (e.g. session rotated) and IsCIDLoaded reports false,
	// stale prewarmedTarget=true must NOT bypass the 503 Fail-Closed guard.
	coord.cb.PrewarmCID = func(context.Context, string) bool { return true }
	coord.cb.RefreshAndInspect = func(context.Context) map[string]any {
		return map[string]any{"ok": false, "reason": "hub_session_changed"}
	}
	tok3 := "tk_prewarm_then_refresh_failed"
	coord.tokenMu.Lock()
	delete(coord.cidCooldown, cid)
	coord.tokens[tok3] = &confirmEntry{
		CID:        cid,
		PID:        200,
		CreateTime: "test:1",
		Status:     "CASCADE_RUN_STATUS_IDLE",
		CreatedAt:  time.Now(),
		ExpiresAt:  time.Now().Add(ConfirmTokenTTL),
	}
	coord.tokenMu.Unlock()
	code3, body3 := coord.Execute(context.Background(), cid, tok3, false, false)
	if code3 != 503 || body3["reason"] != "sync_failed_after_unlock" {
		t.Fatalf("expected 503 sync_failed_after_unlock when refresh failed and CID unloaded after prewarm, got %d %v", code3, body3)
	}
}

func TestFinalVerifyAndQuiesceHonorsContextCancel(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, "", config.Overrides{})
	cid := "66666666-6666-4666-8666-666666666666"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/exa.language_server_pb.LanguageServerService/CancelCascadeInvocation" {
			_ = json.NewEncoder(w).Encode(map[string]any{})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"trajectorySummaries": map[string]any{
				cid: map[string]any{
					"status":    "CASCADE_RUN_STATUS_RUNNING",
					"stepCount": 3,
				},
			},
		})
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	coord := NewCoordinator(paths, Callbacks{})
	steps := 3
	entry := &confirmEntry{
		CID:       cid,
		PID:       1234,
		HTTPPort:  port,
		CSRFToken: "csrf-test",
		Status:    "CASCADE_RUN_STATUS_RUNNING",
		StepCount: &steps,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	start := time.Now()
	ok, reason, _ := coord.finalVerifyAndQuiesce(ctx, entry, true)
	elapsed := time.Since(start)
	if ok || reason != "cli_busy_timeout" {
		t.Fatalf("expected (false, cli_busy_timeout), got (%v, %q)", ok, reason)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("expected finalVerifyAndQuiesce to stop promptly on ctx cancel, took %v", elapsed)
	}
}

func TestClassifyProcessBloodlineUnbalancedApostropheStillDetectsServer(t *testing.T) {
	ident := &procutil.ProcessIdentity{
		PID:     4242,
		ExeName: "agy",
		ExePath: "/usr/local/bin/agy",
		Cmdline: `/usr/local/bin/agy --project /Users/Bob's/repo server`,
	}
	kind, _ := ClassifyProcessBloodline(ident, &daemonFileInfo{PID: 4242, SubclientType: "cli"}, 100, 99, nil)
	if kind != "cli_shared_server" {
		t.Fatalf("expected unbalanced apostrophe path before `server` to classify as cli_shared_server, got %q", kind)
	}
}

func TestExecutePrewarmSucceededButUnloadedStillFailsClosed(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, "", config.Overrides{})
	_ = os.MkdirAll(paths.PresenceDir, 0o700)

	cid := "77777777-7777-4777-8777-777777777777"
	coord := NewCoordinator(paths, Callbacks{
		GetHubPID:   func() int { return 100 },
		HubState:    func() string { return "running" },
		IsCIDLoaded: func(string) bool { return false },
		PrewarmCID:  func(context.Context, string) bool { return true },
		RefreshAndInspect: func(context.Context) map[string]any {
			return map[string]any{"ok": true, "synced": 0, "stale_count": 0, "hub_busy_count": 0}
		},
	})
	coord.isPresenceLockedFn = func(string) bool { return false }

	tok := "tk_prewarm_ok_but_unloaded"
	coord.tokenMu.Lock()
	coord.tokens[tok] = &confirmEntry{
		CID:        cid,
		PID:        200,
		CreateTime: "test:1",
		Status:     "CASCADE_RUN_STATUS_IDLE",
		CreatedAt:  time.Now(),
		ExpiresAt:  time.Now().Add(ConfirmTokenTTL),
	}
	coord.tokenMu.Unlock()

	code, body := coord.Execute(context.Background(), cid, tok, false, false)
	if code != 503 || body["reason"] != "sync_failed_after_unlock" {
		t.Fatalf("expected 503 sync_failed_after_unlock when PrewarmCID returned true but IsCIDLoaded still false, got %d %v", code, body)
	}
}

func TestScanDaemonFilesAndWriteEventRejectSymlinks(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, "", config.Overrides{})
	coord := NewCoordinator(paths, Callbacks{})
	coord.daemonDir = filepath.Join(tmp, "daemon")
	if err := os.MkdirAll(coord.daemonDir, 0o700); err != nil {
		t.Fatal(err)
	}
	realJSON := filepath.Join(tmp, "real_daemon.json")
	if err := os.WriteFile(realJSON, []byte(`{"pid":`+strconv.Itoa(os.Getpid())+`,"httpPort":12345,"subclientType":"cli"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	symJSON := filepath.Join(coord.daemonDir, "cli_sym.json")
	if err := os.Symlink(realJSON, symJSON); err != nil {
		t.Skipf("symlink creation not permitted in this environment: %v", err)
	}
	if files := coord.scanCLIDaemonFiles(); len(files) != 0 {
		t.Fatalf("expected symlinked daemon json to be ignored, got %+v", files)
	}

	realEvents := filepath.Join(tmp, "real_events")
	_ = os.MkdirAll(realEvents, 0o700)
	symEvents := filepath.Join(tmp, "sym_events")
	if err := os.Symlink(realEvents, symEvents); err != nil {
		t.Skipf("dir symlink creation not permitted: %v", err)
	}
	coord.eventsDir = symEvents
	if got := coord.writeTakeoverEvent(1234, "77777777-7777-4777-8777-777777777777", "test:1"); got != "" {
		t.Fatalf("expected writeTakeoverEvent to refuse symlinked eventsDir, got %q", got)
	}
}

func TestSplitCmdlineArgsEscapedQuotesPreserveSubcommand(t *testing.T) {
	// Win32 escaped trailing backslash before closing quote (`\\"` -> literal `\` + close quote).
	cmd := `"C:\Program Files\agy\agy.exe" --dir "D:\work\dir\\" server`
	args := splitCmdlineArgs(cmd)
	if len(args) != 4 {
		t.Fatalf("expected 4 args, got %#v", args)
	}
	if args[0] != `C:\Program Files\agy\agy.exe` || args[2] != `D:\work\dir\` || args[3] != "server" {
		t.Fatalf("unexpected parsed args: %#v", args)
	}
	// Escaped quote inside double-quoted arg must not leave quote unbalanced.
	cmd2 := `"C:\Program Files\agy\agy.exe" --note "say \"hi\"" server`
	args2 := splitCmdlineArgs(cmd2)
	if len(args2) != 4 || args2[2] != `say "hi"` || args2[3] != "server" {
		t.Fatalf("unexpected escaped-quote args: %#v", args2)
	}
}
