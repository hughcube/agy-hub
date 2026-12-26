package takeover

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/procutil"
	"github.com/hughcube/agy-hub/internal/syncer"
)

func TestBloodlineClassificationFailClosed(t *testing.T) {
	cliDaemon := &daemonFileInfo{PID: 1001, SubclientType: "cli"}
	hubDaemon := &daemonFileInfo{PID: 1002, SubclientType: "hub"}

	// Valid standalone agy CLI
	kind, _ := ClassifyProcessBloodline(
		&procutil.ProcessIdentity{PID: 1001, ExeName: "agy.exe", Cmdline: "agy.exe --project foo"},
		cliDaemon, 900, 800, map[int]bool{},
	)
	if kind != "cli_standalone" {
		t.Fatalf("expected cli_standalone, got %q", kind)
	}

	// Missing cmdline -> fail-closed
	kind, _ = ClassifyProcessBloodline(
		&procutil.ProcessIdentity{PID: 1001, ExeName: "agy.exe", Cmdline: ""},
		cliDaemon, 900, 800, map[int]bool{},
	)
	if kind != "unverifiable_cmdline" {
		t.Fatalf("expected unverifiable_cmdline, got %q", kind)
	}

	// Shared server -> blocked
	kind, _ = ClassifyProcessBloodline(
		&procutil.ProcessIdentity{PID: 1001, ExeName: "agy.exe", Cmdline: "agy.exe server --port 5000"},
		cliDaemon, 900, 800, map[int]bool{},
	)
	if kind != "cli_shared_server" {
		t.Fatalf("expected cli_shared_server, got %q", kind)
	}

	// Shared server with spaces in quoted executable path -> still blocked
	kind, _ = ClassifyProcessBloodline(
		&procutil.ProcessIdentity{PID: 1001, ExeName: "agy.exe", Cmdline: `"C:\Program Files\My User\agy.exe" server --port 5000`},
		cliDaemon, 900, 800, map[int]bool{},
	)
	if kind != "cli_shared_server" {
		t.Fatalf("expected cli_shared_server for quoted path with spaces, got %q", kind)
	}

	// Another Hub -> blocked
	kind, _ = ClassifyProcessBloodline(
		&procutil.ProcessIdentity{PID: 1002, ExeName: "agy.exe", Cmdline: "agy.exe --hub"},
		hubDaemon, 900, 800, map[int]bool{},
	)
	if kind != "hub_other" {
		t.Fatalf("expected hub_other, got %q", kind)
	}

	// IDE / Electron -> blocked
	kind, _ = ClassifyProcessBloodline(
		&procutil.ProcessIdentity{PID: 1003, ExeName: "antigravity.exe", Cmdline: "antigravity.exe --type=renderer"},
		cliDaemon, 900, 800, map[int]bool{},
	)
	if kind != "ide_or_external" {
		t.Fatalf("expected ide_or_external, got %q", kind)
	}
}

func TestInspectInvalidCIDAndTakeoverEventReceipt(t *testing.T) {
	tmp := t.TempDir()
	paths := &config.ResolvedPaths{
		ConversationsDir:  filepath.Join(tmp, "conversations"),
		PresenceDir:       filepath.Join(tmp, "presence"),
		TakeoverEventsDir: filepath.Join(tmp, "takeover_events"),
	}
	coord := NewCoordinator(paths, Callbacks{})

	code, body := coord.Inspect(context.Background(), "not-a-uuid")
	if code != 400 || body["error"] != "invalid_cid" {
		t.Fatalf("expected 400 invalid_cid, got %d %v", code, body)
	}

	cid := "11111111-2222-3333-4444-555555555555"
	code2, body2 := coord.Inspect(context.Background(), cid)
	if code2 != 200 || body2["owner_kind"] != "none" || body2["can_takeover"] != false {
		t.Fatalf("expected unlocked inspect none, got %d %v", code2, body2)
	}

	// Verify atomic takeover_events/<pid>.json receipt writer
	coord.writeTakeoverEvent(54321, cid, "win:123456")
	raw, err := os.ReadFile(filepath.Join(paths.TakeoverEventsDir, "54321.json"))
	if err != nil {
		t.Fatalf("expected takeover event file: %v", err)
	}
	var ev map[string]any
	if err := json.Unmarshal(raw, &ev); err != nil {
		t.Fatal(err)
	}
	if int(ev["pid"].(float64)) != 54321 || ev["cid"] != cid || ev["reason"] != "web_takeover" {
		t.Fatalf("unexpected takeover event payload: %v", ev)
	}
}

func TestClassifyCLISessionsSubagentsAndUnrelated(t *testing.T) {
	rootCID := "11111111-2222-3333-4444-555555555555"
	subIdle := "22222222-2222-3333-4444-555555555555"
	subNested := "33333333-2222-3333-4444-555555555555"
	otherRoot := "44444444-2222-3333-4444-555555555555"

	// 1. Standalone CLI with finished descendant subagents (direct + nested) -> allowed & idle
	sumsIdle := map[string]any{
		rootCID: map[string]any{
			"status":    "CASCADE_RUN_STATUS_IDLE",
			"stepCount": 42,
			"trajectoryMetadata": map[string]any{
				"rootConversationId": rootCID,
			},
		},
		subIdle: map[string]any{
			"status":    "CASCADE_RUN_STATUS_IDLE",
			"stepCount": 10,
			"trajectoryMetadata": map[string]any{
				"rootConversationId":   rootCID,
				"parentConversationId": rootCID,
			},
		},
		subNested: map[string]any{
			"status":    "CASCADE_RUN_STATUS_IDLE",
			"stepCount": 5,
			"trajectoryMetadata": map[string]any{
				"parentConversationId": subIdle,
			},
		},
	}
	a1 := classifyCLISessions(sumsIdle, rootCID)
	if !a1.HasTarget || a1.UnrelatedCount != 0 || len(a1.SubagentCIDs) != 2 || len(a1.RunningSubagents) != 0 {
		t.Fatalf("expected single-root with 2 idle subagents, got %+v", a1)
	}
	if a1.TargetSteps == nil || *a1.TargetSteps != 42 {
		t.Fatalf("unexpected target steps: %+v", a1.TargetSteps)
	}

	// 2. Standalone CLI with a RUNNING descendant subagent -> allowed only via cancel flow (non-idle)
	sumsBusySub := map[string]any{
		rootCID: map[string]any{
			"status":    "CASCADE_RUN_STATUS_IDLE",
			"stepCount": 42,
		},
		subIdle: map[string]any{
			"status": "CASCADE_RUN_STATUS_RUNNING",
			"trajectoryMetadata": map[string]any{
				"rootConversationId":   rootCID,
				"parentConversationId": rootCID,
			},
		},
	}
	a2 := classifyCLISessions(sumsBusySub, rootCID)
	if !a2.HasTarget || a2.UnrelatedCount != 0 || len(a2.RunningSubagents) != 1 || a2.RunningSubagents[0] != subIdle {
		t.Fatalf("expected running subagent detected, got %+v", a2)
	}

	// 3. CLI hosting an unrelated second root conversation -> strictly blocked (UnrelatedCount == 1)
	sumsMulti := map[string]any{
		rootCID: map[string]any{
			"status":    "CASCADE_RUN_STATUS_IDLE",
			"stepCount": 42,
		},
		otherRoot: map[string]any{
			"status":    "CASCADE_RUN_STATUS_IDLE",
			"stepCount": 8,
			"trajectoryMetadata": map[string]any{
				"rootConversationId": otherRoot,
			},
		},
	}
	a3 := classifyCLISessions(sumsMulti, rootCID)
	if !a3.HasTarget || a3.UnrelatedCount != 1 {
		t.Fatalf("expected unrelated session to block takeover, got %+v", a3)
	}

	// 4. Attempting to target a subagent while parent is present -> parent is not descendant of subagent -> blocked!
	a4 := classifyCLISessions(sumsIdle, subIdle)
	if !a4.HasTarget || a4.UnrelatedCount != 1 {
		t.Fatalf("expected targeting subagent directly to be blocked by parent, got %+v", a4)
	}
}

func TestScanCLIDaemonFilesReadsLSVersionAndFinalVerifyCancelsSubagent(t *testing.T) {
	tmp := t.TempDir()
	daemonDir := filepath.Join(tmp, "daemon")
	if err := os.MkdirAll(daemonDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rootCID := "11111111-2222-3333-4444-555555555555"
	subCID := "22222222-2222-3333-4444-555555555555"

	var mu sync.Mutex
	subStatus := "CASCADE_RUN_STATUS_RUNNING"
	var canceled []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/exa.language_server_pb.LanguageServerService/GetAllCascadeTrajectories":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"trajectorySummaries": map[string]any{
					rootCID: map[string]any{
						"status":    "CASCADE_RUN_STATUS_IDLE",
						"stepCount": 12,
						"trajectoryMetadata": map[string]any{
							"rootConversationId": rootCID,
						},
					},
					subCID: map[string]any{
						"status":    subStatus,
						"stepCount": 3,
						"trajectoryMetadata": map[string]any{
							"rootConversationId":   rootCID,
							"parentConversationId": rootCID,
						},
					},
				},
			})
		case "/exa.language_server_pb.LanguageServerService/CancelCascadeInvocation":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			canceled = append(canceled, body["cascadeId"])
			if body["cascadeId"] == subCID {
				subStatus = "CASCADE_RUN_STATUS_IDLE"
			}
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	daemonPayload := map[string]any{
		"pid":           os.Getpid(),
		"httpPort":      port,
		"csrfToken":     "mock-csrf",
		"subclientType": "cli",
		"lsVersion":     "2.43.0",
	}
	b, _ := json.Marshal(daemonPayload)
	if err := os.WriteFile(filepath.Join(daemonDir, "cli_test.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}

	paths := &config.ResolvedPaths{
		ConversationsDir:  filepath.Join(tmp, "conversations"),
		PresenceDir:       filepath.Join(tmp, "presence"),
		TakeoverEventsDir: filepath.Join(tmp, "takeover_events"),
	}
	coord := NewCoordinator(paths, Callbacks{})
	files := coord.scanCLIDaemonFiles()
	if len(files) != 1 || files[0].CLIVersion != "2.43.0" || files[0].CSRFToken != "mock-csrf" {
		t.Fatalf("unexpected scanned cli daemon files: %+v", files)
	}

	steps := 12
	entry := &confirmEntry{
		CID:        rootCID,
		PID:        os.Getpid(),
		HTTPPort:   port,
		CSRFToken:  "mock-csrf",
		Status:     "CASCADE_RUN_STATUS_RUNNING",
		StepCount:  &steps,
	}

	// Without allowCancelRunning -> must refuse
	ok, reason, _ := coord.finalVerifyAndQuiesce(context.Background(), entry, false)
	if ok || reason != "cli_running_requires_cancel" {
		t.Fatalf("expected cli_running_requires_cancel, got ok=%v reason=%q", ok, reason)
	}

	// With allowCancelRunning -> must cancel the running descendant subagent and pass quiet check
	ok2, reason2, extra2 := coord.finalVerifyAndQuiesce(context.Background(), entry, true)
	if !ok2 {
		t.Fatalf("expected finalVerifyAndQuiesce to succeed, got reason=%q extra=%v", reason2, extra2)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(canceled) != 1 || canceled[0] != subCID {
		t.Fatalf("expected subagent %s to be canceled, got %v", subCID, canceled)
	}
}

func TestIsBenignExtraOwnerFailClosed(t *testing.T) {
	if isBenignExtraOwner(nil, nil) {
		t.Fatal("nil identity must fail-closed")
	}
	if isBenignExtraOwner(&procutil.ProcessIdentity{PID: 10, ExeName: "agy.exe", Cmdline: "agy.exe --hub"}, nil) {
		t.Fatal("agy process must never be treated as benign extra owner")
	}
	if isBenignExtraOwner(&procutil.ProcessIdentity{PID: 11, ExeName: "antigravity.exe", Cmdline: "antigravity.exe --type=renderer"}, nil) {
		t.Fatal("IDE process must never be treated as benign extra owner")
	}
	if isBenignExtraOwner(&procutil.ProcessIdentity{PID: 12, ExeName: "msmpeng.exe", Cmdline: ""}, nil) {
		t.Fatal("unverifiable empty cmdline must fail-closed")
	}
	if isBenignExtraOwner(&procutil.ProcessIdentity{PID: 13, ExeName: "msmpeng.exe", Cmdline: `"C:\Users\attacker\MsMpEng.exe"`}, nil) {
		t.Fatal("scanner without trusted ExePath must fail-closed even when Cmdline is non-empty")
	}
	progData := os.Getenv("ProgramData")
	if progData == "" {
		progData = `C:\ProgramData`
		t.Setenv("ProgramData", progData)
	}
	defenderExe := filepath.Join(progData, "Microsoft", "Windows Defender", "Platform", "4.18.0", "MsMpEng.exe")
	if !isBenignExtraOwner(&procutil.ProcessIdentity{PID: 14, ExeName: "msmpeng.exe", ExePath: defenderExe, Cmdline: `"` + defenderExe + `"`}, nil) {
		t.Fatalf("verified antivirus scanner handle should be tolerated (path=%s)", defenderExe)
	}
}

func TestCmdlineHasSubcommandEdgeCases(t *testing.T) {
	cases := []struct {
		cmd  string
		sub  string
		want bool
	}{
		{`agy --project /foo server`, "server", true},
		{`agy --project server`, "server", false},
		{`agy --project=/foo server`, "server", true},
		{`agy --project=server`, "server", false},
		{`agy -p /foo server`, "server", true},
		{`agy -p server`, "server", false},
		{`agy --verbose --port 5000 server`, "server", true},
		{`agy server --port 5000`, "server", true},
		{`agy ask server`, "server", false},
		{`agy -- server`, "server", true},
		{`"C:\Program Files\My User\agy.exe" --cwd /work/dir server`, "server", true},
	}
	for _, tc := range cases {
		got := cmdlineHasSubcommand(tc.cmd, tc.sub)
		if got != tc.want {
			t.Fatalf("cmdlineHasSubcommand(%q, %q) = %v, want %v", tc.cmd, tc.sub, got, tc.want)
		}
	}
}

func TestExecuteCooldownPreservesTokenAndSkipsTerminateWhenUnlocked(t *testing.T) {
	tmp := t.TempDir()
	convsDir := filepath.Join(tmp, "conversations")
	presenceDir := filepath.Join(tmp, "presence")
	_ = os.MkdirAll(convsDir, 0o700)
	_ = os.MkdirAll(presenceDir, 0o700)

	cid := "11111111-2222-3333-4444-555555555555"
	paths := &config.ResolvedPaths{
		ConversationsDir:  convsDir,
		PresenceDir:       presenceDir,
		TakeoverEventsDir: filepath.Join(tmp, "takeover_events"),
	}
	var notifyCalls atomic.Int32
	coord := NewCoordinator(paths, Callbacks{
		GetHubPID: func() int { return 999999 },
	})
	coord.notifyFn = func(string, int) { notifyCalls.Add(1) }

	// Seed a valid token pointing to our own live PID (which is NOT agy.exe and would fail terminatePIDVerified if called).
	tok := "tk_test_valid_token"
	coord.tokenMu.Lock()
	coord.tokens[tok] = &confirmEntry{
		CID:        cid,
		PID:        os.Getpid(),
		CreateTime: "test:1",
		Status:     "CASCADE_RUN_STATUS_IDLE",
		CreatedAt:  time.Now(),
		ExpiresAt:  time.Now().Add(ConfirmTokenTTL),
	}
	// Put cid in active 8s cooldown
	coord.cidCooldown[cid] = time.Now()
	coord.tokenMu.Unlock()

	// 1. Cooldown returns 429 WITHOUT consuming the valid token
	code1, body1 := coord.Execute(context.Background(), cid, tok, false, false)
	if code1 != 429 || body1["reason"] != "takeover_cooldown" {
		t.Fatalf("expected 429 takeover_cooldown, got %d %v", code1, body1)
	}
	coord.tokenMu.Lock()
	_, stillExists := coord.tokens[tok]
	coord.tokenMu.Unlock()
	if !stillExists {
		t.Fatal("429 cooldown must not consume valid confirm_token")
	}

	// 2. Clear cooldown; since presence/<cid>.lock is not held externally, Execute skips terminatePIDVerified and succeeds
	coord.tokenMu.Lock()
	delete(coord.cidCooldown, cid)
	coord.tokenMu.Unlock()

	code2, body2 := coord.Execute(context.Background(), cid, tok, false, false)
	if code2 != 200 || body2["action"] != "taken_over_without_restart" {
		t.Fatalf("expected 200 taken_over_without_restart, got %d %v", code2, body2)
	}
	if body2["cli_stopped"] != false || body2["lock_released"] != true {
		t.Fatalf("expected cli_stopped=false and lock_released=true, got %v", body2)
	}
	if notifyCalls.Load() != 0 {
		t.Fatalf("expected no desktop notify when CLI was not terminated, got %d", notifyCalls.Load())
	}

	// 3. Replaying the consumed token must fail with 409 stale_confirm_token
	coord.tokenMu.Lock()
	delete(coord.cidCooldown, cid)
	coord.tokenMu.Unlock()
	code3, body3 := coord.Execute(context.Background(), cid, tok, false, false)
	if code3 != 409 || body3["reason"] != "stale_confirm_token" {
		t.Fatalf("expected 409 stale_confirm_token on replay, got %d %v", code3, body3)
	}
}

func TestTriggerL1BackgroundRefreshAndBlockingCacheBackfill(t *testing.T) {
	tmp := t.TempDir()
	paths := &config.ResolvedPaths{
		ConversationsDir:  filepath.Join(tmp, "conversations"),
		PresenceDir:       filepath.Join(tmp, "presence"),
		TakeoverEventsDir: filepath.Join(tmp, "takeover_events"),
	}
	coord := NewCoordinator(paths, Callbacks{})

	cid1 := "11111111-2222-3333-4444-555555555555"
	cid2 := "22222222-2222-3333-4444-555555555555"

	var scanCalls atomic.Int32
	doneCh := make(chan struct{}, 4)
	coord.l1ScanHookFn = func(cands []string) []string {
		n := scanCalls.Add(1)
		defer func() {
			select {
			case doneCh <- struct{}{}:
			default:
			}
		}()
		if n == 1 {
			return []string{cid1}
		}
		return []string{cid2}
	}

	// 1. Blocking L1LockSnapshot populates both l1CIDs and l1CurCache
	locked, curLocked := coord.L1LockSnapshot([]string{cid1, cid2}, cid1, false)
	if !curLocked || len(locked) != 1 || locked[0] != cid1 {
		t.Fatalf("expected cid1 locked from blocking scan, got locked=%v curLocked=%v", locked, curLocked)
	}
	coord.l1Mu.Lock()
	e1, ok1 := coord.l1CurCache[cid1]
	e2, ok2 := coord.l1CurCache[cid2]
	coord.l1Mu.Unlock()
	if !ok1 || !e1.locked || !ok2 || e2.locked {
		t.Fatalf("expected blocking scan to backfill l1CurCache for all scanned CIDs, got e1=(%v,%v) e2=(%v,%v)", ok1, e1.locked, ok2, e2.locked)
	}
	// Drain signal from blocking call
	select {
	case <-doneCh:
	default:
	}

	// 2. TriggerL1BackgroundRefresh bypasses fresh 3s cache window and updates snapshot
	coord.TriggerL1BackgroundRefresh([]string{cid1, cid2})
	select {
	case <-doneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for TriggerL1BackgroundRefresh")
	}
	// Wait briefly for post-scan cache write under l1Mu
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		coord.l1Mu.Lock()
		c2 := coord.l1CurCache[cid2]
		coord.l1Mu.Unlock()
		if c2.locked {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	locked2, curLocked2 := coord.L1LockSnapshot([]string{cid1, cid2}, cid1, true)
	if curLocked2 || len(locked2) != 1 || locked2[0] != cid2 {
		t.Fatalf("expected refreshed snapshot [cid2] and curLocked=false, got locked=%v curLocked=%v", locked2, curLocked2)
	}
	if scanCalls.Load() != 2 {
		t.Fatalf("expected exactly 2 scans (1 blocking + 1 forced background), got %d", scanCalls.Load())
	}
}

func TestParseLsofOwnersSymlinkNormalization(t *testing.T) {
	realPath := "/private/var/folders/xx/lockfile.lock"
	out := "p123\nn/var/folders/xx/lockfile.lock\np456\nn/tmp/other.lock\np789\nn/private/var/folders/xx/lockfile.lock\n"
	eval := func(p string) (string, error) {
		if p == "/var/folders/xx/lockfile.lock" {
			return realPath, nil
		}
		return "", errors.New("not found")
	}
	owners := parseLsofOwners(out, realPath, eval)
	if len(owners) != 2 || owners[0] != 123 || owners[1] != 789 {
		t.Fatalf("expected [123 789], got %v", owners)
	}
}

func TestExecuteHubStatePreKillGating(t *testing.T) {
	tmp := t.TempDir()
	cid := "11111111-2222-3333-4444-555555555555"
	paths := &config.ResolvedPaths{
		ConversationsDir:  filepath.Join(tmp, "conversations"),
		PresenceDir:       filepath.Join(tmp, "presence"),
		TakeoverEventsDir: filepath.Join(tmp, "takeover_events"),
	}
	_ = os.MkdirAll(paths.ConversationsDir, 0o700)
	_ = os.MkdirAll(paths.PresenceDir, 0o700)

	cases := []struct {
		name       string
		hubState   string
		hubPID     int
		wantCode   int
		wantReason string
	}{
		{name: "starting", hubState: "starting", hubPID: 1234, wantCode: 409, wantReason: "hub_restarting"},
		{name: "soft_restarting", hubState: "soft_restarting", hubPID: 1234, wantCode: 409, wantReason: "hub_restarting"},
		{name: "restarting", hubState: "restarting", hubPID: 1234, wantCode: 409, wantReason: "hub_restarting"},
		{name: "error", hubState: "error", hubPID: 1234, wantCode: 503, wantReason: "hub_not_ready"},
		{name: "stopped", hubState: "stopped", hubPID: 1234, wantCode: 503, wantReason: "hub_not_ready"},
		{name: "running_zero_pid_fallback", hubState: "running", hubPID: 0, wantCode: 503, wantReason: "hub_not_ready"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var terminateCalls atomic.Int32
			coord := NewCoordinator(paths, Callbacks{
				GetHubPID: func() int { return tc.hubPID },
				HubState:  func() string { return tc.hubState },
			})
			coord.isPresenceLockedFn = func(string) bool { return true }
			coord.findLockOwnersFn = func(string, []int) (bool, []int) { return true, []int{9999} }
			coord.terminatePIDFn = func(int, string, func() (bool, string, map[string]any)) (bool, string, map[string]any) {
				terminateCalls.Add(1)
				return true, "", nil
			}

			tok := "tk_hub_state_" + tc.name
			coord.tokenMu.Lock()
			coord.tokens[tok] = &confirmEntry{
				CID:        cid,
				PID:        9999,
				CreateTime: "test:1",
				Status:     "CASCADE_RUN_STATUS_IDLE",
				CreatedAt:  time.Now(),
				ExpiresAt:  time.Now().Add(ConfirmTokenTTL),
			}
			coord.tokenMu.Unlock()

			code, body := coord.Execute(context.Background(), cid, tok, false, false)
			if code != tc.wantCode || body["reason"] != tc.wantReason {
				t.Fatalf("got (%d, %v), want (%d, reason=%q)", code, body, tc.wantCode, tc.wantReason)
			}
			if terminateCalls.Load() != 0 {
				t.Fatalf("expected terminatePID not to be called when gated by HubState, got %d calls", terminateCalls.Load())
			}
		})
	}
}

func TestExecuteConfirmTokenMaxLength(t *testing.T) {
	tmp := t.TempDir()
	cid := "11111111-2222-3333-4444-555555555555"
	coord := NewCoordinator(&config.ResolvedPaths{
		ConversationsDir:  filepath.Join(tmp, "conversations"),
		PresenceDir:       filepath.Join(tmp, "presence"),
		TakeoverEventsDir: filepath.Join(tmp, "takeover_events"),
	}, Callbacks{})

	tooLong := make([]byte, 129)
	for i := range tooLong {
		tooLong[i] = 'a'
	}
	code, body := coord.Execute(context.Background(), cid, string(tooLong), false, false)
	if code != 400 || body["error"] != "invalid_confirm_token" || body["detail"] != "confirm_token is invalid" {
		t.Fatalf("expected 400 invalid_confirm_token for >128 char token, got %d %v", code, body)
	}

	exact128 := string(tooLong[:128])
	code2, body2 := coord.Execute(context.Background(), cid, exact128, false, false)
	if code2 != 409 || body2["reason"] != "stale_confirm_token" {
		t.Fatalf("expected 128-char unknown token to pass length check and fail with 409 stale_confirm_token, got %d %v", code2, body2)
	}
}

func TestExecutePIDIdentityDriftReturns409Immediately(t *testing.T) {
	tmp := t.TempDir()
	cid := "11111111-2222-3333-4444-555555555555"
	paths := &config.ResolvedPaths{
		ConversationsDir:  filepath.Join(tmp, "conversations"),
		PresenceDir:       filepath.Join(tmp, "presence"),
		TakeoverEventsDir: filepath.Join(tmp, "takeover_events"),
	}
	_ = os.MkdirAll(paths.ConversationsDir, 0o700)
	_ = os.MkdirAll(paths.PresenceDir, 0o700)

	// Case 1: PID create time does not match while lock is externally held -> immediate 409 (no 3s wait)
	coord := NewCoordinator(paths, Callbacks{
		GetHubPID: func() int { return 100 },
		HubState:  func() string { return "running" },
	})
	coord.isPresenceLockedFn = func(string) bool { return true }
	coord.findLockOwnersFn = func(string, []int) (bool, []int) { return true, []int{200} }
	coord.pidMatchesCTimeFn = func(int, string) bool { return false }

	tok1 := "tk_pid_drift_1"
	coord.tokenMu.Lock()
	coord.tokens[tok1] = &confirmEntry{
		CID:        cid,
		PID:        200,
		CreateTime: "win:111",
		Status:     "CASCADE_RUN_STATUS_IDLE",
		CreatedAt:  time.Now(),
		ExpiresAt:  time.Now().Add(ConfirmTokenTTL),
	}
	coord.tokenMu.Unlock()

	start := time.Now()
	code1, body1 := coord.Execute(context.Background(), cid, tok1, false, false)
	elapsed := time.Since(start)
	if code1 != 409 || body1["reason"] != "stale_confirm_token" {
		t.Fatalf("expected 409 stale_confirm_token, got %d %v", code1, body1)
	}
	if elapsed >= 1500*time.Millisecond {
		t.Fatalf("expected immediate 409 without 3s LockReleaseWait, took %v", elapsed)
	}

	// Case 2: terminatePID returns process_identity_mismatch -> normalized to 409 stale_confirm_token
	coord.pidMatchesCTimeFn = func(int, string) bool { return true }
	coord.terminatePIDFn = func(int, string, func() (bool, string, map[string]any)) (bool, string, map[string]any) {
		return false, "process_identity_mismatch", map[string]any{"detail": "PID reused"}
	}
	tok2 := "tk_pid_drift_2"
	coord.tokenMu.Lock()
	coord.tokens[tok2] = &confirmEntry{
		CID:        cid,
		PID:        200,
		CreateTime: "win:111",
		Status:     "CASCADE_RUN_STATUS_IDLE",
		CreatedAt:  time.Now(),
		ExpiresAt:  time.Now().Add(ConfirmTokenTTL),
	}
	coord.tokenMu.Unlock()

	code2, body2 := coord.Execute(context.Background(), cid, tok2, false, false)
	if code2 != 409 || body2["reason"] != "stale_confirm_token" {
		t.Fatalf("expected process_identity_mismatch normalized to 409 stale_confirm_token, got %d %v", code2, body2)
	}
}

func TestFinalVerifyAndQuiesceNoLoopbackPortLeak(t *testing.T) {
	tmp := t.TempDir()
	cid := "11111111-2222-3333-4444-555555555555"
	coord := NewCoordinator(&config.ResolvedPaths{
		ConversationsDir:  filepath.Join(tmp, "conversations"),
		PresenceDir:       filepath.Join(tmp, "presence"),
		TakeoverEventsDir: filepath.Join(tmp, "takeover_events"),
	}, Callbacks{})

	assertNoLoopbackLeak := func(t *testing.T, extra map[string]any, port int) {
		t.Helper()
		detail, _ := extra["detail"].(string)
		if detail == "" {
			t.Fatalf("expected non-empty static detail, got %v", extra)
		}
		portStr := strconv.Itoa(port)
		for _, forbidden := range []string{"127.0.0.1", "http://", portStr, "exa.language_server_pb"} {
			if containsSubstring(detail, forbidden) {
				t.Fatalf("detail %q leaked internal loopback/RPC info %q", detail, forbidden)
			}
		}
	}

	// 1. Initial GetAllCascadeTrajectories failure (closed listener port)
	closedSrv := httptest.NewServer(http.NewServeMux())
	uClosed, _ := url.Parse(closedSrv.URL)
	closedPort, _ := strconv.Atoi(uClosed.Port())
	closedSrv.Close()

	steps := 5
	entryClosed := &confirmEntry{
		CID:       cid,
		PID:       1234,
		HTTPPort:  closedPort,
		CSRFToken: "csrf-secret",
		Status:    "CASCADE_RUN_STATUS_IDLE",
		StepCount: &steps,
	}
	ok1, reason1, extra1 := coord.finalVerifyAndQuiesce(context.Background(), entryClosed, false)
	if ok1 || reason1 != "cli_rpc_unreachable" || extra1["detail"] != "unable to reach target CLI RPC" {
		t.Fatalf("unexpected initial RPC error result: ok=%v reason=%q extra=%v", ok1, reason1, extra1)
	}
	assertNoLoopbackLeak(t, extra1, closedPort)

	// 2. CancelCascadeInvocation returns HTTP 500
	srvCancelErr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exa.language_server_pb.LanguageServerService/GetAllCascadeTrajectories":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"trajectorySummaries": map[string]any{
					cid: map[string]any{"status": "CASCADE_RUN_STATUS_RUNNING", "stepCount": 5},
				},
			})
		case "/exa.language_server_pb.LanguageServerService/CancelCascadeInvocation":
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srvCancelErr.Close()
	uCancel, _ := url.Parse(srvCancelErr.URL)
	cancelPort, _ := strconv.Atoi(uCancel.Port())
	ok2, reason2, extra2 := coord.finalVerifyAndQuiesce(context.Background(), &confirmEntry{
		CID:       cid,
		PID:       1234,
		HTTPPort:  cancelPort,
		CSRFToken: "csrf-secret",
		Status:    "CASCADE_RUN_STATUS_RUNNING",
		StepCount: &steps,
	}, true)
	if ok2 || reason2 != "cancel_rpc_failed" || extra2["detail"] != "failed to cancel running CLI task" {
		t.Fatalf("unexpected cancel RPC error result: ok=%v reason=%q extra=%v", ok2, reason2, extra2)
	}
	assertNoLoopbackLeak(t, extra2, cancelPort)

	// 3. Post-cancel quiet verification RPC fails (3rd GetAllCascadeTrajectories call fails)
	var getCalls atomic.Int32
	srvQuietErr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exa.language_server_pb.LanguageServerService/GetAllCascadeTrajectories":
			n := getCalls.Add(1)
			if n == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"trajectorySummaries": map[string]any{
						cid: map[string]any{"status": "CASCADE_RUN_STATUS_RUNNING", "stepCount": 5},
					},
				})
				return
			}
			if n == 2 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"trajectorySummaries": map[string]any{
						cid: map[string]any{"status": "CASCADE_RUN_STATUS_IDLE", "stepCount": 5},
					},
				})
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/exa.language_server_pb.LanguageServerService/CancelCascadeInvocation":
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srvQuietErr.Close()
	uQuiet, _ := url.Parse(srvQuietErr.URL)
	quietPort, _ := strconv.Atoi(uQuiet.Port())
	ok3, reason3, extra3 := coord.finalVerifyAndQuiesce(context.Background(), &confirmEntry{
		CID:       cid,
		PID:       1234,
		HTTPPort:  quietPort,
		CSRFToken: "csrf-secret",
		Status:    "CASCADE_RUN_STATUS_RUNNING",
		StepCount: &steps,
	}, true)
	if ok3 || reason3 != "state_drifted" || extra3["detail"] != "post-cancel quiet verification failed" {
		t.Fatalf("unexpected post-cancel RPC error result: ok=%v reason=%q extra=%v", ok3, reason3, extra3)
	}
	assertNoLoopbackLeak(t, extra3, quietPort)
}

func containsSubstring(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && indexString(s, sub) >= 0
}

func indexString(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestCleanupStaleDaemonFileVerification(t *testing.T) {
	tmp := t.TempDir()
	daemonDir := filepath.Join(tmp, "daemon")
	if err := os.MkdirAll(daemonDir, 0o700); err != nil {
		t.Fatal(err)
	}
	coord := NewCoordinator(&config.ResolvedPaths{
		ConversationsDir:  filepath.Join(tmp, "conversations"),
		PresenceDir:       filepath.Join(tmp, "presence"),
		TakeoverEventsDir: filepath.Join(tmp, "takeover_events"),
	}, Callbacks{})

	writeDaemon := func(name string, payload map[string]any) (string, os.FileInfo) {
		p := filepath.Join(daemonDir, name)
		b, _ := json.Marshal(payload)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		return p, fi
	}

	// 1. Live matching PID -> must NOT remove
	p1, fi1 := writeDaemon("cli_live.json", map[string]any{"pid": 4001, "subclientType": "cli"})
	coord.pidMatchesCTimeFn = func(int, string) bool { return true }
	coord.cleanupStaleDaemonFile(&confirmEntry{PID: 4001, CreateTime: "win:1", DaemonFile: p1}, fi1)
	if _, err := os.Stat(p1); err != nil {
		t.Fatalf("expected live daemon file to remain, got err=%v", err)
	}

	// 2. Dead/reused PID (pidMatchesCreateTime=false), same file, matching pid & subclientType="cli" -> MUST remove
	p2, fi2 := writeDaemon("cli_dead.json", map[string]any{"pid": 4002, "subclientType": "cli"})
	coord.pidMatchesCTimeFn = func(int, string) bool { return false }
	coord.cleanupStaleDaemonFile(&confirmEntry{PID: 4002, CreateTime: "win:2", DaemonFile: p2}, fi2)
	if _, err := os.Stat(p2); !os.IsNotExist(err) {
		t.Fatalf("expected stale CLI daemon file to be removed, got err=%v", err)
	}

	// 3. JSON pid mismatch -> must NOT remove
	p3, fi3 := writeDaemon("cli_pid_mismatch.json", map[string]any{"pid": 9999, "subclientType": "cli"})
	coord.cleanupStaleDaemonFile(&confirmEntry{PID: 4003, CreateTime: "win:3", DaemonFile: p3}, fi3)
	if _, err := os.Stat(p3); err != nil {
		t.Fatalf("expected daemon file with mismatched pid to remain, got err=%v", err)
	}

	// 4. JSON subclientType != "cli" -> must NOT remove
	p4, fi4 := writeDaemon("cli_wrong_type.json", map[string]any{"pid": 4004, "subclientType": "hub"})
	coord.cleanupStaleDaemonFile(&confirmEntry{PID: 4004, CreateTime: "win:4", DaemonFile: p4}, fi4)
	if _, err := os.Stat(p4); err != nil {
		t.Fatalf("expected non-cli daemon file to remain, got err=%v", err)
	}

	// 5. File replaced between preFI and cleanup (os.SameFile fails even if content identical) -> must NOT remove
	p5, fi5 := writeDaemon("cli_swapped.json", map[string]any{"pid": 4005, "subclientType": "cli"})
	other := filepath.Join(daemonDir, "other.json")
	if err := os.WriteFile(other, []byte(`{"pid":4005,"subclientType":"cli"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Replace p5 atomically with other so file identity (inode / file index) changes.
	if err := os.Rename(other, p5); err != nil {
		t.Fatal(err)
	}
	curFI5, err := os.Lstat(p5)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(fi5, curFI5) {
		coord.cleanupStaleDaemonFile(&confirmEntry{PID: 4005, CreateTime: "win:5", DaemonFile: p5}, fi5)
		if _, err := os.Stat(p5); err != nil {
			t.Fatalf("expected swapped daemon file (SameFile=false) to remain, got err=%v", err)
		}
	}
}

func TestWriteAndRemoveTakeoverEventSymlinkProtection(t *testing.T) {
	tmp := t.TempDir()
	cid := "11111111-2222-3333-4444-555555555555"

	// 1. Non-directory blocking eventsDir path (or symlink when supported) refuses before MkdirAll
	blockingFile := filepath.Join(tmp, "events_file")
	if err := os.WriteFile(blockingFile, []byte("not-a-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	coordFile := NewCoordinator(&config.ResolvedPaths{
		ConversationsDir:  filepath.Join(tmp, "conversations"),
		PresenceDir:       filepath.Join(tmp, "presence"),
		TakeoverEventsDir: blockingFile,
	}, Callbacks{})
	if got := coordFile.writeTakeoverEvent(12345, cid, "win:1"); got != "" {
		t.Fatalf("expected empty event path when eventsDir is a file, got %q", got)
	}

	// 2. Symlink directory at eventsDir refuses immediately before MkdirAll
	realTargetDir := filepath.Join(tmp, "real_target")
	if err := os.MkdirAll(realTargetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	symEventsDir := filepath.Join(tmp, "sym_events")
	if err := os.Symlink(realTargetDir, symEventsDir); err == nil {
		coordSym := NewCoordinator(&config.ResolvedPaths{
			ConversationsDir:  filepath.Join(tmp, "conversations"),
			PresenceDir:       filepath.Join(tmp, "presence"),
			TakeoverEventsDir: symEventsDir,
		}, Callbacks{})
		if got := coordSym.writeTakeoverEvent(12345, cid, "win:1"); got != "" {
			t.Fatalf("expected symlink eventsDir to be refused, got %q", got)
		}
		if _, err := os.Stat(filepath.Join(realTargetDir, "12345.json")); !os.IsNotExist(err) {
			t.Fatalf("expected nothing written through symlink eventsDir, got err=%v", err)
		}
	}

	// 3. Valid eventsDir returns exact path and removeTakeoverEvent deletes it safely
	eventsDir := filepath.Join(tmp, "takeover_events")
	coordOK := NewCoordinator(&config.ResolvedPaths{
		ConversationsDir:  filepath.Join(tmp, "conversations"),
		PresenceDir:       filepath.Join(tmp, "presence"),
		TakeoverEventsDir: eventsDir,
	}, Callbacks{})
	evPath := coordOK.writeTakeoverEvent(23456, cid, "win:2")
	expectedPath := filepath.Join(eventsDir, "23456.json")
	if evPath != expectedPath {
		t.Fatalf("expected event path %q, got %q", expectedPath, evPath)
	}
	if _, err := os.Stat(evPath); err != nil {
		t.Fatalf("expected event file to exist, got %v", err)
	}
	// Empty eventPath must not delete anything
	coordOK.removeTakeoverEvent(23456, "")
	if _, err := os.Stat(evPath); err != nil {
		t.Fatalf("expected empty eventPath not to delete file, got %v", err)
	}
	coordOK.removeTakeoverEvent(23456, evPath)
	if _, err := os.Stat(evPath); !os.IsNotExist(err) {
		t.Fatalf("expected event file to be removed, got %v", err)
	}

	// 4. Symlink parent directory of eventsDir refuses before MkdirAll
	realParent := filepath.Join(tmp, "real_parent")
	if err := os.MkdirAll(realParent, 0o700); err != nil {
		t.Fatal(err)
	}
	symParent := filepath.Join(tmp, "sym_parent")
	if err := os.Symlink(realParent, symParent); err == nil {
		coordParentSym := NewCoordinator(&config.ResolvedPaths{
			ConversationsDir:  filepath.Join(tmp, "conversations"),
			PresenceDir:       filepath.Join(tmp, "presence"),
			TakeoverEventsDir: filepath.Join(symParent, "takeover_events"),
		}, Callbacks{})
		if got := coordParentSym.writeTakeoverEvent(34567, cid, "win:3"); got != "" {
			t.Fatalf("expected symlink parent of eventsDir to be refused, got %q", got)
		}
		if _, err := os.Stat(filepath.Join(realParent, "takeover_events")); !os.IsNotExist(err) {
			t.Fatalf("expected MkdirAll not to traverse symlink parent dir, got err=%v", err)
		}
	}

	// 5. No leftover .tmp files in eventsDir after writeTakeoverEvent
	coordOK.writeTakeoverEvent(45678, cid, "win:4")
	entries, err := os.ReadDir(eventsDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".tmp" {
			t.Fatalf("unexpected leftover temp file in eventsDir: %s", e.Name())
		}
	}
}

func TestInspectCLIMultiSessionIncludesTargetFields(t *testing.T) {
	tmp := t.TempDir()
	convsDir := filepath.Join(tmp, "conversations")
	presenceDir := filepath.Join(tmp, "presence")
	daemonDir := filepath.Join(tmp, "daemon")
	for _, d := range []string{convsDir, presenceDir, daemonDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rootCID := "11111111-2222-3333-4444-555555555555"
	otherCID := "22222222-2222-3333-4444-555555555555"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/exa.language_server_pb.LanguageServerService/GetAllCascadeTrajectories" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"trajectorySummaries": map[string]any{
					rootCID: map[string]any{
						"status":    "CASCADE_RUN_STATUS_IDLE",
						"stepCount": 17,
						"trajectoryMetadata": map[string]any{
							"rootConversationId": rootCID,
						},
					},
					otherCID: map[string]any{
						"status":    "CASCADE_RUN_STATUS_IDLE",
						"stepCount": 4,
						"trajectoryMetadata": map[string]any{
							"rootConversationId": otherCID,
						},
					},
				},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	ppid := os.Getppid()
	if ppid <= 0 || ppid == os.Getpid() {
		t.Skip("no distinct parent PID available")
	}
	daemonPPID, _ := json.Marshal(map[string]any{
		"pid":           ppid,
		"httpPort":      port,
		"csrfToken":     "mock-csrf",
		"subclientType": "cli",
		"lsVersion":     "2.44.0",
	})
	if err := os.WriteFile(filepath.Join(daemonDir, "cli_multi.json"), daemonPPID, 0o600); err != nil {
		t.Fatal(err)
	}

	coord := NewCoordinator(&config.ResolvedPaths{
		ConversationsDir:  convsDir,
		PresenceDir:       presenceDir,
		TakeoverEventsDir: filepath.Join(tmp, "takeover_events"),
	}, Callbacks{
		GetHubPID: func() int { return ppid + 1000 },
	})
	coord.isPresenceLockedFn = func(string) bool { return true }
	coord.findLockOwnersFn = func(string, []int) (bool, []int) { return true, []int{ppid} }
	coord.procIdentityFn = func(pid int) *procutil.ProcessIdentity {
		return &procutil.ProcessIdentity{
			PID:        pid,
			ExeName:    "agy.exe",
			Cmdline:    "agy.exe --project demo",
			CreateTime: "win:999999",
		}
	}

	code, body := coord.Inspect(context.Background(), rootCID)
	if code != 200 || body["owner_kind"] != "cli_multi_session" || body["can_takeover"] != false {
		t.Fatalf("expected 200 cli_multi_session blocked, got %d %v", code, body)
	}
	targetCLI, ok := body["target_cli"].(map[string]any)
	if !ok {
		t.Fatalf("expected target_cli map, got %T (%v)", body["target_cli"], body)
	}
	if targetCLI["target_status"] != "CASCADE_RUN_STATUS_IDLE" {
		t.Fatalf("expected target_status=CASCADE_RUN_STATUS_IDLE, got %v", targetCLI["target_status"])
	}
	stepsPtr, ok := targetCLI["target_step_count"].(*int)
	if !ok || stepsPtr == nil || *stepsPtr != 17 {
		t.Fatalf("expected target_step_count=17, got %v", targetCLI["target_step_count"])
	}
	if targetCLI["is_idle"] != true {
		t.Fatalf("expected is_idle=true, got %v", targetCLI["is_idle"])
	}
	if targetCLI["total_sessions"] != 2 {
		t.Fatalf("expected total_sessions=2, got %v", targetCLI["total_sessions"])
	}
}

func TestExecuteRefreshFailedPopulatesHubBusyFromSnapshot(t *testing.T) {
	tmp := t.TempDir()
	cid := "11111111-2222-3333-4444-555555555555"
	paths := &config.ResolvedPaths{
		ConversationsDir:  filepath.Join(tmp, "conversations"),
		PresenceDir:       filepath.Join(tmp, "presence"),
		TakeoverEventsDir: filepath.Join(tmp, "takeover_events"),
	}
	_ = os.MkdirAll(paths.ConversationsDir, 0o700)
	_ = os.MkdirAll(paths.PresenceDir, 0o700)

	var restartCalled atomic.Int32
	coord := NewCoordinator(paths, Callbacks{
		GetHubPID:   func() int { return 100 },
		HubState:    func() string { return "running" },
		IsCIDLoaded: func(string) bool { return true },
		RefreshAndInspect: func(context.Context) map[string]any {
			return map[string]any{"ok": false, "reason": "inspect_failed"}
		},
		SyncStatusSnapshot: func(string) syncer.SyncStatusResponse {
			return syncer.SyncStatusResponse{HubBusyCount: 2}
		},
		RequestHubRestart: func() (bool, string, float64) {
			restartCalled.Add(1)
			return true, "", 0
		},
	})

	tok := "tk_refresh_fail_busy"
	coord.tokenMu.Lock()
	coord.tokens[tok] = &confirmEntry{
		CID:        cid,
		PID:        200,
		CreateTime: "win:1",
		Status:     "CASCADE_RUN_STATUS_IDLE",
		CreatedAt:  time.Now(),
		ExpiresAt:  time.Now().Add(ConfirmTokenTTL),
	}
	coord.tokenMu.Unlock()

	code, body := coord.Execute(context.Background(), cid, tok, false, false)
	if code != 409 || body["reason"] != "hub_busy" || body["hub_busy_count"] != 2 {
		t.Fatalf("expected 409 hub_busy with hub_busy_count=2 from SyncStatusSnapshot fallback, got %d %v", code, body)
	}
	if restartCalled.Load() != 0 {
		t.Fatalf("expected RequestHubRestart not to be called when hub_busy_count=2")
	}
}

func TestHooksInvokedForPresenceLockAndFindOwners(t *testing.T) {
	tmp := t.TempDir()
	cid := "11111111-2222-3333-4444-555555555555"
	paths := &config.ResolvedPaths{
		ConversationsDir:  filepath.Join(tmp, "conversations"),
		PresenceDir:       filepath.Join(tmp, "presence"),
		TakeoverEventsDir: filepath.Join(tmp, "takeover_events"),
	}
	_ = os.MkdirAll(paths.ConversationsDir, 0o700)
	_ = os.MkdirAll(paths.PresenceDir, 0o700)

	var presenceCalls atomic.Int32
	coord := NewCoordinator(paths, Callbacks{
		GetHubPID: func() int { return 100 },
	})
	coord.isPresenceLockedFn = func(string) bool {
		presenceCalls.Add(1)
		return false
	}

	// Non-blocking L1LockSnapshot with uncached currentCID must call c.isPresenceLocked.
	coord.L1LockSnapshot(nil, cid, true)
	if presenceCalls.Load() == 0 {
		t.Fatal("expected L1LockSnapshot non-blocking path to call c.isPresenceLocked")
	}
}

func TestExecuteInvalidatesL1BeforeRefreshAndPopulates503Details(t *testing.T) {
	tmp := t.TempDir()
	cid := "11111111-2222-3333-4444-555555555555"
	paths := &config.ResolvedPaths{
		ConversationsDir:  filepath.Join(tmp, "conversations"),
		PresenceDir:       filepath.Join(tmp, "presence"),
		TakeoverEventsDir: filepath.Join(tmp, "takeover_events"),
	}
	_ = os.MkdirAll(paths.ConversationsDir, 0o700)
	_ = os.MkdirAll(paths.PresenceDir, 0o700)

	var genDuringRefresh uint64
	var coord *Coordinator
	coord = NewCoordinator(paths, Callbacks{
		GetHubPID: func() int { return 100 },
		HubState:  func() string { return "running" },
		RefreshAndInspect: func(context.Context) map[string]any {
			coord.l1Mu.Lock()
			genDuringRefresh = coord.l1Gen
			// Simulate fresh background scan populating cache during RefreshAndInspect
			coord.l1TS = time.Now()
			coord.l1CIDs = []string{}
			coord.l1Mu.Unlock()
			return map[string]any{"ok": true, "synced": 1, "stale_count": 0, "hub_busy_count": 0}
		},
	})
	coord.isPresenceLockedFn = func(string) bool { return false }

	// Seed stale L1 cache showing cid locked before Execute.
	coord.l1Mu.Lock()
	initialGen := coord.l1Gen
	coord.l1TS = time.Now()
	coord.l1CIDs = []string{cid}
	coord.l1Mu.Unlock()

	tok := "tk_l1_timing"
	coord.tokenMu.Lock()
	coord.tokens[tok] = &confirmEntry{
		CID:        cid,
		PID:        200,
		CreateTime: "win:1",
		Status:     "CASCADE_RUN_STATUS_IDLE",
		CreatedAt:  time.Now(),
		ExpiresAt:  time.Now().Add(ConfirmTokenTTL),
	}
	coord.tokenMu.Unlock()

	code, body := coord.Execute(context.Background(), cid, tok, false, false)
	if code != 200 || body["action"] != "taken_over_without_restart" {
		t.Fatalf("expected 200 taken_over_without_restart, got %d %v", code, body)
	}
	if genDuringRefresh <= initialGen {
		t.Fatalf("expected L1 cache to be invalidated BEFORE RefreshAndInspect (initial=%d, duringRefresh=%d)", initialGen, genDuringRefresh)
	}
	coord.l1Mu.Lock()
	genAfter := coord.l1Gen
	tsAfter := coord.l1TS
	coord.l1Mu.Unlock()
	if genAfter != genDuringRefresh || tsAfter.IsZero() {
		t.Fatalf("expected fresh L1 cache populated during RefreshAndInspect NOT to be wiped on Execute return (genDuring=%d genAfter=%d tsZero=%v)", genDuringRefresh, genAfter, tsAfter.IsZero())
	}

	// Verify 503 hub_restart_unavailable carries a user-facing detail string.
	coord2 := NewCoordinator(paths, Callbacks{
		GetHubPID: func() int { return 100 },
		HubState:  func() string { return "running" },
		RefreshAndInspect: func(context.Context) map[string]any {
			return map[string]any{"ok": true, "synced": 0, "stale_count": 1, "hub_busy_count": 0}
		},
		RequestHubRestart: func() (bool, string, float64) {
			return false, "hub_restart_unavailable", 0
		},
	})
	coord2.isPresenceLockedFn = func(string) bool { return false }
	coord2.tokenMu.Lock()
	coord2.tokens["tk_503"] = &confirmEntry{
		CID: cid, PID: 200, CreateTime: "win:1", Status: "CASCADE_RUN_STATUS_IDLE",
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(ConfirmTokenTTL),
	}
	coord2.tokenMu.Unlock()
	code503, body503 := coord2.Execute(context.Background(), cid, "tk_503", false, true)
	if code503 != 503 || body503["detail"] == nil || body503["detail"] == "" {
		t.Fatalf("expected 503 with non-empty detail, got %d %v", code503, body503)
	}

	// Verify 202 restarting_hub includes stale_count and scanLockedCIDs skips unlocked CIDs lazily.
	coord3 := NewCoordinator(paths, Callbacks{
		GetHubPID: func() int { return 100 },
		HubState:  func() string { return "running" },
		RefreshAndInspect: func(context.Context) map[string]any {
			return map[string]any{"ok": true, "synced": 0, "stale_count": 3, "hub_busy_count": 0}
		},
		RequestHubRestart: func() (bool, string, float64) {
			return true, "", 0
		},
	})
	coord3.isPresenceLockedFn = func(string) bool { return false }
	if locked := coord3.scanLockedCIDs([]string{cid}); len(locked) != 0 {
		t.Fatalf("expected 0 locked CIDs, got %v", locked)
	}
	coord3.tokenMu.Lock()
	coord3.tokens["tk_202"] = &confirmEntry{
		CID: cid, PID: 200, CreateTime: "win:1", Status: "CASCADE_RUN_STATUS_IDLE",
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(ConfirmTokenTTL),
	}
	coord3.tokenMu.Unlock()
	code202, body202 := coord3.Execute(context.Background(), cid, "tk_202", false, true)
	if code202 != 202 || body202["stale_count"] != 3 {
		t.Fatalf("expected 202 with stale_count=3, got %d %v", code202, body202)
	}
}

func TestTakeoverAuditRegressions(t *testing.T) {
	// 1. cmdlineHasSubcommand fails closed on unknown flags before `server`, while keeping knownValueFlags & positional subcommands accurate.
	cases := []struct {
		cmd  string
		want bool
	}{
		{`agy --workspace-id foo server`, true},
		{`agy --new-bool-flag server`, true},
		{`agy --project server`, false},
		{`agy chat server`, false},
	}
	for _, tc := range cases {
		if got := cmdlineHasSubcommand(tc.cmd, "server"); got != tc.want {
			t.Fatalf("cmdlineHasSubcommand(%q, server) = %v, want %v", tc.cmd, got, tc.want)
		}
	}

	// 2. finalVerifyAndQuiesce detects proto3-omitted 0 -> 1 step drift during post-cancel quiet window.
	cid := "11111111-2222-3333-4444-555555555555"
	var rpcCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/exa.language_server_pb.LanguageServerService/GetAllCascadeTrajectories":
			n := rpcCalls.Add(1)
			switch n {
			case 1:
				_, _ = w.Write([]byte(`{"trajectorySummaries":{"` + cid + `":{"status":"CASCADE_RUN_STATUS_RUNNING"}}}`))
			case 2:
				// Idle reached with proto3-omitted stepCount (0).
				_, _ = w.Write([]byte(`{"trajectorySummaries":{"` + cid + `":{"status":"CASCADE_RUN_STATUS_IDLE"}}}`))
			default:
				// Quiet window sees stepCount jump from omitted 0 to 1 -> must fail closed as state_drifted.
				_, _ = w.Write([]byte(`{"trajectorySummaries":{"` + cid + `":{"status":"CASCADE_RUN_STATUS_IDLE","stepCount":1}}}`))
			}
		case "/exa.language_server_pb.LanguageServerService/CancelCascadeInvocation":
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	tmp := t.TempDir()
	paths := &config.ResolvedPaths{
		ConversationsDir:  filepath.Join(tmp, "conversations"),
		PresenceDir:       filepath.Join(tmp, "presence"),
		TakeoverEventsDir: filepath.Join(tmp, "takeover_events"),
	}
	coord := NewCoordinator(paths, Callbacks{})
	entry := &confirmEntry{
		CID:        cid,
		PID:        1234,
		HTTPPort:   port,
		CSRFToken:  "tok",
		Status:     "CASCADE_RUN_STATUS_RUNNING",
		StepCount:  nil,
		CreateTime: "win:1",
	}
	ok, reason, _ := coord.finalVerifyAndQuiesce(context.Background(), entry, true)
	if ok || reason != "state_drifted" {
		t.Fatalf("expected state_drifted on proto3 0->1 quiet drift, got ok=%v reason=%q", ok, reason)
	}

	// 3. pruneL1CurCacheLocked preserves fresh entries instead of wiping the whole map.
	now := time.Now()
	coord.l1Mu.Lock()
	for i := 0; i < 270; i++ {
		id := fmt.Sprintf("00000000-0000-0000-0000-%012d", i)
		ts := now.Add(-10 * time.Second)
		if i >= 260 {
			ts = now
		}
		coord.l1CurCache[id] = l1CurEntry{ts: ts, locked: true}
	}
	coord.pruneL1CurCacheLocked(now, 256)
	keptFresh := coord.l1CurCache["00000000-0000-0000-0000-000000000269"]
	sizeAfter := len(coord.l1CurCache)
	coord.l1Mu.Unlock()
	if !keptFresh.locked || sizeAfter > 256 {
		t.Fatalf("expected fresh entry kept and size<=256, got kept=%+v size=%d", keptFresh, sizeAfter)
	}

	// 4. Execute guarantees a fallback detail string on error/abort without explicit extra["detail"].
	coord.isPresenceLockedFn = func(string) bool { return true }
	coord.findLockOwnersFn = func(string, []int) (bool, []int) { return true, []int{200} }
	coord.pidMatchesCTimeFn = func(int, string) bool { return true }
	coord.terminatePIDFn = func(int, string, func() (bool, string, map[string]any)) (bool, string, map[string]any) {
		return false, "terminate_failed", nil
	}
	coord.tokenMu.Lock()
	coord.tokens["tk_detail"] = &confirmEntry{
		CID: cid, PID: 200, CreateTime: "win:1", Status: "CASCADE_RUN_STATUS_IDLE",
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(ConfirmTokenTTL),
	}
	coord.tokenMu.Unlock()
	code, body := coord.Execute(context.Background(), cid, "tk_detail", false, false)
	if code != 503 || body["detail"] == nil || body["detail"] == "" {
		t.Fatalf("expected 503 with fallback detail, got %d %v", code, body)
	}
}

func TestL1BackgroundRefreshProcessesAllSlicesBeyondMaxScan(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	coord := NewCoordinator(paths, Callbacks{})

	// Pre-populate l1Pending with > MaxL1LockScan (120) CIDs and trigger a background refresh
	// so the worker dequeues a >120 pending batch and must process all slices without starving tailCID.
	total := MaxL1LockScan + 15
	pending := make([]string, total)
	for i := 0; i < total; i++ {
		pending[i] = fmt.Sprintf("00000000-0000-0000-0000-%012d", i+1)
	}
	tailCID := pending[total-1]
	keptLockedCID := "00000000-0000-0000-0000-888888888888"
	seedTS := time.Now().Add(-10 * time.Second)

	coord.l1Mu.Lock()
	coord.l1CIDs = []string{keptLockedCID}
	coord.l1CurCache[tailCID] = l1CurEntry{ts: seedTS, locked: true}
	coord.l1Pending = pending
	coord.l1Mu.Unlock()

	coord.TriggerL1BackgroundRefresh([]string{"00000000-0000-0000-0000-999999999999"})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		coord.l1Mu.Lock()
		busy := coord.l1Refreshing
		coord.l1Mu.Unlock()
		if !busy {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	coord.l1Mu.Lock()
	entry, ok := coord.l1CurCache[tailCID]
	cidsSnap := append([]string(nil), coord.l1CIDs...)
	coord.l1Mu.Unlock()
	if !ok || !entry.ts.After(seedTS) || entry.locked {
		t.Fatalf("expected tail CID beyond MaxL1LockScan to be scanned in follow-up slice: ok=%v entry=%+v", ok, entry)
	}
	foundKept := false
	for _, id := range cidsSnap {
		if id == keptLockedCID {
			foundKept = true
			break
		}
	}
	if !foundKept {
		t.Fatalf("final slice must not wipe locked CIDs from earlier/unrelated slices, got l1CIDs=%v", cidsSnap)
	}
}

func TestInspectAllowsUnlockedHistoricalProjectTrajectoriesAndBlocksActiveMultiSession(t *testing.T) {
	tmp := t.TempDir()
	daemonDir := filepath.Join(tmp, "daemon")
	presenceDir := filepath.Join(tmp, "presence")
	convsDir := filepath.Join(tmp, "conversations")
	for _, d := range []string{daemonDir, presenceDir, convsDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	rootCID := "11111111-2222-3333-4444-555555555555"
	histCID1 := "aaaaaaaa-2222-3333-4444-555555555555"
	histCID2 := "bbbbbbbb-2222-3333-4444-555555555555"
	if err := os.WriteFile(filepath.Join(presenceDir, rootCID+".lock"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	hist2Status := "CASCADE_RUN_STATUS_IDLE"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/exa.language_server_pb.LanguageServerService/GetAllCascadeTrajectories" {
			mu.Lock()
			st2 := hist2Status
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"trajectorySummaries": map[string]any{
					rootCID:  map[string]any{"status": "CASCADE_RUN_STATUS_IDLE", "stepCount": 12},
					histCID1: map[string]any{"status": "CASCADE_RUN_STATUS_IDLE", "stepCount": 5},
					histCID2: map[string]any{"status": st2, "stepCount": 9},
				},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	ppid := os.Getppid()
	if ppid <= 0 || ppid == os.Getpid() {
		t.Skip("no distinct parent PID available")
	}
	daemonJSON, _ := json.Marshal(map[string]any{
		"pid":           ppid,
		"httpPort":      port,
		"csrfToken":     "mock-csrf",
		"subclientType": "cli",
		"lsVersion":     "1.6.4",
	})
	if err := os.WriteFile(filepath.Join(daemonDir, fmt.Sprintf("cli_%d.json", port)), daemonJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	rootLockPath := filepath.Join(presenceDir, rootCID+".lock")
	hist1LockPath := filepath.Join(presenceDir, histCID1+".lock")
	lockedSet := map[string]bool{rootLockPath: true}
	lockOwnerSupported := true

	coord := NewCoordinator(&config.ResolvedPaths{
		ConversationsDir:  convsDir,
		PresenceDir:       presenceDir,
		TakeoverEventsDir: filepath.Join(tmp, "takeover_events"),
	}, Callbacks{
		GetHubPID: func() int { return ppid + 1000 },
	})
	coord.isPresenceLockedFn = func(lp string) bool { return lockedSet[lp] }
	coord.findLockOwnersFn = func(lp string, _ []int) (bool, []int) {
		if !lockOwnerSupported && lp != rootLockPath {
			return false, nil
		}
		if lockedSet[lp] {
			return true, []int{ppid}
		}
		return true, nil
	}
	coord.procIdentityFn = func(pid int) *procutil.ProcessIdentity {
		return &procutil.ProcessIdentity{
			PID:        pid,
			ExeName:    "agy.exe",
			Cmdline:    "agy.exe --project demo",
			CreateTime: "win:999999",
		}
	}

	// 1. Unlocked historical IDLE project trajectories must NOT block single-session CLI takeover.
	code, body := coord.Inspect(context.Background(), rootCID)
	if code != 200 || body["can_takeover"] != true || body["owner_kind"] != "cli_standalone" {
		t.Fatalf("expected unlocked historical trajectories to allow takeover, got %d %v", code, body)
	}

	// 2. If another unrelated trajectory is actively RUNNING, Inspect must block as cli_multi_session.
	mu.Lock()
	hist2Status = "CASCADE_RUN_STATUS_RUNNING"
	mu.Unlock()
	code, body = coord.Inspect(context.Background(), rootCID)
	if code != 200 || body["can_takeover"] != false || body["owner_kind"] != "cli_multi_session" {
		t.Fatalf("expected running unrelated trajectory to block takeover, got %d %v", code, body)
	}

	// 3. If all unrelated trajectories are IDLE but targetPID holds a presence lock on histCID1, Inspect must block.
	mu.Lock()
	hist2Status = "CASCADE_RUN_STATUS_IDLE"
	mu.Unlock()
	lockedSet[hist1LockPath] = true
	code, body = coord.Inspect(context.Background(), rootCID)
	if code != 200 || body["can_takeover"] != false || body["owner_kind"] != "cli_multi_session" {
		t.Fatalf("expected targetPID-locked unrelated IDLE trajectory to block takeover, got %d %v", code, body)
	}

	// 4. If histCID1 is locked and OS lock ownership query is unsupported, Fail-Closed must block.
	lockOwnerSupported = false
	code, body = coord.Inspect(context.Background(), rootCID)
	if code != 200 || body["can_takeover"] != false || body["owner_kind"] != "cli_multi_session" {
		t.Fatalf("expected unverifiable unrelated lock ownership to fail closed, got %d %v", code, body)
	}
}

func TestIsBenignExtraOwnerTrustedWindowsSystemScanner(t *testing.T) {
	progData := os.Getenv("ProgramData")
	if progData == "" {
		t.Setenv("ProgramData", `C:\ProgramData`)
		progData = `C:\ProgramData`
	}
	defender := &procutil.ProcessIdentity{
		PID:     999,
		ExeName: "MsMpEng.exe",
		ExePath: progData + `\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe`,
		Cmdline: "",
	}
	if !isBenignExtraOwner(defender, nil) {
		t.Fatalf("expected trusted Windows Defender path with empty PPL cmdline to be treated as benign")
	}
	untrusted := &procutil.ProcessIdentity{
		PID:     1000,
		ExeName: "MsMpEng.exe",
		ExePath: `D:\Temp\Fake\MsMpEng.exe`,
		Cmdline: "",
	}
	if isBenignExtraOwner(untrusted, nil) {
		t.Fatalf("untrusted path must fail closed when cmdline is empty")
	}
	userWritableProgData := &procutil.ProcessIdentity{
		PID:     1002,
		ExeName: "MsMpEng.exe",
		ExePath: progData + `\UserWritable\MsMpEng.exe`,
		Cmdline: "",
	}
	if isBenignExtraOwner(userWritableProgData, nil) {
		t.Fatalf("generic ProgramData subdir must NOT be trusted for MsMpEng.exe")
	}
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		t.Setenv("SystemRoot", `C:\Windows`)
		sysRoot = `C:\Windows`
	}
	winTemp := &procutil.ProcessIdentity{
		PID:     1003,
		ExeName: "SearchIndexer.exe",
		ExePath: sysRoot + `\Temp\SearchIndexer.exe`,
		Cmdline: "",
	}
	if isBenignExtraOwner(winTemp, nil) {
		t.Fatalf("Windows\\Temp must NOT be trusted for SearchIndexer.exe")
	}
	sys32Indexer := &procutil.ProcessIdentity{
		PID:     1004,
		ExeName: "SearchIndexer.exe",
		ExePath: sysRoot + `\System32\SearchIndexer.exe`,
		Cmdline: "",
	}
	if !isBenignExtraOwner(sys32Indexer, nil) {
		t.Fatalf("System32\\SearchIndexer.exe should be trusted when cmdline is empty")
	}
	// Traversal attempt must be rejected even under a trusted prefix.
	traversal := &procutil.ProcessIdentity{
		PID:     1005,
		ExeName: "MsMpEng.exe",
		ExePath: progData + `\Microsoft\Windows Defender\Platform\..\..\UserWritable\MsMpEng.exe`,
		Cmdline: "",
	}
	if isBenignExtraOwner(traversal, nil) {
		t.Fatalf("path traversal under Defender dir must fail closed")
	}
	// Basename mismatch inside trusted directory must be rejected.
	wrongBase := &procutil.ProcessIdentity{
		PID:     1006,
		ExeName: "SearchIndexer.exe",
		ExePath: sysRoot + `\System32\cmd.exe`,
		Cmdline: "",
	}
	if isBenignExtraOwner(wrongBase, nil) {
		t.Fatalf("mismatched basename in System32 must fail closed")
	}
	// Trailing backslashes in env vars + remaining trusted scanner branches.
	t.Setenv("ProgramData", `C:\ProgramData\`)
	t.Setenv("ProgramFiles", `C:\Program Files\`)
	t.Setenv("WINDIR", `C:\Windows\`)
	for _, tc := range []struct {
		name string
		path string
	}{
		{"MpDefenderCoreService.exe", `C:\Program Files\Windows Defender\MpDefenderCoreService.exe`},
		{"SearchProtocolHost.exe", `C:\Windows\System32\SearchProtocolHost.exe`},
		{"SearchFilterHost.exe", `C:\Windows\System32\SearchFilterHost.exe`},
	} {
		ident := &procutil.ProcessIdentity{PID: 1010, ExeName: tc.name, ExePath: tc.path, Cmdline: ""}
		if !isBenignExtraOwner(ident, nil) {
			t.Fatalf("expected trusted scanner %s at %s to be allowed with trailing-slash env vars", tc.name, tc.path)
		}
	}
	agyEmpty := &procutil.ProcessIdentity{
		PID:     1001,
		ExeName: "agy.exe",
		ExePath: progData + `\agy.exe`,
		Cmdline: "",
	}
	if isBenignExtraOwner(agyEmpty, nil) {
		t.Fatalf("agy.exe must never be treated as benign extra owner")
	}
	thirdPartyIDE := &procutil.ProcessIdentity{
		PID:     1002,
		ExeName: "custom-ide.exe",
		ExePath: `C:\Apps\custom-ide.exe`,
		Cmdline: `"C:\Apps\custom-ide.exe" --open-folder C:\repo`,
	}
	if isBenignExtraOwner(thirdPartyIDE, nil) {
		t.Fatalf("unknown third-party IDE must fail closed")
	}
}

func TestClassifyProcessBloodlineSpaceInPathArgs(t *testing.T) {
	ident := &procutil.ProcessIdentity{
		PID:        5555,
		ExeName:    "agy",
		Cmdline:    "/Users/John Doe/.local/bin/agy server --port 1234",
		Args:       []string{"/Users/John Doe/.local/bin/agy", "server", "--port", "1234"},
		CreateTime: "linux:123",
	}
	dinfo := &daemonFileInfo{PID: 5555, SubclientType: "cli"}
	kind, _ := ClassifyProcessBloodline(ident, dinfo, 100, 1, nil)
	if kind != "cli_shared_server" {
		t.Fatalf("expected cli_shared_server when Args contains server subcommand with spaces in argv[0], got %q", kind)
	}
}

func TestInspectFailClosedWhenOSLockUnsupported(t *testing.T) {
	tmp := t.TempDir()
	paths := &config.ResolvedPaths{
		ConversationsDir:  filepath.Join(tmp, "conversations"),
		PresenceDir:       filepath.Join(tmp, "presence"),
		TakeoverEventsDir: filepath.Join(tmp, "events"),
	}
	_ = os.MkdirAll(paths.ConversationsDir, 0o700)
	_ = os.MkdirAll(paths.PresenceDir, 0o700)
	cid := "11111111-2222-3333-4444-555555555555"
	_ = os.WriteFile(filepath.Join(paths.PresenceDir, cid+".lock"), []byte("1"), 0o600)

	coord := NewCoordinator(paths, Callbacks{GetHubPID: func() int { return 99999 }})
	coord.isPresenceLockedFn = func(string) bool { return true }
	coord.findLockOwnersFn = func(string, []int) (bool, []int) { return false, nil }

	code, body := coord.Inspect(context.Background(), cid)
	if code != 200 {
		t.Fatalf("expected 200, got %d (%+v)", code, body)
	}
	if can, _ := body["can_takeover"].(bool); can {
		t.Fatalf("expected can_takeover=false when OS lock inspection is unsupported, got %+v", body)
	}
	if kind, _ := body["owner_kind"].(string); kind != "os_lock_unsupported" {
		t.Fatalf("expected owner_kind=os_lock_unsupported, got %q", kind)
	}
}

func TestExecutePreKillFailClosedWhenOSLockUnsupported(t *testing.T) {
	tmp := t.TempDir()
	paths := &config.ResolvedPaths{
		ConversationsDir:  filepath.Join(tmp, "conversations"),
		PresenceDir:       filepath.Join(tmp, "presence"),
		TakeoverEventsDir: filepath.Join(tmp, "events"),
	}
	_ = os.MkdirAll(paths.ConversationsDir, 0o700)
	_ = os.MkdirAll(paths.PresenceDir, 0o700)
	cid := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	_ = os.WriteFile(filepath.Join(paths.PresenceDir, cid+".lock"), []byte("1"), 0o600)

	coord := NewCoordinator(paths, Callbacks{
		GetHubPID: func() int { return 99999 },
		HubState:  func() string { return "running" },
	})
	coord.isPresenceLockedFn = func(string) bool { return true }
	coord.findLockOwnersFn = func(string, []int) (bool, []int) { return false, nil }
	coord.pidMatchesCTimeFn = func(int, string) bool { return true }
	killed := false
	coord.terminatePIDFn = func(pid int, ctime string, preKill func() (bool, string, map[string]any)) (bool, string, map[string]any) {
		ok, reason, extra := preKill()
		if !ok {
			return false, reason, extra
		}
		killed = true
		return true, "", nil
	}

	tok := "test-token-fail-closed"
	coord.tokenMu.Lock()
	coord.tokens[tok] = &confirmEntry{
		CID:        cid,
		PID:        12345,
		CreateTime: "linux:12345",
		ExpiresAt:  time.Now().Add(20 * time.Second),
	}
	coord.tokenMu.Unlock()

	code, body := coord.Execute(context.Background(), cid, tok, false, false)
	if killed {
		t.Fatal("process must NOT be terminated when OS lock inspection is unsupported in preKill")
	}
	if code != 409 {
		t.Fatalf("expected 409 state_drifted, got %d (%+v)", code, body)
	}
	if reason, _ := body["reason"].(string); reason != "state_drifted" {
		t.Fatalf("expected reason=state_drifted, got %q", reason)
	}
}

func TestDesktopNotifyConcurrentSafety(t *testing.T) {
	tmp := t.TempDir()
	coord := NewCoordinator(&config.ResolvedPaths{
		ConversationsDir:  filepath.Join(tmp, "conversations"),
		PresenceDir:       filepath.Join(tmp, "presence"),
		TakeoverEventsDir: filepath.Join(tmp, "events"),
	}, Callbacks{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			coord.SetDesktopNotify(i%2 == 0)
		}
	}()
	for i := 0; i < 100; i++ {
		_ = coord.desktopNotify.Load()
	}
	<-done
}
