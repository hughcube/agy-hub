package takeover

import (
	"context"
	"encoding/json"
	"errors"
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
	if !isBenignExtraOwner(&procutil.ProcessIdentity{PID: 13, ExeName: "msmpeng.exe", Cmdline: `"C:\ProgramData\Defender\MsMpEng.exe"`}, nil) {
		t.Fatal("verified antivirus scanner handle should be tolerated")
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
