package takeover

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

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
