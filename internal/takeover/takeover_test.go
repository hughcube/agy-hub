package takeover

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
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
