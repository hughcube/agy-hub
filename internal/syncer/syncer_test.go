package syncer

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/hughcube/agy-hub/internal/config"
)

type stubAuth struct{ sess string }

func (a *stubAuth) GetSession() string                  { return a.sess }
func (a *stubAuth) EnsureSessionToken(bool) string      { return a.sess }

func TestSummarySyncPrewarmsAndDetectsStale(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "conversation_summaries.db")
	convsDir := filepath.Join(tmp, "conversations")
	_ = os.MkdirAll(convsDir, 0o700)

	// Create summary DB
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE conversation_summaries (conversation_id TEXT, project_id TEXT, last_modified_time TEXT, step_count INTEGER)`)
	if err != nil {
		t.Fatal(err)
	}
	cid1 := "11111111-2222-3333-4444-555555555555"
	nowISO := time.Now().UTC().Format(time.RFC3339)
	_, err = db.Exec(`INSERT INTO conversation_summaries VALUES (?, ?, ?, ?)`, cid1, "proj-alpha", nowISO, 5)
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	// Create conversation DB with 5 steps
	cdb, err := sql.Open("sqlite", filepath.Join(convsDir, cid1+".db"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cdb.Exec(`CREATE TABLE steps (id INTEGER PRIMARY KEY); INSERT INTO steps VALUES (1),(2),(3),(4),(5);`)
	_ = cdb.Close()

	loadedRPC := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exa.language_server_pb.LanguageServerService/GetAllCascadeTrajectories":
			if !loadedRPC {
				_ = json.NewEncoder(w).Encode(map[string]any{"trajectorySummaries": map[string]any{}})
				return
			}
			// Report hub has 2 steps while disk has 5 -> stale diff = 3!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"trajectorySummaries": map[string]any{
					cid1: map[string]any{
						"status":    "CASCADE_RUN_STATUS_IDLE",
						"stepCount": "2",
					},
				},
			})
		case "/exa.language_server_pb.LanguageServerService/GetCascadeTrajectory":
			loadedRPC = true
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	cfg := config.Default()
	cfg.HubHost = "127.0.0.1"
	cfg.HubPort = port
	paths := &config.ResolvedPaths{
		SummaryDBFile:    dbPath,
		ConversationsDir: convsDir,
	}

	sup := NewSupervisor(cfg, paths, &stubAuth{sess: "sess-abc"}, nil, nil)
	n := sup.SyncOnce(context.Background(), true)
	if n != 1 || !loadedRPC {
		t.Fatalf("expected 1 session pre-warmed, got %d (loadedRPC=%v)", n, loadedRPC)
	}

	// Verify Proto3 zero-step handling
	if sc := ParseSummaryStepCount(map[string]any{}); sc == nil || *sc != 0 {
		t.Fatalf("expected omitted Proto3 stepCount to parse as 0, got %v", sc)
	}
}
