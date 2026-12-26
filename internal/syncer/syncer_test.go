package syncer

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

func TestSQLiteURIBusyTimeoutPragma(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "test.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE t (x INTEGER); INSERT INTO t VALUES (1);`); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	_ = db.Close()

	for _, imm := range []bool{false, true} {
		uri := sqliteURI(dbPath, imm)
		if !strings.Contains(uri, "_pragma=busy_timeout(1000)") {
			t.Fatalf("expected _pragma=busy_timeout(1000) in uri %q", uri)
		}
		ro, err := sql.Open("sqlite", uri)
		if err != nil {
			t.Fatalf("open uri %q failed: %v", uri, err)
		}
		var timeoutMS int
		if err := ro.QueryRow("PRAGMA busy_timeout").Scan(&timeoutMS); err != nil {
			_ = ro.Close()
			t.Fatalf("PRAGMA busy_timeout failed (immutable=%v): %v", imm, err)
		}
		_ = ro.Close()
		if timeoutMS != 1000 {
			t.Fatalf("expected PRAGMA busy_timeout=1000 (immutable=%v), got %d", imm, timeoutMS)
		}
	}
}

func TestParseStepCountAnyAndQueryCandidatesMixedStepCounts(t *testing.T) {
	if got := parseStepCountAny(nil); got != nil {
		t.Fatalf("nil should return nil, got %v", *got)
	}
	if got := parseStepCountAny(true); got != nil {
		t.Fatalf("bool should return nil, got %v", *got)
	}
	if got := parseStepCountAny(""); got != nil {
		t.Fatalf("empty string should return nil, got %v", *got)
	}
	if got := parseStepCountAny("   "); got != nil {
		t.Fatalf("whitespace string should return nil, got %v", *got)
	}
	if got := parseStepCountAny([]byte("")); got != nil {
		t.Fatalf("empty bytes should return nil, got %v", *got)
	}
	if got := parseStepCountAny(float64(12.5)); got != nil {
		t.Fatalf("non-integer float64 should return nil, got %v", *got)
	}
	if got := parseStepCountAny(math.NaN()); got != nil {
		t.Fatalf("NaN should return nil, got %v", *got)
	}
	if got := parseStepCountAny(-1); got != nil {
		t.Fatalf("negative int should return nil, got %v", *got)
	}
	for _, tc := range []struct {
		in   any
		want int
	}{
		{int(0), 0},
		{int64(9), 9},
		{float64(14), 14},
		{json.Number("21"), 21},
		{" 12 ", 12},
		{[]byte(" 33 "), 33},
	} {
		got := parseStepCountAny(tc.in)
		if got == nil || *got != tc.want {
			t.Fatalf("parseStepCountAny(%T %v) = %v, want %d", tc.in, tc.in, got, tc.want)
		}
	}

	// End-to-end queryCandidates with mixed TEXT/empty/NULL/INTEGER step_count values
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "conversation_summaries.db")
	convsDir := filepath.Join(tmp, "conversations")
	_ = os.MkdirAll(convsDir, 0o700)

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE conversation_summaries (conversation_id TEXT, project_id TEXT, last_modified_time TEXT, step_count BLOB)`)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rows := []struct {
		cid  string
		ts   string
		step any
	}{
		{"cid-empty", now.Add(-1 * time.Minute).Format(time.RFC3339), ""},
		{"cid-str", now.Add(-2 * time.Minute).Format(time.RFC3339), "12"},
		{"cid-null", now.Add(-3 * time.Minute).Format(time.RFC3339), nil},
		{"cid-int", now.Add(-4 * time.Minute).Format(time.RFC3339), 7},
	}
	for _, r := range rows {
		if _, err := db.Exec(`INSERT INTO conversation_summaries VALUES (?, ?, ?, ?)`, r.cid, "proj-mix", r.ts, r.step); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(convsDir, r.cid+".db"), []byte("sqlite-placeholder"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()

	cfg := config.Default()
	paths := &config.ResolvedPaths{SummaryDBFile: dbPath, ConversationsDir: convsDir}
	sup := NewSupervisor(cfg, paths, &stubAuth{sess: "s"}, nil, nil)
	cands, _, err := sup.queryCandidates(context.Background())
	if err != nil {
		t.Fatalf("queryCandidates failed: %v", err)
	}
	if len(cands) != 4 {
		t.Fatalf("expected all 4 rows preserved, got %d (%+v)", len(cands), cands)
	}
	if sup.lastDBSteps["cid-empty"].steps != nil {
		t.Fatalf("expected cid-empty step nil, got %v", *sup.lastDBSteps["cid-empty"].steps)
	}
	if sup.lastDBSteps["cid-str"].steps == nil || *sup.lastDBSteps["cid-str"].steps != 12 {
		t.Fatalf("expected cid-str step 12, got %v", sup.lastDBSteps["cid-str"].steps)
	}
	if sup.lastDBSteps["cid-null"].steps != nil {
		t.Fatalf("expected cid-null step nil, got %v", *sup.lastDBSteps["cid-null"].steps)
	}
	if sup.lastDBSteps["cid-int"].steps == nil || *sup.lastDBSteps["cid-int"].steps != 7 {
		t.Fatalf("expected cid-int step 7, got %v", sup.lastDBSteps["cid-int"].steps)
	}
}

func TestRPCPostErrorsAndSyncOnceErrorGranularity(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "conversation_summaries.db")
	convsDir := filepath.Join(tmp, "conversations")
	_ = os.MkdirAll(convsDir, 0o700)

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = db.Exec(`CREATE TABLE conversation_summaries (conversation_id TEXT, project_id TEXT, last_modified_time TEXT, step_count INTEGER)`)
	cid := "11111111-2222-3333-4444-555555555555"
	_, _ = db.Exec(`INSERT INTO conversation_summaries VALUES (?, ?, ?, ?)`, cid, "proj-a", time.Now().UTC().Format(time.RFC3339), 3)
	_ = db.Close()
	_ = os.WriteFile(filepath.Join(convsDir, cid+".db"), []byte("placeholder"), 0o600)

	mode := "bad_json"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "bad_json":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("not valid json"))
		case "whitespace":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("   \n\t "))
		case "http_502":
			w.WriteHeader(502)
			_, _ = w.Write([]byte("bad gateway"))
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	cfg := config.Default()
	cfg.HubHost = "127.0.0.1"
	cfg.HubPort = port
	paths := &config.ResolvedPaths{SummaryDBFile: dbPath, ConversationsDir: convsDir}
	sup := NewSupervisor(cfg, paths, &stubAuth{sess: "s1"}, nil, nil)

	// Direct rpcPost check on non-JSON body
	_, code, err := sup.rpcPost(context.Background(), "GetAllCascadeTrajectories", map[string]any{}, "s1", 2*time.Second)
	if err == nil || !errors.Is(err, errJSONDecode) || code != 200 {
		t.Fatalf("expected errJSONDecode with status 200, got code=%d err=%v", code, err)
	}

	// syncOnceLocked records json_decode_error
	sup.SyncOnce(context.Background(), true)
	if snap := sup.StatusSnapshot(); snap.SyncLastError != "json_decode_error" {
		t.Fatalf("expected SyncLastError=json_decode_error, got %q", snap.SyncLastError)
	}

	// syncOnceLocked records http_502
	mode = "http_502"
	sup.SyncOnce(context.Background(), true)
	if snap := sup.StatusSnapshot(); snap.SyncLastError != "http_502" {
		t.Fatalf("expected SyncLastError=http_502, got %q", snap.SyncLastError)
	}

	// Whitespace-only body succeeds with empty map
	mode = "whitespace"
	out, code, err := sup.rpcPost(context.Background(), "GetAllCascadeTrajectories", map[string]any{}, "s1", 2*time.Second)
	if err != nil || code != 200 || len(out) != 0 {
		t.Fatalf("expected empty map and nil error for whitespace body, got out=%v code=%d err=%v", out, code, err)
	}
}

func TestParseSQLiteUTCFormats(t *testing.T) {
	cases := []struct {
		raw    string
		wantOK bool
		want   time.Time
	}{
		{"2026-01-02T15:04:05Z", true, time.Date(2026, 1, 2, 15, 4, 5, 0, time.UTC)},
		{"2026-01-02T15:04:05 +08:00", true, time.Date(2026, 1, 2, 7, 4, 5, 0, time.UTC)},
		{"2026-01-02 15:04:05 +08:00", true, time.Date(2026, 1, 2, 7, 4, 5, 0, time.UTC)},
		{"2026-01-02T15:04:05 +0800", true, time.Date(2026, 1, 2, 7, 4, 5, 0, time.UTC)},
		{"2026-01-02T15:04:05.123456789012Z", true, time.Date(2026, 1, 2, 15, 4, 5, 123456789, time.UTC)},
		{"2026-01-02T15:04:05.123456789012 +08:00", true, time.Date(2026, 1, 2, 7, 4, 5, 123456789, time.UTC)},
		{"2026-01-02 15:04:05.123456 -0700 MST", true, time.Date(2026, 1, 2, 22, 4, 5, 123456000, time.UTC)},
		{"2026-01-02 15:04:05", true, time.Date(2026, 1, 2, 15, 4, 5, 0, time.UTC)},
		{"1767366245", true, time.Unix(1767366245, 0).UTC()},
		{"0001-01-01T00:00:00Z", false, time.Time{}},
		{"", false, time.Time{}},
	}
	for _, tc := range cases {
		got, ok := parseSQLiteUTC(tc.raw)
		if ok != tc.wantOK {
			t.Fatalf("parseSQLiteUTC(%q) ok=%v, want %v", tc.raw, ok, tc.wantOK)
		}
		if ok && !got.Equal(tc.want) {
			t.Fatalf("parseSQLiteUTC(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestSyncerBatchMarkLoadedPublishesOnce(t *testing.T) {
	cfg := config.Default()
	tmp := t.TempDir()
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	auth := &stubAuth{sess: "s1"}
	publishCount := 0
	sup := NewSupervisor(cfg, paths, auth, nil, func(cids []string) {
		publishCount++
	})

	for i := 0; i < 50; i++ {
		sup.markLoadedNoPublish("cid-" + strconv.Itoa(i))
	}
	if publishCount != 0 {
		t.Fatalf("expected markLoadedNoPublish not to broadcast per item, got %d", publishCount)
	}
	sup.publishTrackedCIDsSnapshot()
	if publishCount != 1 {
		t.Fatalf("expected exactly 1 broadcast after batch publish, got %d", publishCount)
	}
	if len(sup.TrackedCIDsSnapshot(100)) != 50 {
		t.Fatalf("expected 50 tracked CIDs, got %d", len(sup.TrackedCIDsSnapshot(100)))
	}
}

func TestSyncerAuditRegressions(t *testing.T) {
	// 1. O(1) lruCache eviction order and ReverseKeys recency.
	lru := newLRUCache[int](3)
	lru.Put("a", 1)
	lru.Put("b", 2)
	lru.Put("c", 3)
	if v, ok := lru.Get("a"); !ok || v != 1 {
		t.Fatalf("expected a=1, got %v %v", v, ok)
	}
	lru.Put("d", 4) // should evict "b"
	if lru.Has("b") {
		t.Fatal("expected oldest key b to be evicted")
	}
	rk := lru.ReverseKeys()
	if len(rk) != 3 || rk[0] != "d" || rk[1] != "a" || rk[2] != "c" {
		t.Fatalf("unexpected ReverseKeys order: %v", rk)
	}

	// 2. RefreshAndInspect releases syncMu before invoking callbacks and recovers callback panics.
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "summaries.db")
	convsDir := filepath.Join(tmp, "conversations")
	if err := os.MkdirAll(convsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE conversation_summaries (conversation_id TEXT, project_id TEXT, last_modified_time TEXT, step_count INTEGER)`)
	if err != nil {
		t.Fatal(err)
	}
	nowISO := time.Now().UTC().Format(time.RFC3339)
	_, err = db.Exec(`INSERT INTO conversation_summaries VALUES ('cid-cb', 'proj1', ?, 5)`, nowISO)
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if err := os.WriteFile(filepath.Join(convsDir, "cid-cb.db"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"trajectorySummaries":{"cid-cb":{"status":"CASCADE_RUN_STATUS_IDLE","stepCount":2}}}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	cfg := config.Default()
	cfg.HubHost = "127.0.0.1"
	cfg.HubPort = port
	paths := &config.ResolvedPaths{SummaryDBFile: dbPath, ConversationsDir: convsDir}
	auth := &stubAuth{sess: "sess-1"}

	var sup *Supervisor
	cbCalled := false
	sup = NewSupervisor(cfg, paths, auth, nil, func(cids []string) {
		cbCalled = true
		// Must not deadlock: syncMu must NOT be held when callback executes.
		if !sup.syncMu.TryLock() {
			t.Errorf("syncMu was still held during onTrackedCIDsReady callback")
		} else {
			sup.syncMu.Unlock()
		}
		panic("simulated callback panic")
	})

	// Seed session epoch first.
	sup.SyncOnce(context.Background(), true)
	cbCalled = false
	res := sup.RefreshAndInspect(context.Background())
	if ok, _ := res["ok"].(bool); !ok {
		t.Fatalf("expected RefreshAndInspect ok=true, got %v", res)
	}
	// Verify panic recovery worked cleanly even if callback fired.
	sup.fireTrackedCIDsCallback([]string{"cid-cb"})
	if !cbCalled {
		t.Fatal("expected callback to be invoked and recovered cleanly")
	}
}

func TestPrewarmCIDTargetsSpecificConversation(t *testing.T) {
	tmp := t.TempDir()
	convsDir := filepath.Join(tmp, "conversations")
	if err := os.MkdirAll(convsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	targetCID := "target-cid-001"
	if err := os.WriteFile(filepath.Join(convsDir, targetCID+".db"), []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}

	var prewarmed string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/GetCascadeTrajectory") {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			prewarmed = body["cascadeId"]
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	cfg := config.Default()
	cfg.HubHost = "127.0.0.1"
	cfg.HubPort = port
	sup := NewSupervisor(cfg, &config.ResolvedPaths{ConversationsDir: convsDir}, &stubAuth{sess: "s1"}, nil, nil)

	if ok := sup.PrewarmCID(context.Background(), targetCID); !ok {
		t.Fatal("expected PrewarmCID to return true")
	}
	if prewarmed != targetCID {
		t.Fatalf("expected GetCascadeTrajectory for %q, got %q", targetCID, prewarmed)
	}
	if !sup.IsCIDLoaded(targetCID) {
		t.Fatalf("expected IsCIDLoaded(%q)=true after PrewarmCID", targetCID)
	}
	if sup.PrewarmCID(context.Background(), "../escape") {
		t.Fatal("expected PrewarmCID to reject traversal CID")
	}
}

func TestStaleOffsetNoFalsePositiveOnWebAdvanceAndDetectsExternalCLI(t *testing.T) {
	tmp := t.TempDir()
	convsDir := filepath.Join(tmp, "conversations")
	if err := os.MkdirAll(convsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cid := "11111111-1111-1111-1111-111111111111"
	convDBPath := filepath.Join(convsDir, cid+".db")
	writeSteps := func(n int) {
		db, err := sql.Open("sqlite", convDBPath)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS steps (id INTEGER PRIMARY KEY); DELETE FROM steps;`); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			if _, err := db.Exec(`INSERT INTO steps DEFAULT VALUES`); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Disk has 12 rows while Hub summary stepCount is 10 (static offset K = 2).
	writeSteps(12)
	past := time.Now().Add(-10 * time.Second)
	_ = os.Chtimes(convDBPath, past, past)

	cfg := config.Default()
	sup := NewSupervisor(cfg, &config.ResolvedPaths{ConversationsDir: convsDir}, &stubAuth{sess: "s1"}, nil, nil)
	sup.sessionStartedAt = float64(time.Now().UnixNano()) / 1e9

	// 1. Initial baseline capture (disk=12, hub=10 -> offset=2, stale=0).
	sums1 := map[string]any{cid: map[string]any{"stepCount": 10, "status": "CASCADE_RUN_STATUS_IDLE"}}
	stale1, _ := sup.computeStaleWithConvDBs(sums1, map[string]dbStepInfo{})
	if len(stale1) != 0 {
		t.Fatalf("expected 0 stale on initial baseline capture, got %+v", stale1)
	}

	// 2. Web advances 1 step (hub=11, disk=13, mtime changes) -> must NOT report false-positive stale!
	writeSteps(13)
	now1 := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(convDBPath, now1, now1)
	sums2 := map[string]any{cid: map[string]any{"stepCount": 11, "status": "CASCADE_RUN_STATUS_IDLE"}}
	stale2, _ := sup.computeStaleWithConvDBs(sums2, map[string]dbStepInfo{})
	if len(stale2) != 0 {
		t.Fatalf("expected 0 stale after Web-side advance with constant offset K=2, got %+v", stale2)
	}

	// 3. External CLI advances 1 step (hub stays 11, disk=14, mtime changes) -> must report diff=1!
	writeSteps(14)
	now2 := time.Now().Add(4 * time.Second)
	_ = os.Chtimes(convDBPath, now2, now2)
	stale3, _ := sup.computeStaleWithConvDBs(sums2, map[string]dbStepInfo{})
	if hit, ok := stale3[cid]; !ok || hit.diff != 1 {
		t.Fatalf("expected exact stale diff=1 after external CLI advance, got %+v", stale3)
	}

	// 4. Subsequent Web-side advance (hub=13, disk=15) must NOT silently clear previously observed external divergence.
	writeSteps(15)
	now3 := time.Now().Add(6 * time.Second)
	_ = os.Chtimes(convDBPath, now3, now3)
	sums4 := map[string]any{cid: map[string]any{"stepCount": 13, "status": "CASCADE_RUN_STATUS_IDLE"}}
	stale4, _ := sup.computeStaleWithConvDBs(sums4, map[string]dbStepInfo{})
	if hit, ok := stale4[cid]; !ok || hit.diff < 1 {
		t.Fatalf("expected external divergence to remain reported after Web advance, got %+v", stale4)
	}
}

func TestStartStopConcurrentSafety(t *testing.T) {
	cfg := config.Default()
	cfg.Sync.Enabled = true
	cfg.Sync.IntervalSecs = 1
	tmp := t.TempDir()
	paths := &config.ResolvedPaths{
		SummaryDBFile:    filepath.Join(tmp, "missing.db"),
		ConversationsDir: filepath.Join(tmp, "conversations"),
	}
	sup := NewSupervisor(cfg, paths, &stubAuth{sess: ""}, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sup.Start(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		sup.Stop()
	}()
	sup.Stop()
	<-done
}

func TestSyncOnceCallbackRunsOutsideSyncMu(t *testing.T) {
	cfg := config.Default()
	tmp := t.TempDir()
	dbFile := filepath.Join(tmp, "corrupt.db")
	if err := os.WriteFile(dbFile, []byte("not-a-sqlite-db"), 0o600); err != nil {
		t.Fatal(err)
	}
	paths := &config.ResolvedPaths{
		SummaryDBFile:    dbFile,
		ConversationsDir: filepath.Join(tmp, "conversations"),
	}
	var sup *Supervisor
	callbackRan := false
	lockWasHeld := false
	sup = NewSupervisor(cfg, paths, &stubAuth{sess: "sess-1"}, func() {
		callbackRan = true
		if !sup.syncMu.TryLock() {
			lockWasHeld = true
			return
		}
		sup.syncMu.Unlock()
	}, nil)

	sup.SyncOnce(context.Background(), true)
	if !callbackRan {
		t.Fatal("expected onStateChange callback to fire on sqlite query error")
	}
	if lockWasHeld {
		t.Fatal("onStateChange callback was invoked while syncMu was still held")
	}
}
