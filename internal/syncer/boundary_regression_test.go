package syncer

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/proxy"
)

func createStepsDB(t *testing.T, dbPath string, count int) {
	t.Helper()
	_ = os.Remove(dbPath)
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE steps (id INTEGER PRIMARY KEY);`); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	for i := 0; i < count; i++ {
		if _, err := db.Exec(`INSERT INTO steps DEFAULT VALUES;`); err != nil {
			_ = db.Close()
			t.Fatal(err)
		}
	}
	_ = db.Close()
}

func TestSyncerPrewarmConcurrentWriteNoFalsePositiveStale(t *testing.T) {
	tmp := t.TempDir()
	convsDir := filepath.Join(tmp, "conversations")
	if err := os.MkdirAll(convsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cid := "11111111-1111-4111-8111-111111111111"
	createStepsDB(t, filepath.Join(convsDir, cid+".db"), 12)

	cfg := config.Default()
	cfg.Sync.ConversationsDir = convsDir
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	auth := proxy.NewAuthStore(cfg.HubHost, cfg.HubPort)
	sup := NewSupervisor(cfg, paths, auth, nil, nil)

	// Case 1: Phase D pre-warm snapshot at 10, concurrent write pushed both disk and Hub to 12 -> 0 stale.
	sup.sessionBaseline.Put(cid, baselineEntry{
		sig:           convSig{db: fileSig{mtimeNS: 1, size: 1}},
		steps:         10,
		hasHubBase:    false,
		externalDelta: 0,
	})
	sup.knownLoaded.Put(cid, struct{}{})

	now := float64(time.Now().Unix())
	step12 := 12
	summaries := map[string]any{
		cid: map[string]any{
			"stepCount": 12,
			"status":    "CASCADE_RUN_STATUS_IDLE",
		},
	}
	stale, _ := sup.computeStaleWithConvDBs(summaries, map[string]dbStepInfo{
		cid: {steps: &step12, sortTS: now},
	})
	if len(stale) != 0 {
		t.Fatalf("expected no false-positive stale when Hub already loaded concurrent steps, got %+v", stale)
	}
	base, ok := sup.sessionBaseline.Get(cid)
	if !ok || base.externalDelta != 0 || base.steps != 12 || !base.hasHubBase {
		t.Fatalf("unexpected baseline after reconciliation: ok=%v %+v", ok, base)
	}

	// Case 2: Pre-warm snapshot at 10, Hub advanced to 12 AND external CLI wrote 1 extra step (disk=13).
	// External delta must be 1 and baseDisk aligned to 12 so a subsequent CLI write to 14 reports delta=2 (not 4).
	cid2 := "22222222-2222-4222-8222-222222222222"
	db2 := filepath.Join(convsDir, cid2+".db")
	createStepsDB(t, db2, 13)
	sup.sessionBaseline.Put(cid2, baselineEntry{
		sig:           convSig{db: fileSig{mtimeNS: 1, size: 1}},
		steps:         10,
		hasHubBase:    false,
		externalDelta: 0,
	})
	sup.knownLoaded.Put(cid2, struct{}{})

	step13 := 13
	stale2, _ := sup.computeStaleWithConvDBs(map[string]any{
		cid2: map[string]any{"stepCount": 12, "status": "CASCADE_RUN_STATUS_IDLE"},
	}, map[string]dbStepInfo{
		cid2: {steps: &step13, sortTS: now},
	})
	if stale2[cid2].diff != 1 {
		t.Fatalf("expected initial external diff=1, got %+v", stale2[cid2])
	}
	base2, _ := sup.sessionBaseline.Get(cid2)
	if base2.steps != 12 || base2.baseHubStep != 12 || base2.externalDelta != 1 {
		t.Fatalf("expected aligned baseline (steps=12, baseHubStep=12, ext=1), got %+v", base2)
	}

	// Append 1 more external CLI step (disk=14, Hub still 12) -> diff must become 2, not inflated to 4.
	createStepsDB(t, db2, 14)
	_ = os.Chtimes(db2, time.Now().Add(2*time.Second), time.Now().Add(2*time.Second))
	step14 := 14
	stale3, _ := sup.computeStaleWithConvDBs(map[string]any{
		cid2: map[string]any{"stepCount": 12, "status": "CASCADE_RUN_STATUS_IDLE"},
	}, map[string]dbStepInfo{
		cid2: {steps: &step14, sortTS: now + 2},
	})
	if stale3[cid2].diff != 2 {
		t.Fatalf("expected subsequent external diff=2 without inflation, got %+v", stale3[cid2])
	}
}

func TestSyncOnceDBQueryFailureFailClosedWithActiveObserver(t *testing.T) {
	tmp := t.TempDir()
	convsDir := filepath.Join(tmp, "conversations")
	if err := os.MkdirAll(convsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Create a corrupt SQLite file so queryCandidates fails while hasLocalDB is true.
	badDB := filepath.Join(tmp, "corrupt_state.db")
	if err := os.WriteFile(badDB, []byte("not-a-valid-sqlite-database"), 0o600); err != nil {
		t.Fatal(err)
	}

	cid := "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	hubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"trajectorySummaries":{"` + cid + `":{"stepCount":5,"status":"CASCADE_RUN_STATUS_IDLE"}}}`))
	}))
	defer hubSrv.Close()
	u, _ := url.Parse(hubSrv.URL)
	port, _ := strconv.Atoi(u.Port())

	cfg := config.Default()
	cfg.HubHost = u.Hostname()
	cfg.HubPort = port
	paths := &config.ResolvedPaths{SummaryDBFile: badDB, ConversationsDir: convsDir}
	auth := &stubAuth{sess: "sess-fail-closed"}
	sup := NewSupervisor(cfg, paths, auth, nil, nil)

	// Pre-populate stale prior-cycle state (same session) and attach an active summaries observer.
	prevSteps := 99
	sup.lastSession = "sess-fail-closed"
	sup.lastDBSteps = map[string]dbStepInfo{cid: {steps: &prevSteps, sortTS: 100}}
	sup.staleByCID = map[string]staleEntry{cid: {diff: 1, sortTS: 100}}
	observed := false
	sup.SetSummariesObserver(func(s map[string]any) {
		if len(s) > 0 {
			observed = true
		}
	}, func() bool { return true })

	sup.SyncOnce(context.Background(), false)

	if !observed {
		t.Fatal("expected active summaries observer to still receive live Hub summaries")
	}
	if sup.lastDBSig != nil {
		t.Fatalf("SyncOnce must NOT cache lastDBSig when SQLite query failed, got %+v", sup.lastDBSig)
	}
	if !strings.HasPrefix(sup.StatusSnapshot().SyncLastError, "sqlite:") {
		t.Fatalf("SyncOnce must preserve sqlite error on failure, got %q", sup.StatusSnapshot().SyncLastError)
	}
	if got := sup.staleByCID[cid].diff; got != 1 {
		t.Fatalf("SyncOnce must NOT overwrite staleByCID using stale prior lastDBSteps, got diff=%d", got)
	}
}

func TestLRUCacheEnsureMinCapPreventsHighCountChurn(t *testing.T) {
	c := newLRUCache[int](4)
	c.EnsureMinCap(10, 20)
	for i := 0; i < 10; i++ {
		c.Put(strconv.Itoa(i), i)
	}
	if c.Len() != 10 {
		t.Fatalf("expected expanded LRU cache len=10, got %d", c.Len())
	}
	c.EnsureMinCap(100, 20)
	if c.cap != 20 {
		t.Fatalf("expected EnsureMinCap to clamp at hardCap=20, got %d", c.cap)
	}
}
