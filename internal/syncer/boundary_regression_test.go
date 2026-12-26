package syncer

import (
	"database/sql"
	"os"
	"path/filepath"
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
