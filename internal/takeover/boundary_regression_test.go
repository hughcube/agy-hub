package takeover

import (
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hughcube/agy-hub/internal/config"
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
