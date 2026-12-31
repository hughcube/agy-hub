package takeover

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/fsguard"
	"github.com/hughcube/agy-hub/internal/procutil"
	"github.com/hughcube/agy-hub/internal/syncer"
)

const (
	MaxL1LockScan          = 120
	ConfirmTokenTTL        = 25 * time.Second
	MaxConfirmTokens       = 64
	CIDSuccessCooldown     = 8 * time.Second
	LockReleaseWait        = 3 * time.Second
	CancelWaitTimeout      = 5 * time.Second
	PostCancelQuiet        = 300 * time.Millisecond
	DefaultL1CacheTTL      = 3 * time.Second
	L1CurrentCIDTTL        = 800 * time.Millisecond
	TakeoverEventMaxAgeSec = 300.0
)

var (
	UUIDCIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

func IsValidCID(cid string) bool {
	return UUIDCIDRe.MatchString(strings.TrimSpace(cid))
}

type daemonFileInfo struct {
	File          string
	PID           int
	HTTPPort      int
	CSRFToken     string
	SubclientType string
	CLIVersion    string
	MtimeNS       int64
	Size          int64
}

type confirmEntry struct {
	CID           string
	PID           int
	CreateTime    string
	HTTPPort      int
	DaemonFile    string
	CSRFToken     string
	Status        string
	StepCount     *int
	TotalSessions int
	HubLoadedCID  bool
	HubStaleSteps int
	CreatedAt     time.Time
	ExpiresAt     time.Time
}

// Callbacks connects TakeoverCoordinator to HubSupervisor and SummarySyncSupervisor cleanly without import cycles.
type Callbacks struct {
	GetHubPID          func() int
	HubState           func() string
	RestartStatus      func() (reloading bool, cooldownSecs float64)
	RequestHubRestart  func() (ok bool, reason string, cooldownSecs float64)
	SyncStatusSnapshot func(cid string) syncer.SyncStatusResponse
	IsCIDLoaded        func(cid string) bool
	HubStepForCID      func(cid string) *int
	PrewarmCID         func(ctx context.Context, cid string) bool
	RefreshAndInspect  func(ctx context.Context) map[string]any
	TriggerSync        func(bypassDebounce bool)
}

// Coordinator implements the Fail-Closed 2-phase inspect/execute Web takeover state machine and SWR L1 lock cache.
type Coordinator struct {
	convsDir    string
	presenceDir string
	daemonDir   string
	eventsDir   string
	cb          Callbacks
	localClient *http.Client

	execMu     sync.Mutex
	execActive bool
	execEpoch  uint64
	inspectSem chan struct{}

	tokenMu     sync.Mutex
	tokens      map[string]*confirmEntry
	cidCooldown map[string]time.Time

	l1Mu            sync.Mutex
	l1Gen           uint64
	l1ScanSeq       uint64
	l1TS            time.Time
	l1CIDs          []string
	l1CurCache      map[string]l1CurEntry
	l1Refreshing    bool
	l1Pending       []string
	l1BlockInFlight *l1BlockFlight

	// Optional desktop notification toggle (enabled by default).
	desktopNotify atomic.Bool

	// Optional test hooks (nil uses production behavior).
	notifyFn           func(cid string, pid int)
	l1ScanHookFn       func(cands []string) []string
	findLockOwnersFn   func(lockPath string, candidatePIDs []int) (bool, []int)
	isPresenceLockedFn func(lockPath string) bool
	procIdentityFn     func(pid int) *procutil.ProcessIdentity
	pidMatchesCTimeFn  func(pid int, expected string) bool
	terminatePIDFn     func(pid int, expectedCTime string, preKillHook func() (bool, string, map[string]any)) (bool, string, map[string]any)
}

type l1CurEntry struct {
	ts     time.Time
	locked bool
	seq    uint64
}

type l1BlockFlight struct {
	done       chan struct{}
	scannedSet map[string]bool
}

func NewCoordinator(paths *config.ResolvedPaths, cb Callbacks) *Coordinator {
	convsDir := paths.ConversationsDir
	presenceDir := paths.PresenceDir
	daemonDir := filepath.Join(filepath.Dir(convsDir), "daemon")
	c := &Coordinator{
		convsDir:    convsDir,
		presenceDir: presenceDir,
		daemonDir:   daemonDir,
		eventsDir:   paths.TakeoverEventsDir,
		cb:          cb,
		localClient: &http.Client{
			Transport: &http.Transport{Proxy: nil},
			Timeout:   4 * time.Second,
		},
		inspectSem:  make(chan struct{}, 2),
		tokens:      map[string]*confirmEntry{},
		cidCooldown: map[string]time.Time{},
		l1CurCache:  map[string]l1CurEntry{},
	}
	c.desktopNotify.Store(true)
	return c
}

// SetDesktopNotify controls whether a desktop notification is displayed after a standalone CLI is taken over.
func (c *Coordinator) SetDesktopNotify(enabled bool) {
	c.desktopNotify.Store(enabled)
}

func (c *Coordinator) lockPathForCID(cid string) string {
	return filepath.Join(c.presenceDir, cid+".lock")
}

func (c *Coordinator) getHubPID() int {
	if c.cb.GetHubPID != nil {
		return c.cb.GetHubPID()
	}
	return 0
}

func (c *Coordinator) isPresenceLocked(lockPath string) bool {
	if c.isPresenceLockedFn != nil {
		return c.isPresenceLockedFn(lockPath)
	}
	return IsPresenceLockHeld(lockPath)
}

func (c *Coordinator) findLockOwners(lockPath string, candidatePIDs []int) (bool, []int) {
	if c.findLockOwnersFn != nil {
		return c.findLockOwnersFn(lockPath, candidatePIDs)
	}
	return FindOSLockOwners(lockPath, candidatePIDs)
}

func (c *Coordinator) getProcessIdentity(pid int) *procutil.ProcessIdentity {
	if c.procIdentityFn != nil {
		return c.procIdentityFn(pid)
	}
	return procutil.GetProcessIdentity(pid)
}

func (c *Coordinator) pidMatchesCreateTime(pid int, expected string) bool {
	if c.pidMatchesCTimeFn != nil {
		return c.pidMatchesCTimeFn(pid, expected)
	}
	return procutil.PIDMatchesCreateTime(pid, expected)
}

func (c *Coordinator) terminatePID(pid int, expectedCTime string, preKillHook func() (bool, string, map[string]any)) (bool, string, map[string]any) {
	if c.terminatePIDFn != nil {
		return c.terminatePIDFn(pid, expectedCTime, preKillHook)
	}
	return terminatePIDVerified(pid, expectedCTime, preKillHook)
}

func (c *Coordinator) scanCLIDaemonFiles() []daemonFileInfo {
	if isUnsafeLinkPath(c.daemonDir) {
		return nil
	}
	entries, err := os.ReadDir(c.daemonDir)
	if err != nil {
		return nil
	}
	var out []daemonFileInfo
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "cli_") || !strings.HasSuffix(name, ".json") {
			continue
		}
		full := filepath.Join(c.daemonDir, name)
		f, fi, err := fsguard.OpenRegularNoFollow(full)
		if err != nil {
			continue
		}
		if fi.Size() > 64*1024 {
			_ = f.Close()
			continue
		}
		b, readErr := io.ReadAll(io.LimitReader(f, 64*1024+1))
		_ = f.Close()
		if readErr != nil || len(b) > 64*1024 {
			continue
		}
		var raw map[string]any
		if json.Unmarshal(b, &raw) != nil {
			continue
		}
		pid := intFromAny(raw["pid"])
		port := intFromAny(raw["httpPort"])
		if pid <= 0 || !procutil.IsPIDAlive(pid) {
			continue
		}
		csrf, _ := raw["csrfToken"].(string)
		if strings.TrimSpace(csrf) == "" {
			csrf, _ = raw["csrf_token"].(string)
		}
		csrf = strings.TrimSpace(csrf)
		subType, _ := raw["subclientType"].(string)
		ver, _ := raw["lsVersion"].(string)
		if strings.TrimSpace(ver) == "" {
			ver, _ = raw["cliVersion"].(string)
		}
		ver = strings.TrimSpace(ver)
		out = append(out, daemonFileInfo{
			File:          full,
			PID:           pid,
			HTTPPort:      port,
			CSRFToken:     csrf,
			SubclientType: subType,
			CLIVersion:    ver,
			MtimeNS:       fi.ModTime().UnixNano(),
			Size:          fi.Size(),
		})
	}
	return out
}

func intFromAny(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case int64:
		return int(x)
	}
	return 0
}

func (c *Coordinator) buildOSLockCandidates() []int {
	seen := map[int]bool{}
	if hp := c.getHubPID(); hp > 0 {
		seen[hp] = true
	}
	for _, d := range c.scanCLIDaemonFiles() {
		if d.PID > 0 {
			seen[d.PID] = true
		}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func (c *Coordinator) isExternallyLocked(cid string, osCands []int) bool {
	if !IsValidCID(cid) {
		return false
	}
	lp := c.lockPathForCID(cid)
	if !c.isPresenceLocked(lp) {
		return false
	}
	hubPID := c.getHubPID()
	selfPID := os.Getpid()
	if hubPID <= 0 {
		return true
	}
	if osCands == nil && (runtime.GOOS != "windows" || c.findLockOwnersFn != nil) {
		osCands = c.buildOSLockCandidates()
	}
	supported, owners := c.findLockOwners(lp, osCands)
	if !supported {
		return true
	}
	if len(owners) == 0 {
		// Disambiguate transient unlock between probes.
		return c.isPresenceLocked(lp)
	}
	for _, p := range owners {
		if p != hubPID && p != selfPID {
			return true
		}
	}
	return false
}

func (c *Coordinator) scanLockedCIDs(candidateCIDs []string) []string {
	if c.l1ScanHookFn != nil {
		return c.l1ScanHookFn(candidateCIDs)
	}
	limit := min(len(candidateCIDs), MaxL1LockScan)
	var osCands []int
	osCandsBuilt := false
	var locked []string
	seen := map[string]bool{}
	for _, cid := range candidateCIDs[:limit] {
		if seen[cid] || !IsValidCID(cid) {
			continue
		}
		seen[cid] = true
		lp := c.lockPathForCID(cid)
		if !c.isPresenceLocked(lp) {
			continue
		}
		if (runtime.GOOS != "windows" || c.findLockOwnersFn != nil) && !osCandsBuilt {
			osCands = c.buildOSLockCandidates()
			osCandsBuilt = true
		}
		if c.isExternallyLocked(cid, osCands) {
			locked = append(locked, cid)
		}
	}
	return locked
}

// InvalidateL1Cache bumps the generation counter so any in-flight scan will not overwrite fresh state.
func (c *Coordinator) InvalidateL1Cache() {
	c.l1Mu.Lock()
	c.l1Gen++
	c.l1TS = time.Time{}
	c.l1CIDs = nil
	c.l1CurCache = map[string]l1CurEntry{}
	c.l1Mu.Unlock()
}

// TriggerL1BackgroundRefresh schedules a singleflight background L1 lock scan for cids,
// bypassing the DefaultL1CacheTTL freshness window.
func (c *Coordinator) TriggerL1BackgroundRefresh(cids []string) {
	c.triggerL1BackgroundRefresh(cids)
}

// pruneL1CurCacheLocked evicts expired entries first, then oldest entries if still over cap,
// so fresh hot current_cid entries are never wiped by a full-map reset.
func (c *Coordinator) pruneL1CurCacheLocked(now time.Time, maxSize int) {
	if len(c.l1CurCache) <= maxSize {
		return
	}
	for k, v := range c.l1CurCache {
		if now.Sub(v.ts) >= DefaultL1CacheTTL {
			delete(c.l1CurCache, k)
		}
	}
	if len(c.l1CurCache) <= maxSize {
		return
	}
	type kv struct {
		k  string
		ts time.Time
	}
	items := make([]kv, 0, len(c.l1CurCache))
	for k, v := range c.l1CurCache {
		items = append(items, kv{k: k, ts: v.ts})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ts.Before(items[j].ts) })
	toDrop := len(c.l1CurCache) - maxSize
	for i := 0; i < toDrop && i < len(items); i++ {
		delete(c.l1CurCache, items[i].k)
	}
}

// mergeL1CacheLocked merges a scanned slice into l1CIDs/l1CurCache per CID so disjoint concurrent
// scans never drop each other's results while older scans for the same CID never overwrite newer ones.
// Caller must hold c.l1Mu.
func (c *Coordinator) mergeL1CacheLocked(gen, seq uint64, scannedSet map[string]bool, locked []string, now time.Time) bool {
	if c.l1Gen != gen {
		return false
	}
	lockedSet := make(map[string]bool, len(locked))
	for _, id := range locked {
		lockedSet[id] = true
	}
	applied := make(map[string]bool, len(scannedSet))
	for cid := range scannedSet {
		if prev, ok := c.l1CurCache[cid]; ok && prev.seq > seq {
			continue
		}
		applied[cid] = true
		c.l1CurCache[cid] = l1CurEntry{ts: now, locked: lockedSet[cid], seq: seq}
	}
	if len(applied) == 0 && len(scannedSet) > 0 {
		return false
	}
	if now.After(c.l1TS) {
		c.l1TS = now
	}
	merged := make([]string, 0, len(c.l1CIDs)+len(locked))
	seenMerged := make(map[string]bool, len(c.l1CIDs)+len(locked))
	for _, prev := range c.l1CIDs {
		if !applied[prev] && !seenMerged[prev] {
			seenMerged[prev] = true
			merged = append(merged, prev)
		}
	}
	for _, id := range locked {
		if applied[id] && !seenMerged[id] {
			seenMerged[id] = true
			merged = append(merged, id)
		}
	}
	c.l1CIDs = merged
	c.pruneL1CurCacheLocked(now, 256)
	return true
}

func (c *Coordinator) triggerL1BackgroundRefresh(cands []string) {
	if len(cands) == 0 {
		return
	}
	clean := make([]string, 0, min(len(cands), MaxL1LockScan))
	seen := map[string]bool{}
	for _, cid := range cands {
		if !seen[cid] && IsValidCID(cid) {
			seen[cid] = true
			clean = append(clean, cid)
			if len(clean) >= MaxL1LockScan {
				break
			}
		}
	}
	if len(clean) == 0 {
		return
	}

	c.l1Mu.Lock()
	if c.l1Refreshing {
		// Merge deduplicated candidates into pending queue.
		pseen := make(map[string]bool, len(c.l1Pending)+len(clean))
		for _, p := range c.l1Pending {
			pseen[p] = true
		}
		for _, cid := range clean {
			if !pseen[cid] && len(c.l1Pending) < MaxL1LockScan*2 {
				pseen[cid] = true
				c.l1Pending = append(c.l1Pending, cid)
			}
		}
		c.l1Mu.Unlock()
		return
	}
	c.l1Refreshing = true
	genBefore := c.l1Gen
	c.l1ScanSeq++
	seqBefore := c.l1ScanSeq
	c.l1Mu.Unlock()

	go func(batch []string, gen, seq uint64) {
		defer func() {
			if r := recover(); r != nil {
				slog.Warn("takeover L1 background refresh panicked", "panic", r)
				c.l1Mu.Lock()
				c.l1Refreshing = false
				c.l1Mu.Unlock()
			}
		}()
		for {
			scanned := batch
			var remainder []string
			if len(scanned) > MaxL1LockScan {
				scanned = batch[:MaxL1LockScan]
				remainder = batch[MaxL1LockScan:]
			}
			locked := c.scanLockedCIDs(scanned)
			now := time.Now()
			scannedSet := make(map[string]bool, len(scanned))
			for _, id := range scanned {
				scannedSet[id] = true
			}

			c.l1Mu.Lock()
			genMatches := c.l1Gen == gen
			if genMatches {
				c.mergeL1CacheLocked(gen, seq, scannedSet, locked, now)
			}
			// If InvalidateL1Cache bumped l1Gen mid-scan, discard stale remainder slices so we do
			// not mark l1TS fresh with only a partial tail; still drain any freshly queued l1Pending.
			if !genMatches {
				remainder = nil
			}
			if len(remainder) > 0 || len(c.l1Pending) > 0 {
				nextBatch := make([]string, 0, len(remainder)+len(c.l1Pending))
				seenNext := make(map[string]bool, len(remainder)+len(c.l1Pending))
				for _, id := range remainder {
					if !seenNext[id] {
						seenNext[id] = true
						nextBatch = append(nextBatch, id)
					}
				}
				for _, id := range c.l1Pending {
					if !seenNext[id] {
						seenNext[id] = true
						nextBatch = append(nextBatch, id)
					}
				}
				batch = nextBatch
				c.l1Pending = nil
				gen = c.l1Gen
				c.l1ScanSeq++
				seq = c.l1ScanSeq
				c.l1Mu.Unlock()
				continue
			}
			c.l1Refreshing = false
			c.l1Mu.Unlock()
			return
		}
	}(clean, genBefore, seqBefore)
}

// L1LockSnapshot returns (lockedCIDs, currentLocked) with non-blocking Stale-While-Revalidate semantics.
func (c *Coordinator) L1LockSnapshot(candidateCIDs []string, currentCID string, nonBlocking bool) ([]string, bool) {
	now := time.Now()
	curS := strings.TrimSpace(currentCID)
	curValid := IsValidCID(curS)

	c.l1Mu.Lock()
	genBefore := c.l1Gen
	tsBefore := c.l1TS
	cached := make([]string, len(c.l1CIDs))
	copy(cached, c.l1CIDs)
	curEntry, hasCurEntry := c.l1CurCache[curS]
	c.l1Mu.Unlock()

	cacheFresh := !tsBefore.IsZero() && now.Sub(tsBefore) < DefaultL1CacheTTL
	var lockedList []string
	staleTriggered := false

	if cacheFresh {
		lockedList = cached
	} else if nonBlocking {
		lockedList = cached
		staleCands := make([]string, 0, len(candidateCIDs)+1)
		if curValid {
			staleCands = append(staleCands, curS)
		}
		staleCands = append(staleCands, candidateCIDs...)
		c.triggerL1BackgroundRefresh(staleCands)
		staleTriggered = true
	} else {
		// Singleflight guard for blocking L1 scans so concurrent expired callers share one scan,
		// while still rescanning if invalidated mid-flight or supplementing any uncovered candidate CIDs.
		for attempt := 0; attempt < 2; attempt++ {
			c.l1Mu.Lock()
			genBefore = c.l1Gen
			tsBefore = c.l1TS
			flight := c.l1BlockInFlight
			if flight == nil {
				flight = &l1BlockFlight{done: make(chan struct{})}
				c.l1BlockInFlight = flight
				c.l1ScanSeq++
				scanSeq := c.l1ScanSeq
				c.l1Mu.Unlock()

				func() {
					defer func() {
						c.l1Mu.Lock()
						if c.l1BlockInFlight == flight {
							c.l1BlockInFlight = nil
						}
						c.l1Mu.Unlock()
						close(flight.done)
					}()
					scanned := c.scanLockedCIDs(candidateCIDs)
					nowScan := time.Now()
					scannedSet := make(map[string]bool, min(len(candidateCIDs), MaxL1LockScan))
					for _, id := range candidateCIDs[:min(len(candidateCIDs), MaxL1LockScan)] {
						if IsValidCID(id) {
							scannedSet[id] = true
						}
					}
					flight.scannedSet = scannedSet
					c.l1Mu.Lock()
					if c.mergeL1CacheLocked(genBefore, scanSeq, scannedSet, scanned, nowScan) {
						lockedList = make([]string, len(c.l1CIDs))
						copy(lockedList, c.l1CIDs)
						if curValid && scannedSet[curS] {
							curEntry = c.l1CurCache[curS]
							hasCurEntry = true
						}
						tsBefore = nowScan
					} else {
						lockedList = scanned
					}
					c.l1Mu.Unlock()
				}()
				break
			}
			c.l1Mu.Unlock()
			<-flight.done

			c.l1Mu.Lock()
			invalidated := c.l1Gen != genBefore || c.l1TS.IsZero()
			if !invalidated {
				lockedList = make([]string, len(c.l1CIDs))
				copy(lockedList, c.l1CIDs)
				curEntry, hasCurEntry = c.l1CurCache[curS]
				tsBefore = c.l1TS
			}
			c.l1Mu.Unlock()

			if invalidated {
				// Cache was invalidated while waiting; clear stale curEntry and retry once.
				curEntry = l1CurEntry{}
				hasCurEntry = false
				continue
			}

			// Supplement any caller-specific candidate CIDs that were not covered by the shared flight.
			var missing []string
			for _, id := range candidateCIDs[:min(len(candidateCIDs), MaxL1LockScan)] {
				if IsValidCID(id) && !flight.scannedSet[id] {
					missing = append(missing, id)
				}
			}
			if len(missing) > 0 {
				c.l1Mu.Lock()
				c.l1ScanSeq++
				missingSeq := c.l1ScanSeq
				c.l1Mu.Unlock()
				extraLocked := c.scanLockedCIDs(missing)
				nowMissing := time.Now()
				missingSet := make(map[string]bool, len(missing))
				for _, id := range missing {
					missingSet[id] = true
				}
				c.l1Mu.Lock()
				if c.mergeL1CacheLocked(genBefore, missingSeq, missingSet, extraLocked, nowMissing) {
					lockedList = make([]string, len(c.l1CIDs))
					copy(lockedList, c.l1CIDs)
					if curValid && missingSet[curS] {
						curEntry = c.l1CurCache[curS]
						hasCurEntry = true
					}
					tsBefore = nowMissing
				}
				c.l1Mu.Unlock()
				if len(extraLocked) > 0 {
					seen := make(map[string]bool, len(lockedList)+len(extraLocked))
					for _, id := range lockedList {
						seen[id] = true
					}
					for _, id := range extraLocked {
						if !seen[id] && len(lockedList) < MaxL1LockScan {
							lockedList = append(lockedList, id)
							seen[id] = true
						}
					}
				}
			}
			break
		}
	}

	if !curValid {
		if len(lockedList) > MaxL1LockScan {
			lockedList = lockedList[:MaxL1LockScan]
		}
		return lockedList, false
	}

	reconcileCurInList := func(list []string, cid string, isLocked bool) []string {
		out := make([]string, 0, min(len(list)+1, MaxL1LockScan))
		if isLocked {
			out = append(out, cid)
		}
		for _, id := range list {
			if id != cid {
				if len(out) >= MaxL1LockScan {
					break
				}
				out = append(out, id)
			}
		}
		return out
	}

	if hasCurEntry && now.Sub(curEntry.ts) < L1CurrentCIDTTL {
		return reconcileCurInList(lockedList, curS, curEntry.locked), curEntry.locked
	}

	if nonBlocking {
		c.l1Mu.Lock()
		c.l1ScanSeq++
		curSeq := c.l1ScanSeq
		c.l1Mu.Unlock()
		if !c.isPresenceLocked(c.lockPathForCID(curS)) {
			// O(1) proof that current CID is unlocked. Guarded by l1Gen and per-CID seq.
			c.l1Mu.Lock()
			if c.l1Gen == genBefore {
				if prev, ok := c.l1CurCache[curS]; !ok || prev.seq <= curSeq {
					nowCur := time.Now()
					c.l1CurCache[curS] = l1CurEntry{ts: nowCur, locked: false, seq: curSeq}
					c.pruneL1CurCacheLocked(nowCur, 256)
					if c.l1TS.Equal(tsBefore) && !tsBefore.IsZero() {
						c.l1CIDs = reconcileCurInList(c.l1CIDs, curS, false)
					}
				}
			}
			c.l1Mu.Unlock()
			return reconcileCurInList(lockedList, curS, false), false
		}
		inList := false
		for _, id := range lockedList {
			if id == curS {
				inList = true
				break
			}
		}
		if !staleTriggered {
			cands := make([]string, 0, len(candidateCIDs)+1)
			cands = append(cands, curS)
			cands = append(cands, candidateCIDs...)
			c.triggerL1BackgroundRefresh(cands)
		}
		return lockedList, inList
	}

	c.l1Mu.Lock()
	c.l1ScanSeq++
	curSeq := c.l1ScanSeq
	c.l1Mu.Unlock()
	curLocked := c.isExternallyLocked(curS, nil)
	lockedList = reconcileCurInList(lockedList, curS, curLocked)
	c.l1Mu.Lock()
	if c.l1Gen == genBefore {
		if prev, ok := c.l1CurCache[curS]; !ok || prev.seq <= curSeq {
			nowCur := time.Now()
			c.l1CurCache[curS] = l1CurEntry{ts: nowCur, locked: curLocked, seq: curSeq}
			c.pruneL1CurCacheLocked(nowCur, 256)
			if c.l1TS.Equal(tsBefore) && !tsBefore.IsZero() {
				c.l1CIDs = reconcileCurInList(c.l1CIDs, curS, curLocked)
			}
		}
	}
	c.l1Mu.Unlock()
	return lockedList, curLocked
}

func (c *Coordinator) getCLIServerPIDs() map[int]bool {
	out := map[int]bool{}
	lockP := filepath.Join(c.daemonDir, "cli-server.lock")
	fi, err := os.Lstat(lockP)
	if err != nil || isUnsafeLinkPath(lockP) || !fi.Mode().IsRegular() {
		return out
	}
	if !c.isPresenceLocked(lockP) {
		return out
	}
	if sup, owners := c.findLockOwners(lockP, nil); sup {
		for _, p := range owners {
			out[p] = true
		}
	}
	return out
}

func parseLsofOwners(out, realPath string, evalFn func(string) (string, error)) []int {
	seen := map[int]bool{}
	curPID := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "p") {
			curPID, _ = strconv.Atoi(strings.TrimSpace(line[1:]))
		} else if strings.HasPrefix(line, "n") && curPID > 0 {
			fpath := strings.TrimSpace(line[1:])
			if fpath == "" {
				continue
			}
			if fpath != realPath && evalFn != nil {
				if resolved, err := evalFn(fpath); err == nil {
					fpath = resolved
				}
			}
			if fpath == realPath {
				seen[curPID] = true
			}
		}
	}
	pids := make([]int, 0, len(seen))
	for p := range seen {
		pids = append(pids, p)
	}
	sort.Ints(pids)
	return pids
}

func splitCmdlineArgs(cmdline string) []string {
	runes := []rune(cmdline)
	n := len(runes)
	var args []string
	var cur strings.Builder
	var quote rune
	inTok := false
	for i := 0; i < n; i++ {
		r := runes[i]
		if quote == '"' {
			if r == '\\' {
				// Handle Windows/POSIX backslash escapes immediately preceding a double quote
				// while preserving ordinary Windows path backslashes (e.g. "C:\foo\bar").
				bs := 0
				for i+bs < n && runes[i+bs] == '\\' {
					bs++
				}
				if i+bs < n && runes[i+bs] == '"' {
					for k := 0; k < bs/2; k++ {
						cur.WriteRune('\\')
					}
					if bs%2 == 1 {
						cur.WriteRune('"')
						i += bs
					} else {
						quote = 0
						i += bs
					}
					continue
				}
				// Ordinary backslashes not followed by a double quote: emit all at once in O(bs).
				for k := 0; k < bs; k++ {
					cur.WriteRune('\\')
				}
				i += bs - 1
				continue
			}
			if r == '"' {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			continue
		}
		if quote == '\'' {
			if r == '\'' {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			continue
		}
		switch r {
		case '"', '\'':
			quote = r
			inTok = true
		case ' ', '\t', '\r', '\n':
			if inTok {
				args = append(args, cur.String())
				cur.Reset()
				inTok = false
			}
		default:
			cur.WriteRune(r)
			inTok = true
		}
	}
	if inTok {
		args = append(args, cur.String())
	}
	if quote != 0 {
		// Do not let an unbalanced apostrophe/quote in a path swallow trailing subcommands (e.g. `server`).
		return strings.Fields(cmdline)
	}
	return args
}

// isBenignExtraOwner reports whether a non-CLI extra handle returned by Windows Restart Manager
// is safe to ignore (strictly fail-closed allowlist: only known Windows AV/indexer binaries are
// tolerated, rejecting nil identity, any agy process, or any IDE/Electron/unknown third-party process).
func isBenignExtraOwner(ident *procutil.ProcessIdentity, cliServerPIDs map[int]bool) bool {
	if ident == nil {
		return false
	}
	if cliServerPIDs[ident.PID] {
		return false
	}
	lowExe := strings.ToLower(strings.TrimSpace(ident.ExeName))
	if lowExe == "" || lowExe == "agy" || lowExe == "agy.exe" {
		return false
	}
	// Always verify the executable path against trusted Windows system scanner directories,
	// regardless of whether Cmdline is readable (prevents non-system binaries with matching names from bypassing).
	if !isTrustedWindowsSystemScanner(ident.ExeName, ident.ExePath) {
		return false
	}
	if cmd := strings.TrimSpace(ident.Cmdline); cmd != "" {
		low := strings.ToLower(cmd)
		for _, h := range []string{"--hub", "--server", "cli-server", "--type=", "electron", "antigravity.exe", "antigravity.app", "code.exe", "vscode", "cursor.exe", "windsurf.exe"} {
			if strings.Contains(low, h) {
				return false
			}
		}
	}
	return true
}

func isTrustedWindowsSystemScanner(exeName, exePath string) bool {
	lowName := strings.ToLower(strings.TrimSpace(exeName))
	rawPath := strings.TrimSpace(exePath)
	if rawPath == "" || strings.Contains(rawPath, "..") {
		return false
	}
	lowPath := strings.ToLower(strings.ReplaceAll(rawPath, "/", `\`))
	// Require the path basename to match exeName exactly so sibling binaries in the same directory cannot spoof.
	baseName := lowPath
	if idx := strings.LastIndexByte(lowPath, '\\'); idx >= 0 {
		baseName = lowPath[idx+1:]
	}
	if baseName != lowName {
		return false
	}

	cleanEnvRoot := func(envKey string) string {
		r := strings.TrimSpace(os.Getenv(envKey))
		if r == "" {
			return ""
		}
		r = strings.ToLower(strings.ReplaceAll(r, "/", `\`))
		return strings.TrimRight(r, `\`)
	}

	switch lowName {
	case "msmpeng.exe", "mpdefendercoreservice.exe":
		if r := cleanEnvRoot("ProgramData"); r != "" {
			prefix := r + `\microsoft\windows defender\platform\`
			if strings.HasPrefix(lowPath, prefix) {
				rem := lowPath[len(prefix):]
				// Require exactly one non-empty version directory segment: <ver>\<exeName>.
				if slash := strings.IndexByte(rem, '\\'); slash > 0 && rem[slash+1:] == lowName {
					verSeg := strings.TrimSpace(rem[:slash])
					if verSeg != "" && verSeg != "." {
						return true
					}
				}
			}
		}
		if r := cleanEnvRoot("ProgramFiles"); r != "" {
			if lowPath == r+`\windows defender\`+lowName {
				return true
			}
		}
		return false
	case "searchindexer.exe", "searchprotocolhost.exe", "searchfilterhost.exe":
		for _, k := range []string{"SystemRoot", "WINDIR"} {
			if r := cleanEnvRoot(k); r != "" {
				// Require direct System32 root (never writable subdirectories such as System32\Tasks or spool).
				if lowPath == r+`\system32\`+lowName {
					return true
				}
			}
		}
		return false
	default:
		return false
	}
}

var knownValueFlags = map[string]bool{
	"-p":            true,
	"--project":     true,
	"--project-dir": true,
	"--cwd":         true,
	"--dir":         true,
	"--port":        true,
	"--hub-port":    true,
	"--host":        true,
	"--config":      true,
	"--model":       true,
	"-m":            true,
	"--resume":      true,
	"-r":            true,
	"--session":     true,
	"-s":            true,
	"--workspace":   true,
	"-w":            true,
	"--log-level":   true,
	"--timeout":     true,
	"--name":        true,
	"--format":      true,
	"--output":      true,
	"-o":            true,
	"--profile":     true,
	"--env":         true,
	"--token":       true,
	"--url":         true,
	"--file":        true,
	"-f":            true,
}

func cmdlineHasSubcommand(cmdline, sub string) bool {
	return argsHaveSubcommand(splitCmdlineArgs(cmdline), sub)
}

func argsHaveSubcommand(fields []string, sub string) bool {
	target := strings.ToLower(strings.TrimSpace(sub))
	if target == "" {
		return false
	}
	prevWasUnknownFlag := false
	for i := 1; i < len(fields); i++ {
		f := strings.ToLower(fields[i])
		if f == "--" {
			return i+1 < len(fields) && strings.ToLower(fields[i+1]) == target
		}
		if strings.HasPrefix(f, "-") {
			if !strings.Contains(f, "=") && knownValueFlags[f] {
				i++
				prevWasUnknownFlag = false
			} else {
				prevWasUnknownFlag = !strings.Contains(f, "=")
			}
			continue
		}
		if f == target {
			return true
		}
		if prevWasUnknownFlag {
			// Token may be the value of an unknown flag (e.g. `--workspace-id foo server`);
			// continue scanning instead of failing open on a following subcommand.
			prevWasUnknownFlag = false
			continue
		}
		return false
	}
	return false
}

// ClassifyProcessBloodline enforces strict Fail-Closed classification (only "cli_standalone" is eligible).
func ClassifyProcessBloodline(ident *procutil.ProcessIdentity, dinfo *daemonFileInfo, hubPID, selfPID int, cliServerPIDs map[int]bool) (ownerKind, blockReason string) {
	if ident == nil {
		return "unknown", "unable to inspect locking process identity"
	}
	if ident.PID == selfPID || (hubPID > 0 && ident.PID == hubPID) {
		return "hub_self", "locked by current Hub instance"
	}
	if cliServerPIDs[ident.PID] {
		return "cli_shared_server", "locked by shared CLI server (refusing takeover)"
	}
	cmd := strings.TrimSpace(ident.Cmdline)
	if cmd == "" {
		return "unverifiable_cmdline", "unable to read process command line (fail-closed)"
	}
	low := strings.ToLower(cmd)
	if strings.Contains(low, "--hub") || (dinfo != nil && strings.EqualFold(dinfo.SubclientType, "hub")) {
		return "hub_other", "locked by another Hub process"
	}
	hasServerSub := cmdlineHasSubcommand(cmd, "server")
	if len(ident.Args) > 0 {
		hasServerSub = argsHaveSubcommand(ident.Args, "server")
	}
	if strings.Contains(low, "--server") || strings.Contains(low, "cli-server") || hasServerSub {
		return "cli_shared_server", "locked by shared CLI server (refusing takeover)"
	}
	ideHints := []string{"--type=", "electron", "antigravity.exe", "antigravity.app", "code.exe", "vscode"}
	for _, h := range ideHints {
		if strings.Contains(low, h) {
			return "ide_or_external", "locked by IDE or non-CLI external process"
		}
	}
	if ident.ExeName != "agy" && ident.ExeName != "agy.exe" {
		return "ide_or_external", fmt.Sprintf("locked by non-agy process (%s)", ident.ExeName)
	}
	if dinfo == nil {
		return "unknown_agy", "no matching CLI daemon metadata file found"
	}
	if !strings.EqualFold(dinfo.SubclientType, "cli") {
		return "non_cli_daemon", fmt.Sprintf("daemon subclientType is %q, not cli", dinfo.SubclientType)
	}
	return "cli_standalone", ""
}

func (c *Coordinator) cliRPCPost(ctx context.Context, port int, csrf, method string, payload map[string]any) (map[string]any, error) {
	u := fmt.Sprintf("http://127.0.0.1:%d/exa.language_server_pb.LanguageServerService/%s", port, method)
	b, _ := json.Marshal(payload)
	rctx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, u, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Host = fmt.Sprintf("localhost:%d", port)
	req.Header.Set("Origin", fmt.Sprintf("http://localhost:%d", port))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-codeium-csrf-token", csrf)

	resp, err := c.localClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if len(raw) == 0 {
		return map[string]any{}, nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Coordinator) buildHubImpact(cid string, targetStepCount *int) map[string]any {
	loaded := false
	if c.cb.IsCIDLoaded != nil {
		loaded = c.cb.IsCIDLoaded(cid)
	}
	var hubStep *int
	if c.cb.HubStepForCID != nil {
		hubStep = c.cb.HubStepForCID(cid)
	}
	staleSteps := 0
	hubBusy := 0
	if c.cb.SyncStatusSnapshot != nil {
		snap := c.cb.SyncStatusSnapshot(cid)
		staleSteps = snap.CurrentStaleSteps
		hubBusy = snap.HubBusyCount
	}
	var targetStepMax *int
	dbSteps := syncer.ReadConvDBStepCount(filepath.Join(c.convsDir, cid+".db"))
	if targetStepCount != nil && dbSteps != nil {
		v := max(*targetStepCount, *dbSteps)
		targetStepMax = &v
	} else if targetStepCount != nil {
		v := *targetStepCount
		targetStepMax = &v
	} else if dbSteps != nil {
		v := *dbSteps
		targetStepMax = &v
	}
	if hubStep != nil && targetStepMax != nil && *targetStepMax > *hubStep {
		if diff := *targetStepMax - *hubStep; diff > staleSteps {
			staleSteps = diff
		}
	}
	reloading := false
	cooldown := 0.0
	if c.cb.RestartStatus != nil {
		reloading, cooldown = c.cb.RestartStatus()
	}
	return map[string]any{
		"hub_loaded_cid":          loaded,
		"hub_step_count":          hubStep,
		"hub_stale_steps":         staleSteps,
		"requires_hub_restart":    staleSteps > 0,
		"hub_busy_count":          hubBusy,
		"reloading":               reloading,
		"cooldown_remaining_secs": cooldown,
	}
}

type cliSessionAnalysis struct {
	HasTarget            bool
	TargetSummary        map[string]any
	TargetStatus         string
	TargetSteps          *int
	UnrelatedCount       int
	UnrelatedRunningCIDs []string
	UnrelatedIdleCIDs    []string
	SubagentCIDs         []string
	RunningSubagents     []string
}

func isDescendantTrajectory(sums map[string]any, candidateCID, rootCID string) bool {
	if candidateCID == "" || candidateCID == rootCID {
		return false
	}
	visited := map[string]bool{candidateCID: true}
	cur := candidateCID
	for depth := 0; depth < 16; depth++ {
		rawSum, ok := sums[cur].(map[string]any)
		if !ok {
			return false
		}
		meta, ok := rawSum["trajectoryMetadata"].(map[string]any)
		if !ok {
			return false
		}
		if rID, _ := meta["rootConversationId"].(string); strings.TrimSpace(rID) == rootCID {
			return true
		}
		pID, _ := meta["parentConversationId"].(string)
		pID = strings.TrimSpace(pID)
		if pID == "" {
			return false
		}
		if pID == rootCID {
			return true
		}
		if visited[pID] {
			return false
		}
		visited[pID] = true
		cur = pID
	}
	return false
}

// classifyCLISessions enforces the single-root-session invariant while allowing a standalone CLI
// that spawned descendant subagent trajectories belonging to the same target root conversation.
// Any unrelated conversation in trajectorySummaries is counted in UnrelatedCount and blocks takeover.
func classifyCLISessions(sums map[string]any, targetCID string) cliSessionAnalysis {
	var out cliSessionAnalysis
	if sums == nil {
		return out
	}
	rawTarget, ok := sums[targetCID].(map[string]any)
	if !ok {
		return out
	}
	out.HasTarget = true
	out.TargetSummary = rawTarget
	if st, ok := rawTarget["status"].(string); ok {
		out.TargetStatus = strings.TrimSpace(st)
	}
	out.TargetSteps = syncer.ParseSummaryStepCount(rawTarget)

	for k, v := range sums {
		if k == targetCID {
			continue
		}
		subMap, _ := v.(map[string]any)
		subStatus := ""
		if subMap != nil {
			if st, ok := subMap["status"].(string); ok {
				subStatus = strings.TrimSpace(st)
			}
		}
		if !isDescendantTrajectory(sums, k, targetCID) {
			out.UnrelatedCount++
			if subStatus == "CASCADE_RUN_STATUS_IDLE" {
				out.UnrelatedIdleCIDs = append(out.UnrelatedIdleCIDs, k)
			} else {
				out.UnrelatedRunningCIDs = append(out.UnrelatedRunningCIDs, k)
			}
			continue
		}
		out.SubagentCIDs = append(out.SubagentCIDs, k)
		if subStatus != "CASCADE_RUN_STATUS_IDLE" {
			out.RunningSubagents = append(out.RunningSubagents, k)
		}
	}
	sort.Strings(out.UnrelatedRunningCIDs)
	sort.Strings(out.UnrelatedIdleCIDs)
	sort.Strings(out.SubagentCIDs)
	sort.Strings(out.RunningSubagents)
	return out
}

// countActiveUnrelatedSessions distinguishes genuinely co-hosted sessions on targetPID from
// historical project trajectory summaries that newer agy CLIs (e.g. 1.6.4+) include in
// GetAllCascadeTrajectories. Fail-Closed rules:
//   - Any non-IDLE unrelated trajectory always counts as active.
//   - Any ancestor of targetCID (attempting to take over a subagent directly) always counts as active.
//   - Any IDLE unrelated trajectory whose presence lock is held by targetPID (or whose lock ownership
//     cannot be verified) counts as active.
//   - Unrelated IDLE trajectories with no active presence lock (or locked only by another PID) are
//     historical summaries and do not block single-session CLI takeover.
func (c *Coordinator) countActiveUnrelatedSessions(sums map[string]any, targetCID string, targetPID int, analysis cliSessionAnalysis) int {
	if analysis.UnrelatedCount == 0 {
		return 0
	}
	active := len(analysis.UnrelatedRunningCIDs)
	if len(analysis.UnrelatedIdleCIDs) == 0 {
		return active
	}
	if strings.TrimSpace(c.presenceDir) == "" || targetPID <= 0 {
		return active + len(analysis.UnrelatedIdleCIDs)
	}
	for _, ucid := range analysis.UnrelatedIdleCIDs {
		if !IsValidCID(ucid) || isDescendantTrajectory(sums, targetCID, ucid) {
			active++
			continue
		}
		lp := filepath.Join(c.presenceDir, ucid+".lock")
		if !c.isPresenceLocked(lp) {
			continue
		}
		supported, owners := c.findLockOwners(lp, []int{targetPID})
		if !supported {
			active++
			continue
		}
		for _, pid := range owners {
			if pid == targetPID {
				active++
				break
			}
		}
	}
	return active
}

// Inspect executes Phase 1 of the takeover state machine.
func (c *Coordinator) Inspect(ctx context.Context, cid string) (int, map[string]any) {
	cidS := strings.TrimSpace(cid)
	if !IsValidCID(cidS) {
		return 400, map[string]any{"ok": false, "error": "invalid_cid", "block_reason": "invalid conversation ID"}
	}

	c.execMu.Lock()
	if c.execActive {
		c.execMu.Unlock()
		return 409, map[string]any{"ok": false, "error": "takeover_in_progress", "block_reason": "another takeover is currently in progress"}
	}
	epochBefore := c.execEpoch
	c.execMu.Unlock()

	select {
	case c.inspectSem <- struct{}{}:
		defer func() { <-c.inspectSem }()
	default:
		return 429, map[string]any{
			"ok":                      false,
			"error":                   "inspect_busy",
			"block_reason":            "too many concurrent inspect requests",
			"cooldown_remaining_secs": 1.0,
		}
	}

	return c.inspectInner(ctx, cidS, epochBefore)
}

func (c *Coordinator) inspectInner(ctx context.Context, cid string, epochBefore uint64) (int, map[string]any) {
	lp := c.lockPathForCID(cid)
	if !c.isPresenceLocked(lp) {
		return 200, map[string]any{
			"ok":           true,
			"cid":          cid,
			"lock_held":    false,
			"can_takeover": false,
			"owner_kind":   "none",
			"block_reason": "conversation lock is not currently held",
			"risk_level":   "none",
			"hub_impact":   c.buildHubImpact(cid, nil),
		}
	}

	hubPID := c.getHubPID()
	selfPID := os.Getpid()
	daemons := c.scanCLIDaemonFiles()
	byPID := make(map[int]*daemonFileInfo, len(daemons))
	osCands := make([]int, 0, len(daemons)+1)
	if hubPID > 0 {
		osCands = append(osCands, hubPID)
	}
	for i := range daemons {
		if prev, exists := byPID[daemons[i].PID]; !exists || daemons[i].MtimeNS > prev.MtimeNS {
			byPID[daemons[i].PID] = &daemons[i]
		}
		osCands = append(osCands, daemons[i].PID)
	}

	osSupported, osOwners := c.findLockOwners(lp, osCands)
	var extOwners []int
	hubInOwners := false
	for _, p := range osOwners {
		if p == hubPID || p == selfPID {
			if p == hubPID {
				hubInOwners = true
			}
			continue
		}
		extOwners = append(extOwners, p)
	}

	if osSupported && len(extOwners) == 0 && hubInOwners {
		return 200, map[string]any{
			"ok":           true,
			"cid":          cid,
			"lock_held":    false,
			"can_takeover": false,
			"owner_kind":   "hub_self",
			"block_reason": "locked by current Hub instance",
			"risk_level":   "none",
			"hub_impact":   c.buildHubImpact(cid, nil),
		}
	}

	var targetPID int
	var targetDaemon *daemonFileInfo
	if osSupported {
		if len(extOwners) == 0 {
			return 200, map[string]any{
				"ok":           true,
				"cid":          cid,
				"lock_held":    true,
				"can_takeover": false,
				"owner_kind":   "unknown",
				"block_reason": "unable to identify lock owner process",
				"risk_level":   "blocked",
				"hub_impact":   c.buildHubImpact(cid, nil),
			}
		}
		// On POSIX (/proc/locks, lsof), any multiple external lock owners must fail-closed.
		// On Windows (Restart Manager), a transient antivirus/indexer handle may appear alongside the CLI;
		// inspect every non-CLI PID and fail-closed if any extra owner is unverifiable, agy, or an IDE.
		var matchedCLIPIDs []int
		var extraNonCLIPIDs []int
		for _, p := range extOwners {
			if d := byPID[p]; d != nil && strings.EqualFold(d.SubclientType, "cli") && d.HTTPPort > 0 && d.HTTPPort <= 65535 && d.CSRFToken != "" {
				matchedCLIPIDs = append(matchedCLIPIDs, p)
			} else {
				extraNonCLIPIDs = append(extraNonCLIPIDs, p)
			}
		}
		if len(matchedCLIPIDs) > 1 {
			return 200, map[string]any{
				"ok":           true,
				"cid":          cid,
				"lock_held":    true,
				"can_takeover": false,
				"owner_kind":   "ambiguous_multi_owner",
				"block_reason": "multiple CLI processes hold this lock",
				"risk_level":   "blocked",
				"hub_impact":   c.buildHubImpact(cid, nil),
			}
		}
		if len(matchedCLIPIDs) == 1 {
			if len(extraNonCLIPIDs) > 0 {
				if runtime.GOOS != "windows" {
					return 200, map[string]any{
						"ok":           true,
						"cid":          cid,
						"lock_held":    true,
						"can_takeover": false,
						"owner_kind":   "ambiguous_multi_owner",
						"block_reason": "multiple external processes hold this lock",
						"risk_level":   "blocked",
						"hub_impact":   c.buildHubImpact(cid, nil),
					}
				}
				cliSrvPIDs := c.getCLIServerPIDs()
				for _, otherPID := range extraNonCLIPIDs {
					otherIdent := c.getProcessIdentity(otherPID)
					if !isBenignExtraOwner(otherIdent, cliSrvPIDs) {
						return 200, map[string]any{
							"ok":           true,
							"cid":          cid,
							"lock_held":    true,
							"can_takeover": false,
							"owner_kind":   "ambiguous_multi_owner",
							"block_reason": "multiple external processes (including another agy/IDE or unverifiable process) hold this lock",
							"risk_level":   "blocked",
							"hub_impact":   c.buildHubImpact(cid, nil),
						}
					}
				}
			}
			targetPID = matchedCLIPIDs[0]
			targetDaemon = byPID[targetPID]
		} else {
			if len(extOwners) > 1 {
				return 200, map[string]any{
					"ok":           true,
					"cid":          cid,
					"lock_held":    true,
					"can_takeover": false,
					"owner_kind":   "ambiguous_multi_owner",
					"block_reason": "multiple external processes hold this lock",
					"risk_level":   "blocked",
					"hub_impact":   c.buildHubImpact(cid, nil),
				}
			}
			targetPID = extOwners[0]
			targetDaemon = byPID[targetPID]
		}
	} else {
		// Fail-Closed: when OS lock ownership inspection is unavailable (e.g. unsupported FS or
		// unreadable /proc/locks), never fall back to daemon trajectory history summaries, which
		// can match an innocent CLI while an IDE/shared server actually holds the lock.
		return 200, map[string]any{
			"ok":           true,
			"cid":          cid,
			"lock_held":    true,
			"can_takeover": false,
			"owner_kind":   "os_lock_unsupported",
			"block_reason": "OS lock ownership inspection is unavailable; refusing takeover (fail-closed)",
			"risk_level":   "blocked",
			"hub_impact":   c.buildHubImpact(cid, nil),
		}
	}

	ident := c.getProcessIdentity(targetPID)
	ownerKind, blockReason := ClassifyProcessBloodline(ident, targetDaemon, hubPID, selfPID, c.getCLIServerPIDs())
	if ownerKind != "cli_standalone" {
		procName := ""
		if ident != nil {
			procName = ident.ExeName
		}
		return 200, map[string]any{
			"ok":           true,
			"cid":          cid,
			"lock_held":    true,
			"can_takeover": false,
			"owner_kind":   ownerKind,
			"block_reason": blockReason,
			"risk_level":   "blocked",
			"target_cli":   map[string]any{"pid": targetPID, "process_name": procName},
			"hub_impact":   c.buildHubImpact(cid, nil),
		}
	}

	if ident.CreateTime == "" {
		return 200, map[string]any{
			"ok": true, "cid": cid, "lock_held": true, "can_takeover": false,
			"owner_kind": "unverifiable_ctime", "block_reason": "cannot verify process creation time",
			"risk_level": "blocked", "target_cli": map[string]any{"pid": targetPID, "process_name": ident.ExeName},
			"hub_impact": c.buildHubImpact(cid, nil),
		}
	}

	resp, err := c.cliRPCPost(ctx, targetDaemon.HTTPPort, targetDaemon.CSRFToken, "GetAllCascadeTrajectories", map[string]any{})
	var sums map[string]any
	if err == nil {
		sums, _ = resp["trajectorySummaries"].(map[string]any)
	}
	if sums == nil {
		return 200, map[string]any{
			"ok": true, "cid": cid, "lock_held": true, "can_takeover": false,
			"owner_kind": "cli_rpc_unreachable", "block_reason": "target CLI RPC unreachable",
			"risk_level": "blocked", "target_cli": map[string]any{"pid": targetPID, "process_name": ident.ExeName},
			"hub_impact": c.buildHubImpact(cid, nil),
		}
	}
	analysis := classifyCLISessions(sums, cid)
	if !analysis.HasTarget {
		return 200, map[string]any{
			"ok": true, "cid": cid, "lock_held": true, "can_takeover": false,
			"owner_kind": "cli_rpc_unreachable", "block_reason": "target CLI does not host this conversation",
			"risk_level": "blocked", "target_cli": map[string]any{"pid": targetPID, "process_name": ident.ExeName},
			"hub_impact": c.buildHubImpact(cid, nil),
		}
	}
	targetStatus := analysis.TargetStatus
	isIdle := targetStatus == "CASCADE_RUN_STATUS_IDLE" && len(analysis.RunningSubagents) == 0
	effectiveStatus := targetStatus
	if targetStatus == "CASCADE_RUN_STATUS_IDLE" && len(analysis.RunningSubagents) > 0 {
		effectiveStatus = "CASCADE_RUN_STATUS_RUNNING"
	}
	targetSteps := analysis.TargetSteps

	activeUnrelated := c.countActiveUnrelatedSessions(sums, cid, targetPID, analysis)
	if activeUnrelated > 0 {
		totalRootSessions := 1 + activeUnrelated
		return 200, map[string]any{
			"ok": true, "cid": cid, "lock_held": true, "can_takeover": false,
			"owner_kind": "cli_multi_session", "block_reason": fmt.Sprintf("target CLI hosts %d independent sessions (only single-session CLI may be taken over)", totalRootSessions),
			"risk_level": "blocked",
			"target_cli": map[string]any{
				"pid":               targetPID,
				"process_name":      ident.ExeName,
				"cli_version":       targetDaemon.CLIVersion,
				"total_sessions":    totalRootSessions,
				"target_status":     effectiveStatus,
				"target_step_count": targetSteps,
				"is_idle":           isIdle,
			},
			"hub_impact": c.buildHubImpact(cid, targetSteps),
		}
	}
	riskLevel := "high"
	if isIdle {
		riskLevel = "low"
	}
	hubImpact := c.buildHubImpact(cid, targetSteps)

	// Re-check execEpoch before issuing confirm token.
	c.execMu.Lock()
	if c.execActive || c.execEpoch != epochBefore {
		c.execMu.Unlock()
		return 409, map[string]any{"ok": false, "error": "takeover_in_progress", "block_reason": "concurrent takeover state changed"}
	}
	c.execMu.Unlock()

	tokBytes := make([]byte, 24)
	_, _ = rand.Read(tokBytes)
	tok := "tk_" + base64.RawURLEncoding.EncodeToString(tokBytes)
	now := time.Now()
	hubLoaded, _ := hubImpact["hub_loaded_cid"].(bool)
	hubStale, _ := hubImpact["hub_stale_steps"].(int)

	entry := &confirmEntry{
		CID:           cid,
		PID:           targetPID,
		CreateTime:    ident.CreateTime,
		HTTPPort:      targetDaemon.HTTPPort,
		DaemonFile:    targetDaemon.File,
		CSRFToken:     targetDaemon.CSRFToken,
		Status:        effectiveStatus,
		StepCount:     targetSteps,
		TotalSessions: 1,
		HubLoadedCID:  hubLoaded,
		HubStaleSteps: hubStale,
		CreatedAt:     now,
		ExpiresAt:     now.Add(ConfirmTokenTTL),
	}

	c.tokenMu.Lock()
	for k, v := range c.tokens {
		if now.After(v.ExpiresAt) {
			delete(c.tokens, k)
		}
	}
	for len(c.tokens) >= MaxConfirmTokens {
		var oldestKey string
		var oldestTime time.Time
		for k, v := range c.tokens {
			if oldestKey == "" || v.CreatedAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.CreatedAt
			}
		}
		delete(c.tokens, oldestKey)
	}
	c.tokens[tok] = entry
	c.tokenMu.Unlock()

	return 200, map[string]any{
		"ok":                    true,
		"cid":                   cid,
		"lock_held":             true,
		"can_takeover":          true,
		"owner_kind":            "cli_standalone",
		"block_reason":          "",
		"risk_level":            riskLevel,
		"confirm_token":         tok,
		"token_expires_in_secs": int(ConfirmTokenTTL.Seconds()),
		"target_cli": map[string]any{
			"pid":               targetPID,
			"process_name":      ident.ExeName,
			"cli_version":       targetDaemon.CLIVersion,
			"total_sessions":    1,
			"subagent_count":    len(analysis.SubagentCIDs),
			"target_status":     effectiveStatus,
			"target_step_count": targetSteps,
			"is_idle":           isIdle,
		},
		"hub_impact": hubImpact,
	}
}

// Execute runs Phase 2 of the takeover state machine under a singleflight lock with single-use token consumption.
func (c *Coordinator) Execute(ctx context.Context, cid, confirmToken string, allowCancelRunning, forceHubRestart bool) (int, map[string]any) {
	cidS := strings.TrimSpace(cid)
	if !IsValidCID(cidS) {
		return 400, map[string]any{"ok": false, "error": "invalid_cid", "detail": "invalid conversation ID"}
	}
	tokS := strings.TrimSpace(confirmToken)
	if tokS == "" {
		return 400, map[string]any{"ok": false, "error": "invalid_confirm_token", "detail": "missing confirm_token"}
	}
	if len(tokS) > 128 {
		return 400, map[string]any{"ok": false, "error": "invalid_confirm_token", "detail": "confirm_token is invalid"}
	}

	c.execMu.Lock()
	if c.execActive {
		c.execMu.Unlock()
		return 409, map[string]any{"ok": false, "reason": "takeover_in_progress", "detail": "another takeover is already running"}
	}
	c.execActive = true
	c.execEpoch++
	c.execMu.Unlock()
	l1Invalidated := false
	cliStopped := false
	defer func() {
		c.execMu.Lock()
		c.execActive = false
		c.execMu.Unlock()
		if cliStopped && !l1Invalidated {
			c.InvalidateL1Cache()
		}
	}()

	// Validate token existence/expiry and 8s CID cooldown BEFORE consuming the single-use token,
	// so a 429 cooldown rejection does not waste a valid token.
	now := time.Now()
	c.tokenMu.Lock()
	if len(c.cidCooldown) > 64 {
		for k, ts := range c.cidCooldown {
			if now.Sub(ts) >= CIDSuccessCooldown*4 {
				delete(c.cidCooldown, k)
			}
		}
	}
	entry := c.tokens[tokS]
	if entry == nil || entry.CID != cidS || now.After(entry.ExpiresAt) {
		if entry != nil && now.After(entry.ExpiresAt) {
			delete(c.tokens, tokS)
		}
		c.tokenMu.Unlock()
		return 409, map[string]any{"ok": false, "reason": "stale_confirm_token", "detail": "confirm token expired or invalid; re-inspect required"}
	}
	lastSuccess := c.cidCooldown[cidS]
	if !lastSuccess.IsZero() {
		if rem := (CIDSuccessCooldown - now.Sub(lastSuccess)).Seconds(); rem > 0 {
			c.tokenMu.Unlock()
			return 429, map[string]any{
				"ok":                      false,
				"reason":                  "takeover_cooldown",
				"cooldown_remaining_secs": float64(int(rem*10+0.5)) / 10.0,
				"detail":                  "recent takeover cooldown active",
			}
		}
	}
	delete(c.tokens, tokS)
	c.tokenMu.Unlock()

	if c.cb.RestartStatus != nil {
		if reloading, _ := c.cb.RestartStatus(); reloading {
			return 409, map[string]any{"ok": false, "reason": "hub_restarting", "detail": "Hub is currently restarting"}
		}
	}
	if c.cb.HubState != nil {
		st := strings.TrimSpace(c.cb.HubState())
		if st == "soft_restarting" || st == "starting" || st == "restarting" {
			return 409, map[string]any{"ok": false, "reason": "hub_restarting", "detail": "Hub is currently starting or restarting"}
		}
		if st != "" && st != "running" {
			return 503, map[string]any{"ok": false, "reason": "hub_not_ready", "detail": "Hub is not ready"}
		}
	}
	// Pre-check Hub readiness BEFORE killing the CLI so we never leave the user stranded if Hub is down.
	if c.cb.GetHubPID != nil && c.getHubPID() <= 0 {
		return 503, map[string]any{"ok": false, "reason": "hub_not_ready", "detail": "Hub process is not running"}
	}

	// Capture daemon file lstat before termination for safe post-exit cleanup.
	preDaemonFI, _ := os.Lstat(entry.DaemonFile)

	// Terminate verified process with pre-kill lock ownership + RPC verification + takeover event receipt.
	var eventPath string
	preKill := func() (bool, string, map[string]any) {
		// Re-verify OS lock ownership immediately before termination (fail-closed if OS lock query
		// is unavailable so we never terminate entry.PID without proving it still holds the lock).
		sup, owners := c.findLockOwners(c.lockPathForCID(cidS), []int{entry.PID})
		if !sup {
			return false, "state_drifted", map[string]any{"detail": "OS lock ownership inspection unavailable before termination; refusing takeover"}
		}
		hubPID := c.getHubPID()
		selfPID := os.Getpid()
		entryStillOwns := false
		for _, op := range owners {
			if op == entry.PID {
				entryStillOwns = true
				continue
			}
			if op == hubPID || op == selfPID {
				continue
			}
			if runtime.GOOS != "windows" || !isBenignExtraOwner(c.getProcessIdentity(op), c.getCLIServerPIDs()) {
				return false, "state_drifted", map[string]any{"detail": "another process now holds the conversation lock; re-inspect required"}
			}
		}
		if !entryStillOwns {
			return false, "state_drifted", map[string]any{"detail": "target CLI no longer holds the conversation lock; re-inspect required"}
		}
		ok, reason, extra := c.finalVerifyAndQuiesce(ctx, entry, allowCancelRunning)
		if !ok {
			return false, reason, extra
		}
		eventPath = c.writeTakeoverEvent(entry.PID, entry.CID, entry.CreateTime)
		return true, "", nil
	}

	if c.isExternallyLocked(cidS, nil) {
		if !c.pidMatchesCreateTime(entry.PID, entry.CreateTime) {
			return 409, map[string]any{
				"ok":            false,
				"reason":        "stale_confirm_token",
				"cli_stopped":   false,
				"lock_released": false,
				"detail":        "target CLI process changed; re-inspect required",
			}
		}
		ok, reason, extra := c.terminatePID(entry.PID, entry.CreateTime, preKill)
		if !ok {
			c.removeTakeoverEvent(entry.PID, eventPath)
			if reason == "process_identity_mismatch" || reason == "stale_confirm_token" {
				reason = "stale_confirm_token"
			}
			out := map[string]any{"ok": false, "reason": reason, "cli_stopped": false, "lock_released": false}
			for k, v := range extra {
				out[k] = v
			}
			if d, ok := out["detail"].(string); !ok || strings.TrimSpace(d) == "" {
				out["detail"] = "takeover aborted before stopping CLI (" + reason + ")"
			}
			status := 503
			if reason == "stale_confirm_token" || reason == "state_drifted" || reason == "cli_running_requires_cancel" || reason == "cli_busy_timeout" {
				status = 409
			}
			return status, out
		}
		cliStopped = true
	}

	// Wait up to LockReleaseWait for external lock release (honoring ctx cancellation).
	released := false
	deadline := time.Now().Add(LockReleaseWait)
	for time.Now().Before(deadline) {
		if !c.isExternallyLocked(cidS, nil) {
			released = true
			break
		}
		select {
		case <-ctx.Done():
			deadline = time.Time{}
		case <-time.After(100 * time.Millisecond):
		}
	}
	if !released {
		_, owners := c.findLockOwners(c.lockPathForCID(cidS), nil)
		return 503, map[string]any{
			"ok":               false,
			"reason":           "lock_still_held",
			"cli_stopped":      cliStopped,
			"lock_released":    false,
			"remaining_owners": owners,
			"detail":           "external lock is still held after stopping CLI; retry or close the holding process",
		}
	}

	// Safe cleanup of stale daemon/cli_<port>.json (3-way check: PID dead + port refused + lstat unchanged).
	c.cleanupStaleDaemonFile(entry, preDaemonFI)

	// Invalidate L1 lock cache immediately after lock release and BEFORE RefreshAndInspect,
	// so concurrent /__agy_sync_status sees the unlock promptly and any fresh scan triggered by RefreshAndInspect is not wiped on return.
	c.InvalidateL1Cache()
	l1Invalidated = true

	if cliStopped {
		if c.notifyFn != nil {
			c.notifyFn(cidS, entry.PID)
		} else if c.desktopNotify.Load() {
			notifyDesktopTakeover(cidS, entry.PID)
		}
	}

	// Read fresh on-disk step count.
	dbSteps := syncer.ReadConvDBStepCount(filepath.Join(c.convsDir, cidS+".db"))

	// Explicitly pre-warm the target conversation before RefreshAndInspect when Hub has not loaded it yet,
	// so cold-start or beyond-top-N conversations are loaded cleanly instead of falling through unloaded.
	prewarmedTarget := false
	attemptedPrewarm := false
	if c.cb.PrewarmCID != nil && (!entry.HubLoadedCID || (c.cb.IsCIDLoaded != nil && !c.cb.IsCIDLoaded(cidS))) {
		attemptedPrewarm = true
		prewarmedTarget = c.cb.PrewarmCID(ctx, cidS)
	}

	// Trigger fast-path sync / refresh inspection.
	synced := 0
	if prewarmedTarget {
		synced = 1
	}
	hubBusyCount := 0
	refreshFailed := false
	refreshStaleCount := 0
	if c.cb.RefreshAndInspect != nil {
		res := c.cb.RefreshAndInspect(ctx)
		if v, ok := res["synced"].(int); ok {
			synced += v
		}
		if v, ok := res["hub_busy_count"].(int); ok {
			hubBusyCount = v
		}
		if v, ok := res["stale_count"].(int); ok {
			refreshStaleCount = v
		}
		if okVal, _ := res["ok"].(bool); !okVal {
			reason, _ := res["reason"].(string)
			if reason == "hub_not_ready" {
				return 503, map[string]any{
					"ok":            false,
					"reason":        "hub_not_ready",
					"cli_stopped":   cliStopped,
					"lock_released": true,
					"db_step_count": dbSteps,
					"detail":        "CLI lock released, but Hub is currently not ready; refresh shortly",
				}
			}
			refreshFailed = true
		}
	}

	hubLoaded := c.cb.IsCIDLoaded != nil && c.cb.IsCIDLoaded(cidS)
	var hubStep *int
	if c.cb.HubStepForCID != nil {
		hubStep = c.cb.HubStepForCID(cidS)
	}
	curSnapStale := 0
	if c.cb.SyncStatusSnapshot != nil {
		snap := c.cb.SyncStatusSnapshot(cidS)
		curSnapStale = snap.CurrentStaleSteps
		if refreshFailed && hubBusyCount == 0 {
			hubBusyCount = snap.HubBusyCount
		}
	}
	// Fail-Closed restart decision: restart if forced, if disk steps exceed hub steps, if inspect/sync observed stale steps
	// for this conversation, or if hub already loaded the CID and we could not prove freshness.
	stepsStale := hubLoaded && dbSteps != nil && (hubStep == nil || *dbSteps > *hubStep)
	knownStale := (hubLoaded || entry.HubLoadedCID) && (entry.HubStaleSteps > 0 || curSnapStale > 0)
	unverifiableFresh := hubLoaded && (dbSteps == nil || refreshFailed)
	needRestart := forceHubRestart || stepsStale || knownStale || unverifiableFresh

	// Fail-Closed: if Hub does not need a restart, has not loaded the conversation, and either
	// RefreshAndInspect failed (even if an earlier PrewarmCID succeeded before a session reset)
	// or PrewarmCID was attempted while IsCIDLoaded still reports unloaded, do not silently return 200.
	// When needRestart is true (e.g. force_hub_restart or knownStale), allow the restart path below.
	if !needRestart && !hubLoaded && (refreshFailed || (attemptedPrewarm && c.cb.IsCIDLoaded != nil)) {
		return 503, map[string]any{
			"ok":            false,
			"reason":        "sync_failed_after_unlock",
			"cli_stopped":   cliStopped,
			"lock_released": true,
			"db_step_count": dbSteps,
			"detail":        "CLI lock released, but syncing conversation into Hub failed; refresh shortly",
		}
	}

	if !needRestart || c.cb.RequestHubRestart == nil {
		c.recordCIDCooldown(cidS)
		if c.cb.TriggerSync != nil {
			c.cb.TriggerSync(true)
		}
		return 200, map[string]any{
			"ok":            true,
			"action":        "taken_over_without_restart",
			"cli_stopped":   cliStopped,
			"lock_released": true,
			"db_step_count": dbSteps,
			"synced":        synced,
		}
	}

	if hubBusyCount > 0 && !forceHubRestart {
		return 409, map[string]any{
			"ok":             false,
			"action":         "hub_busy_after_unlock",
			"reason":         "hub_busy",
			"cli_stopped":    cliStopped,
			"lock_released":  true,
			"db_step_count":  dbSteps,
			"hub_busy_count": hubBusyCount,
			"detail":         "CLI lock released, but Hub has active tasks; confirm force_hub_restart to proceed",
		}
	}

	ok, rsReason, rsCooldown := c.cb.RequestHubRestart()
	if !ok {
		if rsReason == "cooldown" {
			return 429, map[string]any{
				"ok":                      false,
				"action":                  "hub_cooldown_after_unlock",
				"reason":                  "cooldown",
				"cli_stopped":             cliStopped,
				"lock_released":           true,
				"db_step_count":           dbSteps,
				"cooldown_remaining_secs": rsCooldown,
				"detail":                  "Hub restart cooldown active",
			}
		}
		if rsReason == "restarting" {
			c.recordCIDCooldown(cidS)
			return 202, map[string]any{
				"ok":            true,
				"action":        "restarting_hub",
				"cli_stopped":   cliStopped,
				"lock_released": true,
				"db_step_count": dbSteps,
				"stale_count":   refreshStaleCount,
			}
		}
		if rsReason == "" {
			rsReason = "hub_restart_unavailable"
		}
		return 503, map[string]any{
			"ok":            false,
			"reason":        rsReason,
			"cli_stopped":   cliStopped,
			"lock_released": true,
			"db_step_count": dbSteps,
			"detail":        "CLI lock released, but Hub restart is currently unavailable; try refreshing manually",
		}
	}

	c.recordCIDCooldown(cidS)
	return 202, map[string]any{
		"ok":            true,
		"action":        "restarting_hub",
		"cli_stopped":   cliStopped,
		"lock_released": true,
		"db_step_count": dbSteps,
		"stale_count":   refreshStaleCount,
	}
}

func (c *Coordinator) recordCIDCooldown(cid string) {
	c.tokenMu.Lock()
	c.cidCooldown[cid] = time.Now()
	c.tokenMu.Unlock()
}

func (c *Coordinator) finalVerifyAndQuiesce(ctx context.Context, entry *confirmEntry, allowCancelRunning bool) (bool, string, map[string]any) {
	resp, err := c.cliRPCPost(ctx, entry.HTTPPort, entry.CSRFToken, "GetAllCascadeTrajectories", map[string]any{})
	if err != nil {
		slog.Warn("takeover final verify RPC failed", "cid", entry.CID, "pid", entry.PID, "error", config.RedactSecrets(err.Error()))
		return false, "cli_rpc_unreachable", map[string]any{"detail": "unable to reach target CLI RPC"}
	}
	sums, _ := resp["trajectorySummaries"].(map[string]any)
	analysis := classifyCLISessions(sums, entry.CID)
	if !analysis.HasTarget {
		return false, "state_drifted", map[string]any{"detail": "target CLI no longer holds conversation"}
	}
	if c.countActiveUnrelatedSessions(sums, entry.CID, entry.PID, analysis) > 0 {
		return false, "state_drifted", map[string]any{"detail": "target CLI session count drifted"}
	}
	actualStatus := analysis.TargetStatus
	if actualStatus == "CASCADE_RUN_STATUS_IDLE" && len(analysis.RunningSubagents) > 0 {
		actualStatus = "CASCADE_RUN_STATUS_RUNNING"
	}
	actualSteps := analysis.TargetSteps
	isIdle := analysis.TargetStatus == "CASCADE_RUN_STATUS_IDLE" && len(analysis.RunningSubagents) == 0

	if entry.Status == "CASCADE_RUN_STATUS_IDLE" && actualStatus != entry.Status {
		return false, "state_drifted", map[string]any{
			"expected_status": entry.Status,
			"actual_status":   actualStatus,
		}
	}
	if actualSteps == nil && entry.StepCount != nil {
		return false, "state_drifted", map[string]any{"detail": "step count became unverifiable"}
	}
	if entry.StepCount != nil && actualSteps != nil {
		if *actualSteps < *entry.StepCount {
			return false, "state_drifted", map[string]any{
				"expected_steps": *entry.StepCount,
				"actual_steps":   *actualSteps,
			}
		}
		// In IDLE (or when not authorized to cancel a running CLI), any forward step progress drifts from the inspected token!
		if (entry.Status == "CASCADE_RUN_STATUS_IDLE" || !allowCancelRunning) && *actualSteps != *entry.StepCount {
			return false, "state_drifted", map[string]any{
				"expected_status": entry.Status,
				"actual_status":   actualStatus,
				"expected_steps":  *entry.StepCount,
				"actual_steps":    *actualSteps,
			}
		}
	}

	if !isIdle {
		if !allowCancelRunning {
			return false, "cli_running_requires_cancel", map[string]any{"actual_status": actualStatus}
		}
		var toCancel []string
		if analysis.TargetStatus != "CASCADE_RUN_STATUS_IDLE" {
			toCancel = append(toCancel, entry.CID)
		}
		toCancel = append(toCancel, analysis.RunningSubagents...)
		for _, cidToCancel := range toCancel {
			if _, err := c.cliRPCPost(ctx, entry.HTTPPort, entry.CSRFToken, "CancelCascadeInvocation", map[string]any{"cascadeId": cidToCancel}); err != nil {
				slog.Warn("takeover cancel CLI task RPC failed", "cid", entry.CID, "pid", entry.PID, "error", config.RedactSecrets(err.Error()))
				return false, "cancel_rpc_failed", map[string]any{"detail": "failed to cancel running CLI task"}
			}
		}
		deadline := time.Now().Add(CancelWaitTimeout)
		idleReached := false
		var lastSteps *int
		// Cache the verified UnrelatedIdleCIDs set across 200ms cancel polls to avoid hammering
		// Restart Manager / lsof on every tick when the historical trajectory list has not changed.
		verifiedIdleKey := strings.Join(analysis.UnrelatedIdleCIDs, ",")
		for time.Now().Before(deadline) {
			timer := time.NewTimer(200 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return false, "cli_busy_timeout", map[string]any{"detail": "takeover cancelled while waiting for CLI to become idle"}
			case <-timer.C:
			}
			r2, err := c.cliRPCPost(ctx, entry.HTTPPort, entry.CSRFToken, "GetAllCascadeTrajectories", map[string]any{})
			if err != nil {
				if ctx.Err() != nil {
					return false, "cli_busy_timeout", map[string]any{"detail": "takeover cancelled while waiting for CLI to become idle"}
				}
				continue
			}
			s2, _ := r2["trajectorySummaries"].(map[string]any)
			a2 := classifyCLISessions(s2, entry.CID)
			if !a2.HasTarget {
				return false, "state_drifted", map[string]any{"detail": "target conversation disappeared during cancel"}
			}
			if len(a2.UnrelatedRunningCIDs) > 0 {
				return false, "state_drifted", map[string]any{"detail": "target CLI session count changed during cancel"}
			}
			curIdleKey := strings.Join(a2.UnrelatedIdleCIDs, ",")
			if curIdleKey != verifiedIdleKey {
				if c.countActiveUnrelatedSessions(s2, entry.CID, entry.PID, a2) > 0 {
					return false, "state_drifted", map[string]any{"detail": "target CLI session count changed during cancel"}
				}
				verifiedIdleKey = curIdleKey
			}
			if a2.TargetStatus == "CASCADE_RUN_STATUS_IDLE" && len(a2.RunningSubagents) == 0 {
				idleReached = true
				lastSteps = a2.TargetSteps
				break
			}
		}
		if !idleReached {
			return false, "cli_busy_timeout", map[string]any{"detail": "CLI did not become idle after cancel"}
		}
		// Fail-Closed PostCancelQuiet re-verification
		quietTimer := time.NewTimer(PostCancelQuiet)
		select {
		case <-ctx.Done():
			quietTimer.Stop()
			return false, "cli_busy_timeout", map[string]any{"detail": "takeover cancelled during post-cancel quiet window"}
		case <-quietTimer.C:
		}
		r3, err := c.cliRPCPost(ctx, entry.HTTPPort, entry.CSRFToken, "GetAllCascadeTrajectories", map[string]any{})
		if err != nil {
			slog.Warn("takeover post-cancel quiet verification RPC failed", "cid", entry.CID, "pid", entry.PID, "error", config.RedactSecrets(err.Error()))
			return false, "state_drifted", map[string]any{"detail": "post-cancel quiet verification failed"}
		}
		s3, _ := r3["trajectorySummaries"].(map[string]any)
		a3 := classifyCLISessions(s3, entry.CID)
		if !a3.HasTarget {
			return false, "state_drifted", map[string]any{"detail": "target conversation missing during quiet window"}
		}
		if c.countActiveUnrelatedSessions(s3, entry.CID, entry.PID, a3) > 0 {
			return false, "state_drifted", map[string]any{"detail": "target CLI session count drifted during quiet window"}
		}
		if a3.TargetStatus != "CASCADE_RUN_STATUS_IDLE" || len(a3.RunningSubagents) > 0 {
			return false, "cli_busy_timeout", map[string]any{"detail": "CLI resumed activity during quiet window"}
		}
		baseIdleSteps := 0
		if lastSteps != nil {
			baseIdleSteps = *lastSteps
		}
		curQuietSteps := 0
		if a3.TargetSteps != nil {
			curQuietSteps = *a3.TargetSteps
		}
		if curQuietSteps != baseIdleSteps {
			return false, "state_drifted", map[string]any{"detail": "step count changed during quiet window"}
		}
	}
	return true, "", nil
}

func (c *Coordinator) cleanupStaleDaemonFile(entry *confirmEntry, preFI os.FileInfo) {
	if entry == nil || entry.DaemonFile == "" || preFI == nil {
		return
	}
	if c.pidMatchesCreateTime(entry.PID, entry.CreateTime) {
		return
	}
	if entry.HTTPPort > 0 {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", entry.HTTPPort), 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
	}
	curFI, err := os.Lstat(entry.DaemonFile)
	if err != nil || isUnsafeLinkPath(entry.DaemonFile) || !curFI.Mode().IsRegular() || curFI.Size() > 64*1024 {
		return
	}
	if !os.SameFile(preFI, curFI) || curFI.ModTime().UnixNano() != preFI.ModTime().UnixNano() || curFI.Size() != preFI.Size() {
		return
	}
	f, openedFI, err := fsguard.OpenRegularNoFollow(entry.DaemonFile)
	if err != nil {
		return
	}
	var raw []byte
	var readErr error
	if os.SameFile(curFI, openedFI) && openedFI.Size() <= 64*1024 {
		raw, readErr = io.ReadAll(io.LimitReader(f, 64*1024+1))
	}
	_ = f.Close()
	if !os.SameFile(curFI, openedFI) || readErr != nil || len(raw) > 64*1024 {
		return
	}
	var parsed map[string]any
	if json.Unmarshal(raw, &parsed) != nil {
		return
	}
	subType, _ := parsed["subclientType"].(string)
	if intFromAny(parsed["pid"]) != entry.PID || !strings.EqualFold(subType, "cli") {
		return
	}
	_ = os.Remove(entry.DaemonFile)
}

func (c *Coordinator) writeTakeoverEvent(pid int, cid, createTime string) string {
	if c.eventsDir == "" || pid <= 0 {
		return ""
	}
	if isUnsafeLinkPath(c.eventsDir) {
		return ""
	}
	parentDir := filepath.Dir(c.eventsDir)
	if pfi, err := os.Lstat(parentDir); err == nil {
		if isUnsafeLinkPath(parentDir) || !pfi.IsDir() {
			return ""
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if fi, err := os.Lstat(c.eventsDir); err == nil {
		if isUnsafeLinkPath(c.eventsDir) || !fi.IsDir() {
			return ""
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err := os.MkdirAll(c.eventsDir, 0o700); err != nil {
		return ""
	}
	if fi, err := os.Lstat(c.eventsDir); err != nil || isUnsafeLinkPath(c.eventsDir) || !fi.IsDir() {
		return ""
	}
	// Lazily prune stale receipts older than 300s.
	if entries, err := os.ReadDir(c.eventsDir); err == nil {
		now := time.Now()
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			p := filepath.Join(c.eventsDir, e.Name())
			if fi, err := os.Lstat(p); err == nil && !isUnsafeLinkPath(p) {
				if now.Sub(fi.ModTime()).Seconds() > TakeoverEventMaxAgeSec {
					_ = os.Remove(p)
				}
			}
		}
	}

	target := filepath.Join(c.eventsDir, fmt.Sprintf("%d.json", pid))
	if _, err := os.Lstat(target); err == nil && isUnsafeLinkPath(target) {
		return ""
	}
	payload := map[string]any{
		"pid":         pid,
		"cid":         cid,
		"create_time": createTime,
		"reason":      "web_takeover",
		"at":          float64(time.Now().UnixNano()) / 1e9,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	if err := fsguard.AtomicWriteFile(target, data, 0o600); err != nil {
		slog.Debug("write takeover event failed", "error", err)
		return ""
	}
	return target
}

func (c *Coordinator) removeTakeoverEvent(pid int, eventPath string) {
	if c.eventsDir == "" || pid <= 0 || eventPath == "" {
		return
	}
	if fi, err := os.Lstat(c.eventsDir); err != nil || isUnsafeLinkPath(c.eventsDir) || !fi.IsDir() {
		return
	}
	cleanTarget := filepath.Clean(eventPath)
	expectedTarget := filepath.Clean(filepath.Join(c.eventsDir, fmt.Sprintf("%d.json", pid)))
	if cleanTarget != expectedTarget {
		return
	}
	if fi, err := os.Lstat(cleanTarget); err == nil && !isUnsafeLinkPath(cleanTarget) && fi.Mode().IsRegular() {
		_ = os.Remove(cleanTarget)
	}
}

// notifyDesktopTakeover sends a non-blocking parameterized desktop notification
// after a standalone CLI process is terminated (fire-and-forget, silent on failure).
func notifyDesktopTakeover(cid string, pid int) {
	if !IsValidCID(cid) || pid <= 0 {
		return
	}
	shortCID := cid[:8]
	title := "Antigravity session taken over by Web"
	body := fmt.Sprintf("Previous CLI (PID %d, session %s) exited cleanly and released the lock.", pid, shortCID)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		switch runtime.GOOS {
		case "windows":
			psExe := ""
			if sr := strings.TrimSpace(os.Getenv("SystemRoot")); sr != "" {
				cand := filepath.Join(sr, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
				if _, serr := os.Stat(cand); serr == nil {
					psExe = cand
				}
			}
			if psExe == "" {
				var err error
				psExe, err = exec.LookPath("powershell.exe")
				if err != nil {
					psExe, err = exec.LookPath("powershell")
					if err != nil {
						return
					}
				}
			}
			// Pass notification text via env vars and SecurityElement::Escape to prevent injection.
			ps := "$ErrorActionPreference='SilentlyContinue';" +
				"[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null;" +
				"[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null;" +
				"$t=[System.Security.SecurityElement]::Escape($env:AGY_NOTIFY_TITLE);" +
				"$b=[System.Security.SecurityElement]::Escape($env:AGY_NOTIFY_BODY);" +
				"$tpl='<toast><visual><binding template=\"ToastText02\"><text id=\"1\">'+$t+'</text><text id=\"2\">'+$b+'</text></binding></visual></toast>';" +
				"$xml=New-Object Windows.Data.Xml.Dom.XmlDocument;$xml.LoadXml($tpl);" +
				"$toast=[Windows.UI.Notifications.ToastNotification]::new($xml);" +
				"$appId='{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe';" +
				"[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast)"
			cmd := exec.CommandContext(ctx, psExe, "-NoProfile", "-NonInteractive", "-Command", ps)
			cmd.Env = append(os.Environ(), "AGY_NOTIFY_TITLE="+title, "AGY_NOTIFY_BODY="+body)
			configureNotifyCmd(cmd)
			_ = cmd.Run()
		case "darwin":
			osa, err := exec.LookPath("osascript")
			if err != nil {
				return
			}
			cmd := exec.CommandContext(
				ctx,
				osa,
				"-e", "on run argv",
				"-e", "display notification (item 2 of argv) with title (item 1 of argv)",
				"-e", "end run",
				"--",
				title,
				body,
			)
			_ = cmd.Run()
		default:
			if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
				return
			}
			notifyBin, err := exec.LookPath("notify-send")
			if err != nil {
				return
			}
			cmd := exec.CommandContext(ctx, notifyBin, "--", title, body)
			_ = cmd.Run()
		}
	}()
}
