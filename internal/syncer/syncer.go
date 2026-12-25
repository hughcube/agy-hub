package syncer

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/hughcube/agy-hub/internal/config"
)

const (
	retryCooldownSecs        = 60.0
	maxLoadPerCycle          = 20
	maxAttemptedEntries      = 500
	maxKnownLoaded           = 2000
	maxConvStepCache         = 500
	maxSessionConvBaseline   = 500
	maxStaleCIDsSnapshot     = 100
	triggerDebounce          = 500 * time.Millisecond
	homeRecentWindowSecs     = 24 * 3600.0
)

var (
	safeCIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	digitsRe  = regexp.MustCompile(`^\d+(?:\.\d+)?$`)
	tzSpaceRe = regexp.MustCompile(`\s+([+-]\d{2}:?\d{2}|Z)$`)
	fracRe    = regexp.MustCompile(`\.(\d+)`)

	errJSONDecode = errors.New("json decode error")
)

// AuthProvider is the minimal interface from proxy.AuthStore.
type AuthProvider interface {
	GetSession() string
	EnsureSessionToken(forceRefresh bool) string
}

type fileSig struct {
	mtimeNS int64
	size    int64
}

type convSig struct {
	db  fileSig
	wal fileSig
}

func (c convSig) isZero() bool {
	return c.db == (fileSig{}) && c.wal == (fileSig{})
}

func (c convSig) mtimeSecs() float64 {
	mt := c.db.mtimeNS
	if c.wal.mtimeNS > mt {
		mt = c.wal.mtimeNS
	}
	if mt <= 0 {
		return 0
	}
	return float64(mt) / 1e9
}

type trackedConvsSig struct {
	cnt    int
	maxMT  int64
	acc    uint64
	dirSig fileSig
}

type dbFullSig struct {
	db      fileSig
	wal     fileSig
	tracked trackedConvsSig
}

type dbStepInfo struct {
	steps  *int
	sortTS float64
}

type staleEntry struct {
	diff   int
	sortTS float64
}

type attemptRecord struct {
	rawTS string
	at    time.Time
}

type convStepCacheEntry struct {
	sig   convSig
	steps int
	order uint64
}

type baselineEntry struct {
	sig   convSig
	steps int
	order uint64
}

type candidateRow struct {
	cid   string
	pid   string
	rawTS string
}

// StatusSnapshot is written into state.json.
type StatusSnapshot struct {
	SyncLoaded     int      `json:"sync_loaded"`
	SyncLastAt     *float64 `json:"sync_last_at"`
	SyncLastError  string   `json:"sync_last_error"`
	SyncStaleCount int      `json:"sync_stale_count"`
}

// SyncStatusResponse is returned by /__agy_sync_status (partial fields merged with takeover/restart info).
type SyncStatusResponse struct {
	StaleCount        int            `json:"stale_count"`
	CurrentStaleSteps int            `json:"current_stale_steps"`
	OtherStaleCount   int            `json:"other_stale_count"`
	HubBusyCount      int            `json:"hub_busy_count"`
	StaleCIDs         map[string]int `json:"stale_cids"`
}

func statFileSig(path string) fileSig {
	st, err := os.Stat(path)
	if err != nil {
		return fileSig{}
	}
	return fileSig{mtimeNS: st.ModTime().UnixNano(), size: st.Size()}
}

func getConvDBSig(convsDir, cid string) convSig {
	return convSig{
		db:  statFileSig(filepath.Join(convsDir, cid+".db")),
		wal: statFileSig(filepath.Join(convsDir, cid+".db-wal")),
	}
}

func sqliteURI(path string, immutable bool) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	slashed := filepath.ToSlash(abs)
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	u := url.URL{Scheme: "file", Path: slashed}
	q := "mode=ro&_pragma=busy_timeout(1000)"
	if immutable {
		q += "&immutable=1"
	}
	u.RawQuery = q
	return u.String()
}

// ReadConvDBStepCountEx reads steps row count read-only from conversations/<cid>.db.
// Only falls back to immutable=1 when error is NOT locked/busy.
func ReadConvDBStepCountEx(dbPath string) (steps *int, usedImmutable bool) {
	if st, err := os.Stat(dbPath); err != nil || st.IsDir() {
		return nil, false
	}
	query := func(immutable bool) (*int, error) {
		db, err := sql.Open("sqlite", sqliteURI(dbPath, immutable))
		if err != nil {
			return nil, err
		}
		defer db.Close()
		db.SetMaxOpenConns(1)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		var cnt int64
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM steps").Scan(&cnt); err != nil {
			return nil, err
		}
		if cnt < 0 {
			return nil, nil
		}
		v := int(cnt)
		return &v, nil
	}
	n, err := query(false)
	if err == nil {
		return n, false
	}
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "locked") || strings.Contains(low, "busy") {
		return nil, false
	}
	n, err = query(true)
	if err == nil {
		return n, true
	}
	return nil, false
}

// ReadConvDBStepCount returns exact step count (nil if degraded to immutable or unavailable).
func ReadConvDBStepCount(dbPath string) *int {
	n, imm := ReadConvDBStepCountEx(dbPath)
	if imm {
		return nil
	}
	return n
}

func parseStepCountAny(v any) *int {
	if v == nil {
		return nil
	}
	switch x := v.(type) {
	case bool:
		return nil
	case int:
		if x >= 0 {
			r := x
			return &r
		}
	case int64:
		if x >= 0 {
			r := int(x)
			return &r
		}
	case float64:
		if !math.IsNaN(x) && !math.IsInf(x, 0) && x >= 0 && x <= float64(math.MaxInt64) && x == float64(int64(x)) {
			r := int(x)
			return &r
		}
	case json.Number:
		if i, err := x.Int64(); err == nil && i >= 0 {
			r := int(i)
			return &r
		}
	case string:
		s := strings.TrimSpace(x)
		if s != "" {
			if i, err := strconv.Atoi(s); err == nil && i >= 0 {
				return &i
			}
		}
	case []byte:
		s := strings.TrimSpace(string(x))
		if s != "" {
			if i, err := strconv.Atoi(s); err == nil && i >= 0 {
				return &i
			}
		}
	}
	return nil
}

func parseStepCount(v any) *int {
	return parseStepCountAny(v)
}

// ParseSummaryStepCount handles Proto3 JSON omission of 0-valued stepCount.
func ParseSummaryStepCount(summary map[string]any) *int {
	raw, exists := summary["stepCount"]
	if !exists || raw == nil {
		z := 0
		return &z
	}
	return parseStepCount(raw)
}

func isHubSummaryBusy(summary any) bool {
	m, ok := summary.(map[string]any)
	if !ok {
		return false
	}
	if st, _ := m["status"].(string); strings.TrimSpace(st) != "" && strings.TrimSpace(st) != "CASCADE_RUN_STATUS_IDLE" {
		return true
	}
	nfi, _ := m["notFullyIdle"].(bool)
	ha, _ := m["hasActivity"].(bool)
	return nfi && ha
}

func parseSQLiteUTC(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "0001-01-01") {
		return time.Time{}, false
	}
	if digitsRe.MatchString(s) {
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			if f > 1e12 {
				f /= 1000.0
			}
			sec := int64(f)
			nsec := int64((f - float64(sec)) * 1e9)
			return time.Unix(sec, nsec).UTC(), true
		}
	}
	s = tzSpaceRe.ReplaceAllString(s, "$1")
	s = fracRe.ReplaceAllStringFunc(s, func(m string) string {
		if len(m) > 10 {
			return m[:10]
		}
		return m
	})
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999-0700",
		"2006-01-02T15:04:05-0700",
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05.999999999-0700",
		"2006-01-02 15:04:05.999999999 -0700 MST",
		"2006-01-02 15:04:05.999999999 -0700",
		"2006-01-02 15:04:05.999999999 -07:00",
		"2006-01-02 15:04:05Z07:00",
		"2006-01-02 15:04:05-07:00",
		"2006-01-02 15:04:05-0700",
		"2006-01-02 15:04:05 -0700",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
	}
	for _, lay := range layouts {
		if t, err := time.Parse(lay, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// Supervisor periodically pre-warms external CLI sessions into `agy --hub` and tracks stale step deltas.
type Supervisor struct {
	cfg                *config.Config
	dbPath             string
	convsDir           string
	auth               AuthProvider
	onStateChange      func()
	onTrackedCIDsReady func([]string)
	localClient        *http.Client

	mu                 sync.Mutex
	syncMu             sync.Mutex
	wakeCh             chan struct{}
	cancel             context.CancelFunc
	doneCh             chan struct{}

	lastSession        string
	sessionStartedAt   float64
	lastDBSig          *dbFullSig
	knownLoaded        map[string]uint64
	lruClock           uint64
	attempted          map[string]attemptRecord
	lastTriggerAt      time.Time
	convStepCache      map[string]convStepCacheEntry
	sessionBaseline    map[string]baselineEntry

	loadedTotal        int
	lastSyncAt         *float64
	lastError          string
	lastQueryImmutable bool
	lastDBSteps        map[string]dbStepInfo
	staleByCID         map[string]staleEntry
	hubBusyCount       int
	trackedCIDsCache   []string
	loadedCIDsCache    map[string]bool
	hubStepsCache      map[string]int
}

func NewSupervisor(
	cfg *config.Config,
	paths *config.ResolvedPaths,
	auth AuthProvider,
	onStateChange func(),
	onTrackedCIDsReady func([]string),
) *Supervisor {
	return &Supervisor{
		cfg:                cfg,
		dbPath:             paths.SummaryDBFile,
		convsDir:           paths.ConversationsDir,
		auth:               auth,
		onStateChange:      onStateChange,
		onTrackedCIDsReady: onTrackedCIDsReady,
		localClient: &http.Client{
			Transport: &http.Transport{
				Proxy:             nil, // Bypass all system proxies for loopback RPC
				DisableKeepAlives: false,
			},
			Timeout: 10 * time.Second,
		},
		wakeCh:          make(chan struct{}, 1),
		knownLoaded:     map[string]uint64{},
		attempted:       map[string]attemptRecord{},
		convStepCache:   map[string]convStepCacheEntry{},
		sessionBaseline: map[string]baselineEntry{},
		lastDBSteps:     map[string]dbStepInfo{},
		staleByCID:      map[string]staleEntry{},
		loadedCIDsCache: map[string]bool{},
		hubStepsCache:   map[string]int{},
	}
}

func (s *Supervisor) StatusSnapshot() StatusSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return StatusSnapshot{
		SyncLoaded:     s.loadedTotal,
		SyncLastAt:     s.lastSyncAt,
		SyncLastError:  s.lastError,
		SyncStaleCount: len(s.staleByCID),
	}
}

func (s *Supervisor) SyncStatusSnapshot(cid string) SyncStatusResponse {
	cidS := strings.TrimSpace(cid)
	nowEpoch := float64(time.Now().UnixNano()) / 1e9

	s.mu.Lock()
	staleCopy := make(map[string]staleEntry, len(s.staleByCID))
	for k, v := range s.staleByCID {
		staleCopy[k] = v
	}
	hubBusy := s.hubBusyCount
	s.mu.Unlock()

	staleCount := len(staleCopy)
	currentStaleSteps := 0
	otherStaleCount := staleCount

	if cidS != "" {
		if hit, ok := staleCopy[cidS]; ok {
			currentStaleSteps = hit.diff
			otherStaleCount = max(0, staleCount-1)
		}
	} else {
		recentMax := 0
		recentCnt := 0
		for _, e := range staleCopy {
			if e.sortTS > 0 && (nowEpoch-e.sortTS) <= homeRecentWindowSecs {
				recentCnt++
				if e.diff > recentMax {
					recentMax = e.diff
				}
			}
		}
		currentStaleSteps = recentMax
		otherStaleCount = max(0, staleCount-recentCnt)
	}

	type kv struct {
		cid    string
		diff   int
		sortTS float64
	}
	items := make([]kv, 0, len(staleCopy))
	for k, v := range staleCopy {
		if len(k) <= 128 && safeCIDRe.MatchString(k) && v.diff > 0 {
			items = append(items, kv{k, v.diff, v.sortTS})
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].sortTS != items[j].sortTS {
			return items[i].sortTS > items[j].sortTS
		}
		if items[i].diff != items[j].diff {
			return items[i].diff > items[j].diff
		}
		return items[i].cid < items[j].cid
	})
	if len(items) > maxStaleCIDsSnapshot {
		items = items[:maxStaleCIDsSnapshot]
	}
	staleCIDs := make(map[string]int, len(items))
	for _, it := range items {
		staleCIDs[it.cid] = it.diff
	}
	if cidS != "" {
		if _, ok := staleCIDs[cidS]; !ok {
			if hit, ok := staleCopy[cidS]; ok && len(cidS) <= 128 && safeCIDRe.MatchString(cidS) && hit.diff > 0 {
				staleCIDs[cidS] = hit.diff
			}
		}
	}

	return SyncStatusResponse{
		StaleCount:        staleCount,
		CurrentStaleSteps: currentStaleSteps,
		OtherStaleCount:   otherStaleCount,
		HubBusyCount:      hubBusy,
		StaleCIDs:         staleCIDs,
	}
}

func (s *Supervisor) TrackedCIDsSnapshot(limit int) []string {
	s.mu.Lock()
	cached := s.trackedCIDsCache
	s.mu.Unlock()
	if limit <= 0 || len(cached) == 0 {
		return nil
	}
	if limit > len(cached) {
		limit = len(cached)
	}
	out := make([]string, limit)
	copy(out, cached[:limit])
	return out
}

func (s *Supervisor) IsCIDLoaded(cid string) bool {
	if cid == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadedCIDsCache[cid]
}

func (s *Supervisor) HubStepForCID(cid string) *int {
	if cid == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.hubStepsCache[cid]; ok {
		r := v
		return &r
	}
	return nil
}

func (s *Supervisor) TriggerNow(bypassDebounce bool) {
	now := time.Now()
	s.mu.Lock()
	if !bypassDebounce && now.Sub(s.lastTriggerAt) < triggerDebounce {
		s.mu.Unlock()
		return
	}
	s.lastTriggerAt = now
	s.mu.Unlock()
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

func (s *Supervisor) updateHubStepsCache(summaries map[string]any) {
	m := make(map[string]int, len(summaries))
	for k, v := range summaries {
		if sm, ok := v.(map[string]any); ok {
			if sc := ParseSummaryStepCount(sm); sc != nil {
				m[k] = *sc
			}
		}
	}
	s.mu.Lock()
	s.hubStepsCache = m
	s.mu.Unlock()
}

func (s *Supervisor) publishTrackedCIDsSnapshot() {
	s.mu.Lock()
	staleCopy := make(map[string]staleEntry, len(s.staleByCID))
	for k, v := range s.staleByCID {
		staleCopy[k] = v
	}
	s.mu.Unlock()

	type kv struct {
		cid string
		ts  float64
		d   int
	}
	var staleList []kv
	for k, v := range staleCopy {
		staleList = append(staleList, kv{k, v.sortTS, v.diff})
	}
	sort.Slice(staleList, func(i, j int) bool {
		if staleList[i].ts != staleList[j].ts {
			return staleList[i].ts > staleList[j].ts
		}
		if staleList[i].d != staleList[j].d {
			return staleList[i].d > staleList[j].d
		}
		return staleList[i].cid < staleList[j].cid
	})

	var recentDB []kv
	for k, v := range s.lastDBSteps {
		recentDB = append(recentDB, kv{k, v.sortTS, 0})
	}
	sort.Slice(recentDB, func(i, j int) bool {
		if recentDB[i].ts != recentDB[j].ts {
			return recentDB[i].ts > recentDB[j].ts
		}
		return recentDB[i].cid < recentDB[j].cid
	})

	type lk struct {
		cid string
		ord uint64
	}
	loadedList := make([]lk, 0, len(s.knownLoaded))
	loadedSet := make(map[string]bool, len(s.knownLoaded))
	for k, ord := range s.knownLoaded {
		loadedList = append(loadedList, lk{k, ord})
		loadedSet[k] = true
	}
	sort.Slice(loadedList, func(i, j int) bool { return loadedList[i].ord > loadedList[j].ord })

	out := make([]string, 0, 256)
	seen := map[string]bool{}
	add := func(cid string) {
		if cid == "" || seen[cid] || len(out) >= 256 {
			return
		}
		seen[cid] = true
		out = append(out, cid)
	}
	for _, x := range staleList {
		add(x.cid)
	}
	for _, x := range recentDB {
		add(x.cid)
	}
	for _, x := range loadedList {
		add(x.cid)
	}

	s.mu.Lock()
	changed := len(out) != len(s.trackedCIDsCache)
	if !changed {
		for i := range out {
			if out[i] != s.trackedCIDsCache[i] {
				changed = true
				break
			}
		}
	}
	s.trackedCIDsCache = out
	s.loadedCIDsCache = loadedSet
	s.mu.Unlock()

	if changed && len(out) > 0 && s.onTrackedCIDsReady != nil {
		cp := make([]string, len(out))
		copy(cp, out)
		s.onTrackedCIDsReady(cp)
	}
}

func (s *Supervisor) currentDBSig() dbFullSig {
	dirSig := statFileSig(s.convsDir)
	var tc trackedConvsSig
	tc.dirSig = dirSig
	if dirSig != (fileSig{}) && len(s.knownLoaded) > 0 {
		for cid := range s.knownLoaded {
			if strings.Contains(cid, "..") || !safeCIDRe.MatchString(cid) {
				continue
			}
			cs := getConvDBSig(s.convsDir, cid)
			if cs.isZero() {
				continue
			}
			tc.cnt++
			mt := cs.db.mtimeNS
			if cs.wal.mtimeNS > mt {
				mt = cs.wal.mtimeNS
			}
			if mt > tc.maxMT {
				tc.maxMT = mt
			}
			tc.acc ^= uint64(cs.db.mtimeNS)*1099511628211 ^ uint64(cs.db.size)*1469598103934665603 ^ uint64(cs.wal.mtimeNS) ^ uint64(cs.wal.size)
		}
	}
	return dbFullSig{
		db:      statFileSig(s.dbPath),
		wal:     statFileSig(s.dbPath + "-wal"),
		tracked: tc,
	}
}

func (s *Supervisor) setSessionBaseline(cid string, sig convSig, steps int) {
	s.lruClock++
	s.sessionBaseline[cid] = baselineEntry{sig: sig, steps: steps, order: s.lruClock}
	if len(s.sessionBaseline) > maxSessionConvBaseline {
		var oldestKey string
		var oldestOrd uint64 = ^uint64(0)
		for k, v := range s.sessionBaseline {
			if v.order < oldestOrd {
				oldestOrd = v.order
				oldestKey = k
			}
		}
		delete(s.sessionBaseline, oldestKey)
	}
}

func (s *Supervisor) getCachedConvSteps(cid string, sig convSig) *int {
	if hit, ok := s.convStepCache[cid]; ok && hit.sig == sig {
		s.lruClock++
		hit.order = s.lruClock
		s.convStepCache[cid] = hit
		v := hit.steps
		return &v
	}
	steps, imm := ReadConvDBStepCountEx(filepath.Join(s.convsDir, cid+".db"))
	if imm || steps == nil {
		return nil
	}
	s.lruClock++
	s.convStepCache[cid] = convStepCacheEntry{sig: sig, steps: *steps, order: s.lruClock}
	if len(s.convStepCache) > maxConvStepCache {
		var oldestKey string
		var oldestOrd uint64 = ^uint64(0)
		for k, v := range s.convStepCache {
			if v.order < oldestOrd {
				oldestOrd = v.order
				oldestKey = k
			}
		}
		delete(s.convStepCache, oldestKey)
	}
	return steps
}

func (s *Supervisor) computeStaleWithConvDBs(summaries map[string]any, dbSteps map[string]dbStepInfo) (map[string]staleEntry, int) {
	staleMap := map[string]staleEntry{}
	busyCount := 0
	for cidS, rawSum := range summaries {
		isBusy := isHubSummaryBusy(rawSum)
		if isBusy {
			busyCount++
		}
		sum, ok := rawSum.(map[string]any)
		if !ok {
			continue
		}
		hubStepPtr := ParseSummaryStepCount(sum)
		if hubStepPtr == nil {
			continue
		}
		hubStep := *hubStepPtr
		dbInfo, hasDB := dbSteps[cidS]
		var sumDBStep *int
		var sumSortTS float64
		if hasDB {
			sumDBStep = dbInfo.steps
			sumSortTS = dbInfo.sortTS
		}

		effHubStep := hubStep
		bestDiff := 0
		bestTS := sumSortTS

		if !isBusy && !strings.Contains(cidS, "..") && safeCIDRe.MatchString(cidS) {
			cs := getConvDBSig(s.convsDir, cidS)
			if !cs.isZero() {
				convMtime := cs.mtimeSecs()
				var hubModTS float64
				if lm, _ := sum["lastModifiedTime"].(string); lm != "" {
					if dt, ok := parseSQLiteUTC(lm); ok {
						hubModTS = float64(dt.UnixNano()) / 1e9
					}
				}
				base, hasBase := s.sessionBaseline[cidS]
				if !hasBase {
					modifiedAfter := s.sessionStartedAt > 0 && convMtime > s.sessionStartedAt+0.5 && (hubModTS == 0 || convMtime > hubModTS+0.5)
					if modifiedAfter {
						if csSteps := s.getCachedConvSteps(cidS, cs); csSteps != nil {
							s.setSessionBaseline(cidS, convSig{}, hubStep)
							if *csSteps > hubStep {
								bestDiff = *csSteps - hubStep
								if convMtime > bestTS {
									bestTS = convMtime
								}
							}
						}
					} else {
						baseSteps := hubStep
						baselineOK := true
						if s.sessionStartedAt > 0 && convMtime <= s.sessionStartedAt && hubModTS > 0 && convMtime > hubModTS+1.0 {
							csSteps := s.getCachedConvSteps(cidS, cs)
							if csSteps == nil {
								baselineOK = false
							} else if *csSteps > baseSteps {
								baseSteps = *csSteps
							}
						} else if s.sessionStartedAt > 0 && convMtime > s.sessionStartedAt && (hubModTS == 0 || convMtime > hubModTS+0.5) {
							baselineOK = false
							if csSteps := s.getCachedConvSteps(cidS, cs); csSteps != nil {
								s.setSessionBaseline(cidS, convSig{}, hubStep)
								if *csSteps > hubStep {
									bestDiff = *csSteps - hubStep
									if convMtime > bestTS {
										bestTS = convMtime
									}
								}
							}
						}
						if baselineOK {
							s.setSessionBaseline(cidS, cs, baseSteps)
						}
						if baseSteps > effHubStep {
							effHubStep = baseSteps
						}
					}
				} else {
					s.lruClock++
					base.order = s.lruClock
					s.sessionBaseline[cidS] = base
					if base.steps > effHubStep {
						effHubStep = base.steps
					}
					if cs != base.sig {
						if csSteps := s.getCachedConvSteps(cidS, cs); csSteps != nil {
							if *csSteps > effHubStep {
								bestDiff = *csSteps - effHubStep
								if convMtime > bestTS {
									bestTS = convMtime
								}
							} else if hubStep >= *csSteps {
								s.setSessionBaseline(cidS, cs, hubStep)
								effHubStep = hubStep
							}
						}
					}
				}
			}
		}

		if sumDBStep != nil && *sumDBStep > effHubStep {
			d := *sumDBStep - effHubStep
			if d > bestDiff {
				bestDiff = d
			}
			if sumSortTS > bestTS {
				bestTS = sumSortTS
			}
		}
		if bestDiff > 0 {
			staleMap[cidS] = staleEntry{diff: bestDiff, sortTS: bestTS}
		}
	}
	return staleMap, busyCount
}

func classifyRPCErr(code int, err error) string {
	if code >= 400 {
		return fmt.Sprintf("http_%d", code)
	}
	if errors.Is(err, errJSONDecode) {
		return "json_decode_error"
	}
	if code > 0 {
		return fmt.Sprintf("http_%d", code)
	}
	return "rpc_error"
}

func (s *Supervisor) rpcPost(ctx context.Context, method string, payload map[string]any, session string, timeout time.Duration) (map[string]any, int, error) {
	hp := config.FormatHostPort(config.DialHost(s.cfg.HubHost), s.cfg.HubPort)
	u := fmt.Sprintf("http://%s/exa.language_server_pb.LanguageServerService/%s", hp, method)
	body, _ := json.Marshal(payload)
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Host = fmt.Sprintf("localhost:%d", s.cfg.HubPort)
	req.Header.Set("Origin", fmt.Sprintf("http://localhost:%d", s.cfg.HubPort))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-codeium-csrf-token", session)

	resp, err := s.localClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode >= 400 {
		return nil, resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]any{}, resp.StatusCode, nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("%w: %v", errJSONDecode, err)
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, resp.StatusCode, nil
}

// rpcPostDiscard posts an RPC request and streams/discards the response body without JSON decoding.
// Used for pre-warming large conversations (>16MB) so they never trigger truncation errors or memory spikes.
func (s *Supervisor) rpcPostDiscard(ctx context.Context, method string, payload map[string]any, session string, timeout time.Duration) (int, error) {
	hp := config.FormatHostPort(config.DialHost(s.cfg.HubHost), s.cfg.HubPort)
	u := fmt.Sprintf("http://%s/exa.language_server_pb.LanguageServerService/%s", hp, method)
	body, _ := json.Marshal(payload)
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Host = fmt.Sprintf("localhost:%d", s.cfg.HubPort)
	req.Header.Set("Origin", fmt.Sprintf("http://localhost:%d", s.cfg.HubPort))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-codeium-csrf-token", session)

	resp, err := s.localClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 400 {
		return resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

func (s *Supervisor) queryCandidates() ([]candidateRow, bool, error) {
	s.lastQueryImmutable = false
	s.lastDBSteps = map[string]dbStepInfo{}
	if st, err := os.Stat(s.dbPath); err != nil || st.IsDir() {
		return nil, false, nil
	}

	where := "FROM conversation_summaries WHERE project_id IS NOT NULL AND project_id != '' AND project_id != 'outside-of-project'"
	if !s.cfg.Sync.IncludeDefaultCLI {
		where += " AND project_id != 'default-cli-project'"
	}
	sqlWithSteps := "SELECT conversation_id, project_id, last_modified_time, step_count " + where
	sqlLegacy := "SELECT conversation_id, project_id, last_modified_time " + where

	type rawRow struct {
		cid   string
		pid   string
		rawTS string
		steps *int
	}

	fetch := func(immutable bool) ([]rawRow, error) {
		db, err := sql.Open("sqlite", sqliteURI(s.dbPath, immutable))
		if err != nil {
			return nil, err
		}
		defer db.Close()
		db.SetMaxOpenConns(1)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		hasSteps := true
		rows, err := db.QueryContext(ctx, sqlWithSteps)
		if err != nil && strings.Contains(strings.ToLower(err.Error()), "no such column") {
			hasSteps = false
			rows, err = db.QueryContext(ctx, sqlLegacy)
		}
		if err != nil {
			return nil, err
		}
		defer rows.Close()

		var out []rawRow
		for rows.Next() {
			var cid, pid, rawTS sql.NullString
			var rawSteps any
			if hasSteps {
				if err := rows.Scan(&cid, &pid, &rawTS, &rawSteps); err != nil {
					continue
				}
			} else {
				if err := rows.Scan(&cid, &pid, &rawTS); err != nil {
					continue
				}
			}
			if !cid.Valid || !pid.Valid || cid.String == "" || pid.String == "" {
				continue
			}
			var sp *int
			if hasSteps {
				sp = parseStepCountAny(rawSteps)
			}
			out = append(out, rawRow{cid: cid.String, pid: pid.String, rawTS: rawTS.String, steps: sp})
		}
		return out, rows.Err()
	}

	rawRows, err := fetch(false)
	if err != nil {
		low := strings.ToLower(err.Error())
		if strings.Contains(low, "locked") || strings.Contains(low, "busy") || errors.Is(err, context.DeadlineExceeded) {
			return nil, false, err
		}
		s.lastQueryImmutable = true
		rawRows, err = fetch(true)
		if err != nil {
			return nil, false, err
		}
	}

	var cutoff time.Time
	hasCutoff := s.cfg.Sync.LookbackDays > 0
	if hasCutoff {
		cutoff = time.Now().UTC().AddDate(0, 0, -s.cfg.Sync.LookbackDays)
	}
	nowEpoch := float64(time.Now().UnixNano()) / 1e9
	hasPendingEmpty := false

	type parsed struct {
		sortTS float64
		cid    string
		pid    string
		rawTS  string
		steps  *int
	}
	var list []parsed
	for _, r := range rawRows {
		if strings.Contains(r.cid, "..") || !safeCIDRe.MatchString(r.cid) {
			continue
		}
		dt, okDT := parseSQLiteUTC(r.rawTS)
		if hasCutoff && (!okDT || dt.Before(cutoff)) {
			continue
		}
		convPath := filepath.Join(s.convsDir, r.cid+".db")
		st, err := os.Stat(convPath)
		if err != nil || st.IsDir() || st.Size() == 0 {
			if okDT && (nowEpoch-float64(dt.UnixNano())/1e9) <= 300.0 {
				hasPendingEmpty = true
			}
			continue
		}
		var sortTS float64
		if okDT {
			sortTS = float64(dt.UnixNano()) / 1e9
		}
		list = append(list, parsed{sortTS: sortTS, cid: r.cid, pid: r.pid, rawTS: r.rawTS, steps: r.steps})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].sortTS > list[j].sortTS })
	if len(list) > 200 {
		list = list[:200]
	}

	cands := make([]candidateRow, 0, len(list))
	for _, x := range list {
		s.lastDBSteps[x.cid] = dbStepInfo{steps: x.steps, sortTS: x.sortTS}
		cands = append(cands, candidateRow{cid: x.cid, pid: x.pid, rawTS: x.rawTS})
	}
	s.publishTrackedCIDsSnapshot()
	return cands, hasPendingEmpty, nil
}

func (s *Supervisor) markLoaded(cid string) {
	s.lruClock++
	s.knownLoaded[cid] = s.lruClock
	if len(s.knownLoaded) > maxKnownLoaded {
		var oldestKey string
		var oldestOrd uint64 = ^uint64(0)
		for k, v := range s.knownLoaded {
			if v < oldestOrd {
				oldestOrd = v
				oldestKey = k
			}
		}
		delete(s.knownLoaded, oldestKey)
	}
	s.publishTrackedCIDsSnapshot()
}

func (s *Supervisor) resetCacheForNewSession(session string) {
	s.lastSession = session
	s.sessionStartedAt = float64(time.Now().UnixNano()) / 1e9
	s.lastDBSig = nil
	s.knownLoaded = map[string]uint64{}
	s.attempted = map[string]attemptRecord{}
	s.sessionBaseline = map[string]baselineEntry{}

	s.mu.Lock()
	changed := len(s.staleByCID) > 0
	s.staleByCID = map[string]staleEntry{}
	s.hubBusyCount = 0
	s.trackedCIDsCache = nil
	s.loadedCIDsCache = map[string]bool{}
	s.hubStepsCache = map[string]int{}
	s.mu.Unlock()
	if changed && s.onStateChange != nil {
		s.onStateChange()
	}
}

func (s *Supervisor) updateStaleIfSameSession(expectedSession string, staleMap map[string]staleEntry, busyCount int) bool {
	if s.auth.GetSession() != expectedSession {
		return false
	}
	s.mu.Lock()
	changed := len(s.staleByCID) != len(staleMap)
	s.staleByCID = staleMap
	s.hubBusyCount = busyCount
	s.mu.Unlock()
	s.publishTrackedCIDsSnapshot()
	if changed && s.onStateChange != nil {
		s.onStateChange()
	}
	return true
}

func (s *Supervisor) setError(msg string) {
	s.mu.Lock()
	changed := s.lastError != msg
	s.lastError = msg
	s.mu.Unlock()
	if changed && s.onStateChange != nil {
		s.onStateChange()
	}
}

func (s *Supervisor) pruneAttempted() {
	if len(s.attempted) <= maxAttemptedEntries {
		return
	}
	for cid := range s.attempted {
		if _, loaded := s.knownLoaded[cid]; loaded {
			delete(s.attempted, cid)
		}
	}
	if len(s.attempted) <= maxAttemptedEntries {
		return
	}
	type kv struct {
		cid string
		at  time.Time
	}
	var all []kv
	for k, v := range s.attempted {
		all = append(all, kv{k, v.at})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].at.After(all[j].at) })
	for _, x := range all[maxAttemptedEntries:] {
		delete(s.attempted, x.cid)
	}
}

// SyncOnce executes a single incremental sync cycle and returns the number of newly pre-warmed sessions.
func (s *Supervisor) SyncOnce(ctx context.Context, force bool) int {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	return s.syncOnceLocked(ctx, force)
}

func (s *Supervisor) syncOnceLocked(ctx context.Context, force bool) int {
	session := s.auth.GetSession()
	if session == "" {
		return 0
	}
	if session != s.lastSession {
		s.resetCacheForNewSession(session)
		force = true
	}
	sig := s.currentDBSig()
	if sig.db == (fileSig{}) && sig.wal == (fileSig{}) {
		return 0
	}

	now := time.Now()
	hasDueRetry := false
	for cid, rec := range s.attempted {
		if _, loaded := s.knownLoaded[cid]; !loaded && now.Sub(rec.at).Seconds() >= retryCooldownSecs {
			hasDueRetry = true
			break
		}
	}
	s.mu.Lock()
	hubWasBusy := s.hubBusyCount > 0
	s.mu.Unlock()
	if !force && s.lastDBSig != nil && *s.lastDBSig == sig && !hasDueRetry && !hubWasBusy {
		return 0
	}

	candidates, hasPendingEmpty, err := s.queryCandidates()
	if err != nil {
		slog.Debug("read-only summary db query failed", "error", err)
		s.setError("sqlite: " + err.Error())
		return 0
	}

	candSet := make(map[string]bool, len(candidates))
	for _, c := range candidates {
		candSet[c.cid] = true
	}
	for cid, rec := range s.attempted {
		if !candSet[cid] && now.Sub(rec.at).Seconds() >= retryCooldownSecs {
			delete(s.attempted, cid)
		}
	}

	var pending []candidateRow
	for _, c := range candidates {
		if _, loaded := s.knownLoaded[c.cid]; loaded {
			continue
		}
		if prev, ok := s.attempted[c.cid]; ok && prev.rawTS == c.rawTS && now.Sub(prev.at).Seconds() < retryCooldownSecs {
			continue
		}
		pending = append(pending, c)
	}

	usedImmutable := s.lastQueryImmutable
	dbSteps := make(map[string]dbStepInfo, len(s.lastDBSteps))
	hasAnyStep := false
	for k, v := range s.lastDBSteps {
		dbSteps[k] = v
		if v.steps != nil {
			hasAnyStep = true
		}
	}
	needStaleCheck := (hasAnyStep || len(s.knownLoaded) > 0 || hubWasBusy) && !usedImmutable && (len(candidates) > 0 || len(s.knownLoaded) > 0 || hubWasBusy)

	if len(pending) == 0 && !needStaleCheck {
		if !hasPendingEmpty && !usedImmutable && s.auth.GetSession() == session {
			sigCopy := sig
			s.lastDBSig = &sigCopy
		}
		if s.auth.GetSession() == session {
			s.setError("")
		}
		return 0
	}

	resp, code, err := s.rpcPost(ctx, "GetAllCascadeTrajectories", map[string]any{}, session, 10*time.Second)
	if err != nil {
		if code == 401 || code == 403 {
			s.auth.EnsureSessionToken(true)
		}
		s.setError(classifyRPCErr(code, err))
		return 0
	}

	if summaries, ok := resp["trajectorySummaries"].(map[string]any); ok {
		if s.auth.GetSession() == session && session == s.lastSession {
			s.updateHubStepsCache(summaries)
			for k := range summaries {
				s.markLoaded(k)
			}
			if !usedImmutable {
				staleMap, busyCount := s.computeStaleWithConvDBs(summaries, dbSteps)
				s.updateStaleIfSameSession(session, staleMap, busyCount)
			}
		}
	}

	var toLoad []candidateRow
	for _, c := range pending {
		if _, loaded := s.knownLoaded[c.cid]; !loaded {
			toLoad = append(toLoad, c)
		}
	}
	if len(toLoad) == 0 {
		if !hasPendingEmpty && !usedImmutable && s.auth.GetSession() == session {
			sigCopy := sig
			s.lastDBSig = &sigCopy
		}
		if s.auth.GetSession() == session {
			s.setError("")
		}
		return 0
	}

	var loadedIDs []string
	lastBatchErr := ""
	interrupted := false
	deadline := time.Now().Add(25 * time.Second)
	limit := min(len(toLoad), maxLoadPerCycle)

	for _, c := range toLoad[:limit] {
		if ctx.Err() != nil || time.Now().After(deadline) {
			interrupted = true
			break
		}
		liveSess := s.auth.GetSession()
		if liveSess == "" || liveSess != session {
			interrupted = true
			break
		}
		s.attempted[c.cid] = attemptRecord{rawTS: c.rawTS, at: time.Now()}
		code, err := s.rpcPostDiscard(ctx, "GetCascadeTrajectory", map[string]any{"cascadeId": c.cid}, liveSess, 8*time.Second)
		if err != nil {
			lastBatchErr = classifyRPCErr(code, err)
			if code == 401 || code == 403 {
				s.auth.EnsureSessionToken(true)
				interrupted = true
				break
			}
			continue
		}
		s.markLoaded(c.cid)
		cs := getConvDBSig(s.convsDir, c.cid)
		if !cs.isZero() {
			if csteps := s.getCachedConvSteps(c.cid, cs); csteps != nil {
				s.setSessionBaseline(c.cid, cs, *csteps)
			}
		}
		short := c.cid
		if len(short) > 8 {
			short = short[:8]
		}
		loadedIDs = append(loadedIDs, short)
	}

	s.pruneAttempted()
	loadedCount := len(loadedIDs)
	if loadedCount > 0 {
		slog.Info("pre-warmed external CLI sessions into agy --hub", "count", loadedCount, "cids", strings.Join(loadedIDs[:min(6, len(loadedIDs))], ","))
		if s.auth.GetSession() == session {
			nowF := float64(time.Now().UnixNano()) / 1e9
			s.mu.Lock()
			s.loadedTotal += loadedCount
			s.lastSyncAt = &nowF
			s.lastError = lastBatchErr
			s.mu.Unlock()
			if s.onStateChange != nil {
				s.onStateChange()
			}
		}
	} else if s.auth.GetSession() == session {
		s.setError(lastBatchErr)
	}

	if !interrupted && len(toLoad) <= maxLoadPerCycle && !hasPendingEmpty && !usedImmutable && s.auth.GetSession() == session {
		sigCopy := sig
		s.lastDBSig = &sigCopy
	} else if s.auth.GetSession() == session {
		s.lastDBSig = nil
	}
	return loadedCount
}

// RefreshAndInspect pre-warms unloaded sessions and live-checks stale/busy state (Fail-Closed).
func (s *Supervisor) RefreshAndInspect(ctx context.Context) map[string]any {
	session := s.auth.GetSession()
	if session == "" {
		return map[string]any{"ok": false, "reason": "hub_not_ready"}
	}
	synced := s.SyncOnce(ctx, true)
	liveSess := s.auth.GetSession()
	if liveSess == "" {
		return map[string]any{"ok": false, "reason": "hub_not_ready"}
	}

	var dbSteps map[string]dbStepInfo
	usedImmutable := false
	dbQueryFailed := false
	s.syncMu.Lock()
	_, _, err := s.queryCandidates()
	if err != nil {
		dbQueryFailed = true
	} else {
		dbSteps = make(map[string]dbStepInfo, len(s.lastDBSteps))
		for k, v := range s.lastDBSteps {
			dbSteps[k] = v
		}
		usedImmutable = s.lastQueryImmutable
	}
	s.syncMu.Unlock()

	resp, _, err := s.rpcPost(ctx, "GetAllCascadeTrajectories", map[string]any{}, liveSess, 6*time.Second)
	if err != nil {
		return map[string]any{"ok": false, "reason": "hub_unreachable"}
	}
	summaries, ok := resp["trajectorySummaries"].(map[string]any)
	if !ok {
		return map[string]any{"ok": false, "reason": "hub_invalid_response"}
	}

	var staleMap map[string]staleEntry
	busyCount := 0
	s.syncMu.Lock()
	defer s.syncMu.Unlock()

	sameEpoch := s.auth.GetSession() == liveSess && liveSess == s.lastSession
	if !sameEpoch {
		reason := "hub_not_ready"
		if s.auth.GetSession() != "" {
			reason = "hub_session_changed"
		}
		return map[string]any{"ok": false, "reason": reason}
	}

	s.updateHubStepsCache(summaries)
	if !dbQueryFailed {
		staleMap, busyCount = s.computeStaleWithConvDBs(summaries, dbSteps)
	} else {
		for _, sm := range summaries {
			if isHubSummaryBusy(sm) {
				busyCount++
			}
		}
		// Fail-Closed: never clear stale map on db query error; only update live busy count.
		if s.auth.GetSession() == liveSess {
			s.mu.Lock()
			s.hubBusyCount = busyCount
			s.mu.Unlock()
		}
		return map[string]any{"ok": false, "reason": "db_unavailable", "hub_busy_count": busyCount}
	}

	if !usedImmutable {
		s.updateStaleIfSameSession(liveSess, staleMap, busyCount)
	} else {
		if s.auth.GetSession() == liveSess {
			s.mu.Lock()
			s.hubBusyCount = busyCount
			staleMap = make(map[string]staleEntry, len(s.staleByCID))
			for k, v := range s.staleByCID {
				staleMap[k] = v
			}
			s.mu.Unlock()
		}
	}

	return map[string]any{
		"ok":             true,
		"synced":         synced,
		"stale_count":    len(staleMap),
		"hub_busy_count": busyCount,
	}
}

func (s *Supervisor) Start(parent context.Context) {
	if !s.cfg.Sync.Enabled || s.cfg.Sync.IntervalSecs <= 0 {
		slog.Info("summary sync disabled")
		return
	}
	ctx, cancel := context.WithCancel(parent)
	s.cancel = cancel
	s.doneCh = make(chan struct{})
	interval := time.Duration(s.cfg.Sync.IntervalSecs * float64(time.Second))
	if interval < time.Second {
		interval = time.Second
	}
	go func() {
		defer close(s.doneCh)
		slog.Info("summary sync started", "interval", interval.String(), "lookback_days", s.cfg.Sync.LookbackDays, "db", s.dbPath)
		forceNext := false
		for ctx.Err() == nil {
			s.SyncOnce(ctx, forceNext)
			forceNext = false
			t := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-s.wakeCh:
				t.Stop()
				forceNext = true
			case <-t.C:
			}
		}
	}()
}

func (s *Supervisor) Stop() {
	if s.cancel != nil {
		s.cancel()
	}
	if s.doneCh != nil {
		select {
		case <-s.doneCh:
		case <-time.After(3 * time.Second):
		}
	}
}
