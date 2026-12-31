package push

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/fsguard"
	"github.com/hughcube/agy-hub/internal/keys"
)

const (
	maxSubscriptions = 32
	presenceTTL      = 35 * time.Second
	maxSendWorkers   = 4
	maxTrackedConvs  = 2000
	pushTTLHeader    = "3600"
	testCooldown     = 3 * time.Second
	freshEventWindow = 60 * time.Second
	maxVAPIDBytes    = 16 * 1024
	maxSubsFileBytes = 256 * 1024
)

var safeCIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func isSafeCID(cid string) bool {
	return cid != "" && cid != "." && cid != ".." && len(cid) <= 128 && safeCIDRe.MatchString(cid)
}

// Subscription represents a browser PushSubscription persisted on disk.
type Subscription struct {
	ID        string `json:"id"`
	Endpoint  string `json:"endpoint"`
	P256dh    string `json:"p256dh"`
	Auth      string `json:"auth"`
	UserAgent string `json:"user_agent,omitempty"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
}

// NotificationPayload is the JSON body decrypted by /__agy_sw.js.
type NotificationPayload struct {
	Title string `json:"title"`
	Body  string `json:"body"`
	URL   string `json:"url"`
	Tag   string `json:"tag,omitempty"`
	Kind  string `json:"kind,omitempty"` // "complete" | "waiting" | "error" | "test"
	CID   string `json:"cid,omitempty"`
}

// StatusResponse is returned by GET/POST /__agy_push/status.
type StatusResponse struct {
	Enabled             bool   `json:"enabled"`
	VAPIDPublicKey      string `json:"vapid_public_key,omitempty"`
	SubscriptionCount   int    `json:"subscription_count"`
	Subscribed          bool   `json:"subscribed"`
	SuppressWhenVisible bool   `json:"suppress_when_visible"`
}

// TestResult summarizes a manual test push triggered from the UI.
type TestResult struct {
	OK      bool     `json:"ok"`
	Sent    int      `json:"sent"`
	Failed  int      `json:"failed"`
	Removed int      `json:"removed"`
	Errors  []string `json:"errors,omitempty"`
}

type convState struct {
	running      bool
	waiting      bool
	errored      bool
	runningSince time.Time
	title        string
}

type notifyStamp struct {
	at   time.Time
	kind string
}

// Manager handles VAPID keys, PushSubscription storage, trajectory state transition detection, and RFC 8291 delivery.
type Manager struct {
	cfg       config.PushConfig
	publicURL string
	vapidKey  string
	subsFile  string
	client    *http.Client
	nowFn     func() time.Time
	sendSem   chan struct{}
	wg        sync.WaitGroup

	mu             sync.Mutex
	stopped        bool
	baseCtx        context.Context
	privKey      *ecdsa.PrivateKey
	pubRaw       []byte
	pubB64       string
	subs         map[string]Subscription // keyed by endpoint
	seeded         bool
	convs          map[string]*convState
	notifyCooldown map[string]notifyStamp
	presenceCID    map[string]time.Time
	lastTestAt   time.Time
	initErr      error
	sendOverride func(ctx context.Context, sub Subscription, payload []byte) (int, error)
}

// NewManager initializes the Web Push manager (loads/generates VAPID key and restores persisted subscriptions).
func NewManager(cfg config.PushConfig, publicURL, vapidKeyPath, subsFilePath string) *Manager {
	m := &Manager{
		cfg:         cfg,
		publicURL:   strings.TrimSpace(publicURL),
		vapidKey:    vapidKeyPath,
		subsFile:    subsFilePath,
		client:      newSafePushHTTPClient(),
		nowFn:       time.Now,
		sendSem:     make(chan struct{}, maxSendWorkers),
		baseCtx:     context.Background(),
		subs:           map[string]Subscription{},
		convs:          map[string]*convState{},
		notifyCooldown: map[string]notifyStamp{},
		presenceCID:    map[string]time.Time{},
	}
	if cfg.Enabled {
		if err := m.ensureVAPIDLocked(); err != nil {
			m.initErr = err
			slog.Warn("web push VAPID initialization failed", "error", err)
		}
		m.loadSubscriptionsLocked()
	}
	return m
}

// SetBaseContext binds async notification delivery to the daemon lifecycle context.
func (m *Manager) SetBaseContext(ctx context.Context) {
	if ctx == nil {
		return
	}
	m.mu.Lock()
	m.baseCtx = ctx
	m.mu.Unlock()
}

func (m *Manager) Enabled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg.Enabled && m.privKey != nil && m.initErr == nil
}

func (m *Manager) HasSubscriptions() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg.Enabled && m.privKey != nil && len(m.subs) > 0
}

func (m *Manager) Status(endpoint string) StatusResponse {
	m.mu.Lock()
	defer m.mu.Unlock()
	enabled := m.cfg.Enabled && m.privKey != nil && m.initErr == nil
	_, subscribed := m.subs[strings.TrimSpace(endpoint)]
	return StatusResponse{
		Enabled:             enabled,
		VAPIDPublicKey:      m.pubB64,
		SubscriptionCount:   len(m.subs),
		Subscribed:          subscribed,
		SuppressWhenVisible: m.cfg.SuppressWhenVisible,
	}
}

// Subscribe validates and persists a browser PushSubscription atomically (rolls back in-memory state on disk error).
func (m *Manager) Subscribe(endpoint, p256dh, auth, userAgent string) (Subscription, error) {
	if _, _, err := ValidateSubscription(endpoint, p256dh, auth); err != nil {
		return Subscription{}, err
	}
	ep := strings.TrimSpace(endpoint)
	now := m.nowFn().Unix()

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.cfg.Enabled || m.privKey == nil {
		return Subscription{}, errors.New("web push is disabled")
	}

	ua := strings.TrimSpace(userAgent)
	if len(ua) > 160 {
		ua = ua[:160]
	}

	// Build candidate map first so disk persistence failure leaves m.subs untouched.
	next := make(map[string]Subscription, len(m.subs)+1)
	for k, v := range m.subs {
		next[k] = v
	}
	sub, exists := next[ep]
	if !exists {
		if len(next) >= maxSubscriptions {
			var oldestEP string
			var oldestTS int64 = 1<<63 - 1
			for k, v := range next {
				if v.UpdatedAt < oldestTS {
					oldestTS = v.UpdatedAt
					oldestEP = k
				}
			}
			if oldestEP != "" {
				delete(next, oldestEP)
			}
		}
		sub = Subscription{
			ID:        endpointID(ep),
			Endpoint:  ep,
			CreatedAt: now,
		}
	}
	sub.P256dh = strings.TrimSpace(p256dh)
	sub.Auth = strings.TrimSpace(auth)
	sub.UserAgent = ua
	sub.UpdatedAt = now
	next[ep] = sub

	if err := m.saveSubscriptionsMapLocked(next); err != nil {
		return Subscription{}, err
	}
	m.subs = next
	return sub, nil
}

// Unsubscribe removes a subscription by endpoint atomically.
func (m *Manager) Unsubscribe(endpoint string) (bool, error) {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		return false, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.subs[ep]; !ok {
		return false, nil
	}
	next := make(map[string]Subscription, len(m.subs)-1)
	for k, v := range m.subs {
		if k != ep {
			next[k] = v
		}
	}
	if err := m.saveSubscriptionsMapLocked(next); err != nil {
		return false, err
	}
	m.subs = next
	return true, nil
}

// RecordPresence records that a browser tab is currently visible in the foreground.
func (m *Manager) RecordPresence(cid string, visible bool) {
	now := m.nowFn()
	cid = strings.TrimSpace(cid)
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, t := range m.presenceCID {
		if now.Sub(t) > presenceTTL {
			delete(m.presenceCID, k)
		}
	}
	if !visible {
		if cid != "" {
			delete(m.presenceCID, cid)
		}
		return
	}
	if cid != "" && isSafeCID(cid) {
		if _, exists := m.presenceCID[cid]; !exists && len(m.presenceCID) >= 256 {
			var oldestKey string
			var oldestTS time.Time
			for k, t := range m.presenceCID {
				if oldestKey == "" || t.Before(oldestTS) {
					oldestKey = k
					oldestTS = t
				}
			}
			if oldestKey != "" {
				delete(m.presenceCID, oldestKey)
			}
		}
		m.presenceCID[cid] = now
	}
}

// Stop prevents new asynchronous broadcasts and waits for in-flight broadcasts to drain up to ctx deadline.
func (m *Manager) Stop(ctx context.Context) {
	m.mu.Lock()
	m.stopped = true
	m.mu.Unlock()
	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (m *Manager) isSuppressedLocked(cid string, now time.Time) bool {
	if !m.cfg.SuppressWhenVisible {
		return false
	}
	if cid != "" {
		if t, ok := m.presenceCID[cid]; ok && now.Sub(t) <= presenceTTL {
			return true
		}
	}
	return false
}

// ClassifiedTrajectory summarizes the execution state of one conversation from GetAllCascadeTrajectories.
type ClassifiedTrajectory struct {
	Running      bool
	Waiting      bool
	Errored      bool
	UserCanceled bool
	IsSubagent   bool
	RootCID      string
	Title        string
	LastModified time.Time
}

// ClassifyTrajectory maps raw GetAllCascadeTrajectories summary fields into notification states,
// aligned with native agy --hub WebNotificationService semantics (filtering subagent noise & user cancels).
func ClassifyTrajectory(raw any) ClassifiedTrajectory {
	sm, ok := raw.(map[string]any)
	if !ok {
		return ClassifiedTrajectory{}
	}
	status := strings.ToUpper(strings.TrimSpace(asString(sm["status"])))
	notFullyIdle, _ := sm["notFullyIdle"].(bool)
	hasRunningSubagents, _ := sm["hasRunningSubagents"].(bool)
	interrupted, _ := sm["interrupted"].(bool)
	killed, _ := sm["killed"].(bool)
	termReason := strings.ToUpper(strings.TrimSpace(asString(sm["latestExecutorTerminationReason"])))
	bgTaskCount, _ := sm["backgroundTaskCount"].(float64)
	waitingSteps, _ := sm["waitingSteps"].([]any)
	hasWaitingSteps := len(waitingSteps) > 0

	title := strings.TrimSpace(asString(sm["summary"]))
	if title == "" {
		title = strings.TrimSpace(asString(sm["title"]))
	}
	if len([]rune(title)) > 48 {
		rs := []rune(title)
		title = string(rs[:47]) + "…"
	}

	var lastMod time.Time
	if lm := strings.TrimSpace(asString(sm["lastModifiedTime"])); lm != "" {
		if t, err := time.Parse(time.RFC3339Nano, lm); err == nil {
			lastMod = t
		} else if t, err := time.Parse(time.RFC3339, lm); err == nil {
			lastMod = t
		}
	}

	// Detect subagent trajectories from trajectoryMetadata (parentConversationId / non-empty subagentSpec / nestingDepth > 0).
	var isSubagent bool
	var rootCID string
	if meta, ok := sm["trajectoryMetadata"].(map[string]any); ok {
		parentCID := strings.TrimSpace(asString(meta["parentConversationId"]))
		root := strings.TrimSpace(asString(meta["rootConversationId"]))
		if parentCID != "" {
			isSubagent = true
		}
		if specMap, ok := meta["subagentSpec"].(map[string]any); ok && len(specMap) > 0 {
			isSubagent = true
		}
		if depth, ok := meta["nestingDepth"].(float64); ok && depth > 0 {
			isSubagent = true
		}
		if isSubagent {
			if isSafeCID(root) {
				rootCID = root
			} else if isSafeCID(parentCID) {
				rootCID = parentCID
			}
		}
	}

	// Keep CANCELING, active subagents, and background tasks classified as running so they never
	// prematurely fire "complete" or false "waiting" alerts while work is still in flight.
	running := status == "CASCADE_RUN_STATUS_RUNNING" ||
		status == "CASCADE_RUN_STATUS_BUSY" ||
		status == "CASCADE_RUN_STATUS_CANCELING" ||
		hasRunningSubagents ||
		(!killed && !interrupted && (bgTaskCount > 0 || notFullyIdle))

	userCanceled := strings.Contains(termReason, "USER_CANCELED") && status != "CASCADE_RUN_STATUS_RUNNING" && status != "CASCADE_RUN_STATUS_BUSY" && status != "CASCADE_RUN_STATUS_CANCELING"

	errored := !userCanceled && status != "CASCADE_RUN_STATUS_RUNNING" && status != "CASCADE_RUN_STATUS_BUSY" && status != "CASCADE_RUN_STATUS_CANCELING" && (interrupted || killed ||
		strings.Contains(termReason, "ERROR") ||
		strings.Contains(termReason, "FAIL") ||
		strings.Contains(termReason, "CANCEL"))

	// Aligned with native agy --hub Csb(): a conversation is genuinely waiting for user approval/input
	// ONLY when waitingSteps is non-empty (never from notFullyIdle alone).
	waiting := !userCanceled && !errored && hasWaitingSteps

	return ClassifiedTrajectory{
		Running:      running,
		Waiting:      waiting,
		Errored:      errored,
		UserCanceled: userCanceled,
		IsSubagent:   isSubagent,
		RootCID:      rootCID,
		Title:        title,
		LastModified: lastMod,
	}
}

// ObserveSummaries inspects live trajectory summaries and dispatches push notifications on state transitions.
func (m *Manager) ObserveSummaries(summaries map[string]any) {
	if len(summaries) == 0 {
		return
	}
	now := m.nowFn()

	m.mu.Lock()
	if m.stopped || !m.cfg.Enabled || m.privKey == nil {
		m.mu.Unlock()
		return
	}
	if !m.seeded {
		for cid, raw := range summaries {
			if len(m.convs) >= maxTrackedConvs {
				break
			}
			ct := ClassifyTrajectory(raw)
			st := &convState{
				running: ct.Running,
				waiting: ct.Waiting,
				errored: ct.Errored,
				title:   ct.Title,
			}
			if ct.Running {
				st.runningSince = now
			}
			m.convs[cid] = st
		}
		m.seeded = true
		m.mu.Unlock()
		return
	}

	var toDispatch []NotificationPayload
	hasSubs := len(m.subs) > 0
	minDur := time.Duration(m.cfg.MinDurationSecs * float64(time.Second))
	cooldown := time.Duration(m.cfg.CooldownSecs * float64(time.Second))
	baseCtx := m.baseCtx

	for cid, raw := range summaries {
		ct := ClassifyTrajectory(raw)
		prev, exists := m.convs[cid]
		if !exists {
			if len(m.convs) >= maxTrackedConvs {
				evicted := false
				for k, v := range m.convs {
					if !v.running && !v.waiting {
						delete(m.convs, k)
						evicted = true
						break
					}
				}
				if !evicted {
					for k, v := range m.convs {
						if !v.running {
							delete(m.convs, k)
							evicted = true
							break
						}
					}
				}
				if !evicted {
					var oldestKey string
					var oldestTS time.Time
					for k, v := range m.convs {
						if oldestKey == "" || v.runningSince.Before(oldestTS) {
							oldestKey = k
							oldestTS = v.runningSince
						}
					}
					if oldestKey != "" {
						delete(m.convs, oldestKey)
					}
				}
			}
			prev = &convState{title: ct.Title}
			m.convs[cid] = prev
		}
		if ct.Title != "" {
			prev.title = ct.Title
		}

		wasRunning := prev.running
		wasWaiting := prev.waiting
		wasErrored := prev.errored
		startedAt := prev.runningSince

		if ct.Running && !ct.Waiting {
			if !wasRunning && prev.runningSince.IsZero() {
				prev.runningSince = now
			}
			prev.running = true
			prev.waiting = false
			prev.errored = false
			continue
		}

		// Transitioned out of running, or entered explicit waitingSteps while running/idle.
		prev.running = ct.Running
		prev.waiting = ct.Waiting
		prev.errored = ct.Errored
		if ct.Running && prev.runningSince.IsZero() {
			prev.runningSince = now
		}
		if !ct.Waiting && !ct.Running {
			// Preserve runningSince across WAITING so RUNNING -> WAITING -> RUNNING -> IDLE keeps total elapsed time.
			prev.runningSince = time.Time{}
		}

		if !hasSubs {
			continue
		}

		// When a conversation appears in summaries for the first time after initial seed (for example,
		// historical sessions loaded incrementally by syncer pre-warm), only fire waiting/error if its
		// lastModifiedTime proves it was actively updated within freshEventWindow; otherwise absorb it
		// silently into the baseline to avoid flooding stale historical alerts.
		isFreshNew := !exists && !ct.LastModified.IsZero() && now.Sub(ct.LastModified) <= freshEventWindow && ct.LastModified.Sub(now) <= freshEventWindow
		canFireNonComplete := exists || isFreshNew

		// User-initiated cancel is silently absorbed (matching native agy --hub behavior).
		if ct.UserCanceled {
			continue
		}

		// Subagents do not emit their own complete/error alerts (avoiding multi-subagent spam);
		// if a subagent pauses for approval (waiting), route the notification to its root/parent conversation.
		notifyCID := cid
		notifyTitle := prev.title
		if ct.IsSubagent {
			if !ct.Waiting {
				continue
			}
			if isSafeCID(ct.RootCID) {
				notifyCID = ct.RootCID
				if rootSt, ok := m.convs[ct.RootCID]; ok && rootSt.title != "" {
					notifyTitle = rootSt.title
				} else if rawRoot, ok := summaries[ct.RootCID]; ok {
					if rt := ClassifyTrajectory(rawRoot).Title; rt != "" {
						notifyTitle = rt
					}
				}
			}
		}

		var kind, title, body string
		switch {
		case canFireNonComplete && ct.Waiting && !wasWaiting && m.cfg.NotifyOnWaiting:
			kind = "waiting"
			title = "等待你的确认"
			body = formatBody(notifyTitle, "任务暂停，需要你审批或回复")
		case canFireNonComplete && ct.Errored && !wasErrored && m.cfg.NotifyOnError:
			kind = "error"
			title = "任务已中断"
			body = formatBody(notifyTitle, "执行异常或已中止，点击查看详情")
		case (wasRunning || wasWaiting) && !ct.Waiting && !ct.Errored && m.cfg.NotifyOnComplete:
			if !startedAt.IsZero() && minDur > 0 && now.Sub(startedAt) < minDur {
				continue
			}
			kind = "complete"
			title = "任务已完成"
			body = formatBody(notifyTitle, "点击查看结果")
		default:
			continue
		}

		if cooldown > 0 {
			if stamp, ok := m.notifyCooldown[notifyCID]; ok && stamp.kind == kind && now.Sub(stamp.at) < cooldown {
				continue
			}
		}
		if m.isSuppressedLocked(notifyCID, now) {
			continue
		}

		if cooldown > 0 {
			if len(m.notifyCooldown) >= maxTrackedConvs {
				for k, st := range m.notifyCooldown {
					if now.Sub(st.at) >= cooldown {
						delete(m.notifyCooldown, k)
					}
				}
				if len(m.notifyCooldown) >= maxTrackedConvs {
					var oldestKey string
					var oldestTS time.Time
					for k, st := range m.notifyCooldown {
						if oldestKey == "" || st.at.Before(oldestTS) {
							oldestKey = k
							oldestTS = st.at
						}
					}
					if oldestKey != "" {
						delete(m.notifyCooldown, oldestKey)
					}
				}
			}
			m.notifyCooldown[notifyCID] = notifyStamp{at: now, kind: kind}
		}

		safeTargetCID := ""
		targetURL := "/"
		tag := "agy-hub"
		if isSafeCID(notifyCID) {
			safeTargetCID = notifyCID
			targetURL = "/c/" + notifyCID
			tag = "agy-" + notifyCID
		}
		toDispatch = append(toDispatch, NotificationPayload{
			Title: title,
			Body:  body,
			URL:   targetURL,
			Tag:   tag,
			Kind:  kind,
			CID:   safeTargetCID,
		})
	}
	if m.stopped || baseCtx.Err() != nil {
		toDispatch = nil
	}
	if len(toDispatch) > 0 {
		m.wg.Add(len(toDispatch))
	}
	m.mu.Unlock()

	for _, note := range toDispatch {
		n := note
		go func() {
			defer m.wg.Done()
			ctx, cancel := context.WithTimeout(baseCtx, 20*time.Second)
			defer cancel()
			m.Broadcast(ctx, n)
		}()
	}
}

// SendTest synchronously pushes a verification notification to all subscribed devices (rate-limited).
func (m *Manager) SendTest(ctx context.Context) TestResult {
	now := m.nowFn()
	m.mu.Lock()
	if !m.lastTestAt.IsZero() && now.Sub(m.lastTestAt) < testCooldown {
		m.mu.Unlock()
		return TestResult{OK: false, Errors: []string{"测试推送过于频繁，请稍后再试"}}
	}
	m.lastTestAt = now
	m.mu.Unlock()

	return m.Broadcast(ctx, NotificationPayload{
		Title: "Antigravity Hub 通知已就绪",
		Body:  "锁屏推送通道正常，任务完成或等待确认时将提醒你",
		URL:   "/",
		Tag:   "agy-test",
		Kind:  "test",
	})
}

func (m *Manager) effectiveSubjectLocked() string {
	if s := strings.TrimSpace(m.cfg.Subject); s != "" {
		return s
	}
	if m.publicURL != "" {
		if u, err := url.Parse(m.publicURL); err == nil && strings.EqualFold(u.Scheme, "https") && u.Hostname() != "" {
			cand := "https://" + strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
			if config.ValidateVAPIDSubject(cand) == nil {
				return cand
			}
		}
	}
	return defaultVAPIDSubject
}

// Broadcast encrypts and sends payload to every active subscription, pruning 404/410 dead endpoints.
func (m *Manager) Broadcast(ctx context.Context, note NotificationPayload) TestResult {
	m.mu.Lock()
	if !m.cfg.Enabled || m.privKey == nil {
		m.mu.Unlock()
		return TestResult{OK: false, Errors: []string{"web push disabled"}}
	}
	subs := make([]Subscription, 0, len(m.subs))
	for _, s := range m.subs {
		subs = append(subs, s)
	}
	priv := m.privKey
	pubRaw := append([]byte(nil), m.pubRaw...)
	subject := m.effectiveSubjectLocked()
	sendOverride := m.sendOverride
	m.mu.Unlock()

	if len(subs) == 0 {
		return TestResult{OK: false, Errors: []string{"no active subscriptions"}}
	}

	rawJSON, err := json.Marshal(note)
	if err != nil {
		return TestResult{OK: false, Errors: []string{"marshal_error"}}
	}

	type deadSub struct {
		endpoint  string
		updatedAt int64
		p256dh    string
		auth      string
	}
	var (
		resMu sync.Mutex
		res   TestResult
		dead  []deadSub
		wg    sync.WaitGroup
	)
	for _, sub := range subs {
		wg.Add(1)
		go func(sub Subscription) {
			defer wg.Done()
			select {
			case m.sendSem <- struct{}{}:
				defer func() { <-m.sendSem }()
			case <-ctx.Done():
				resMu.Lock()
				res.Failed++
				res.Errors = append(res.Errors, "device "+sub.ID+": timeout")
				resMu.Unlock()
				return
			}
			var (
				statusCode int
				sendErr    error
			)
			if sendOverride != nil {
				statusCode, sendErr = sendOverride(ctx, sub, rawJSON)
			} else {
				statusCode, sendErr = m.sendOne(ctx, sub, rawJSON, priv, pubRaw, subject)
			}
			resMu.Lock()
			defer resMu.Unlock()
			if sendErr == nil && statusCode >= 200 && statusCode < 300 {
				res.Sent++
				return
			}
			res.Failed++
			if statusCode == http.StatusNotFound || statusCode == http.StatusGone {
				dead = append(dead, deadSub{endpoint: sub.Endpoint, updatedAt: sub.UpdatedAt, p256dh: sub.P256dh, auth: sub.Auth})
				res.Errors = append(res.Errors, fmt.Sprintf("device %s: subscription expired (HTTP %d, removed)", sub.ID, statusCode))
			} else if statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden {
				res.Errors = append(res.Errors, fmt.Sprintf("device %s: auth rejected (HTTP %d, re-enable push)", sub.ID, statusCode))
			} else if sendErr != nil {
				// Never leak other devices' secret push endpoint URLs from *url.Error.
				slog.Debug("web push delivery failed", "device", sub.ID, "error", sanitizePushErr(sendErr))
				res.Errors = append(res.Errors, fmt.Sprintf("device %s: %s", sub.ID, sanitizePushErr(sendErr)))
			} else {
				res.Errors = append(res.Errors, fmt.Sprintf("device %s: push gateway HTTP %d", sub.ID, statusCode))
			}
		}(sub)
	}
	wg.Wait()

	if len(dead) > 0 {
		m.mu.Lock()
		changed := false
		for _, d := range dead {
			if cur, ok := m.subs[d.endpoint]; ok && cur.UpdatedAt == d.updatedAt && cur.P256dh == d.p256dh && cur.Auth == d.auth {
				delete(m.subs, d.endpoint)
				res.Removed++
				changed = true
			}
		}
		if changed {
			_ = m.saveSubscriptionsMapLocked(m.subs)
		}
		m.mu.Unlock()
	}
	res.OK = res.Sent > 0
	return res
}

func sanitizePushErr(err error) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		err = ue.Err
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "gateway timeout"
	}
	msg := config.RedactSecrets(err.Error())
	if strings.Contains(msg, "://") {
		return "gateway request failed"
	}
	if len(msg) > 96 {
		msg = msg[:96]
	}
	return msg
}

func (m *Manager) sendOne(ctx context.Context, sub Subscription, plaintext []byte, priv *ecdsa.PrivateKey, pubRaw []byte, subject string) (int, error) {
	uaPub, authRaw, err := ValidateSubscription(sub.Endpoint, sub.P256dh, sub.Auth)
	if err != nil {
		return 0, err
	}
	epURL, err := url.Parse(strings.TrimSpace(sub.Endpoint))
	if err != nil {
		return 0, err
	}
	epHost := strings.TrimSpace(epURL.Hostname())

	encrypted, err := EncryptPayload(plaintext, uaPub, authRaw)
	if err != nil {
		return 0, err
	}
	authHeader, err := BuildVAPIDAuthHeader(sub.Endpoint, subject, priv, pubRaw, m.nowFn())
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sub.Endpoint, bytes.NewReader(encrypted))
	if err != nil {
		return 0, err
	}
	if proxyURL, pErr := http.ProxyFromEnvironment(req); pErr == nil && proxyURL != nil && proxyURL.Hostname() != "" {
		// Prevent DNS-rebinding SSRF via an outbound proxy: only official push gateways may traverse
		// an environment proxy (which also avoids false blocks when local DNS is poisoned).
		if !isKnownPushGatewayHost(epHost) {
			return 0, errors.New("custom push endpoint cannot be routed through outbound proxy (add host to NO_PROXY for direct delivery)")
		}
		port := proxyURL.Port()
		if port == "" {
			switch strings.ToLower(proxyURL.Scheme) {
			case "https":
				port = "443"
			case "socks5", "socks5h":
				port = "1080"
			default:
				port = "80"
			}
		}
		proxyAddr := proxyURL.Hostname()
		if strings.Contains(proxyAddr, ":") {
			proxyAddr = "[" + proxyAddr + "]"
		}
		req = req.WithContext(context.WithValue(req.Context(), proxyBypassCtxKey{}, proxyAddr+":"+port))
	} else {
		if err := verifyEndpointPublicDNS(ctx, sub.Endpoint); err != nil {
			return 0, err
		}
	}
	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("TTL", pushTTLHeader)
	req.Header.Set("Urgency", "high")
	req.Header.Set("Authorization", authHeader)

	resp, err := m.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, nil
}

func (m *Manager) ensureVAPIDLocked() error {
	if strings.TrimSpace(m.vapidKey) == "" {
		kp, err := GenerateVAPIDKeyPair()
		if err != nil {
			return err
		}
		priv, pubRaw, err := ParseVAPIDKeyPair(kp)
		if err != nil {
			return err
		}
		m.privKey = priv
		m.pubRaw = pubRaw
		m.pubB64 = base64.RawURLEncoding.EncodeToString(pubRaw)
		return nil
	}
	if fsguard.IsUnsafeLink(m.vapidKey, true) {
		return fmt.Errorf("refusing to use unsafe link for VAPID key")
	}
	if data, err := fsguard.ReadRegularFileNoFollow(m.vapidKey, maxVAPIDBytes); err == nil {
		if runtime.GOOS != "windows" {
			if st, serr := os.Lstat(m.vapidKey); serr == nil && (st.Mode().Perm()&0o077) != 0 {
				if lerr := keys.LockKeyACL(m.vapidKey, true); lerr != nil {
					return fmt.Errorf("tighten VAPID key permissions: %w", lerr)
				}
			}
		}
		var kp VAPIDKeyPair
		if jErr := json.Unmarshal(data, &kp); jErr == nil {
			if priv, pubRaw, pErr := ParseVAPIDKeyPair(kp); pErr == nil {
				m.privKey = priv
				m.pubRaw = pubRaw
				m.pubB64 = base64.RawURLEncoding.EncodeToString(pubRaw)
				return nil
			}
		}
		return errors.New("corrupted VAPID key file")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	kp, err := GenerateVAPIDKeyPair()
	if err != nil {
		return err
	}
	priv, pubRaw, err := ParseVAPIDKeyPair(kp)
	if err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(kp, "", "  ")
	raw = append(raw, '\n')
	// Lock DACL/0600 BEFORE writing private key bytes via fsguard.AtomicWriteFileWithPrep.
	if err := fsguard.AtomicWriteFileWithPrep(m.vapidKey, raw, 0o600, func(tmpPath string) error {
		return keys.LockKeyACL(tmpPath, true)
	}); err != nil {
		return err
	}
	if err := keys.LockKeyACL(m.vapidKey, true); err != nil {
		return err
	}
	m.privKey = priv
	m.pubRaw = pubRaw
	m.pubB64 = base64.RawURLEncoding.EncodeToString(pubRaw)
	return nil
}

func (m *Manager) loadSubscriptionsLocked() {
	if strings.TrimSpace(m.subsFile) == "" || fsguard.IsUnsafeLink(m.subsFile, true) {
		return
	}
	data, err := fsguard.ReadRegularFileNoFollow(m.subsFile, maxSubsFileBytes)
	if err != nil {
		return
	}
	var list []Subscription
	if err := json.Unmarshal(data, &list); err != nil {
		slog.Warn("failed to parse push subscriptions file", "error", err)
		return
	}
	for _, s := range list {
		if _, _, err := ValidateSubscription(s.Endpoint, s.P256dh, s.Auth); err != nil {
			continue
		}
		if s.ID == "" {
			s.ID = endpointID(s.Endpoint)
		}
		m.subs[s.Endpoint] = s
	}
}

func (m *Manager) saveSubscriptionsMapLocked(subs map[string]Subscription) error {
	if strings.TrimSpace(m.subsFile) == "" {
		return nil
	}
	if fsguard.IsUnsafeLink(m.subsFile, true) {
		return errors.New("refusing to write unsafe link for push subscriptions")
	}
	list := make([]Subscription, 0, len(subs))
	for _, s := range subs {
		list = append(list, s)
	}
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if runtime.GOOS == "windows" {
		if err := fsguard.AtomicWriteFileWithPrep(m.subsFile, raw, 0o600, func(tmpPath string) error {
			return keys.LockKeyACL(tmpPath, true)
		}); err != nil {
			return err
		}
		return keys.LockKeyACL(m.subsFile, true)
	}
	return fsguard.AtomicWriteFile(m.subsFile, raw, 0o600)
}

func endpointID(ep string) string {
	h := sha256.Sum256([]byte(ep))
	return hex.EncodeToString(h[:8])
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func formatBody(convTitle, fallback string) string {
	t := strings.TrimSpace(convTitle)
	if t == "" {
		return fallback
	}
	return t + " · " + fallback
}
