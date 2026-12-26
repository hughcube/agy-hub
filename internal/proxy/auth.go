package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/hughcube/agy-hub/internal/config"
)

const forceRefreshCooldown = 5 * time.Second

// AuthStore holds the ephemeral bootstrapToken and sessionToken strictly in memory.
type AuthStore struct {
	hubHost     string
	hubPort     int
	localClient *http.Client

	mu               sync.Mutex
	exchangeSem      chan struct{}
	bootstrapToken   string
	sessionToken     string
	updatedAt        float64
	lastForceRefresh time.Time
}

func NewAuthStore(hubHost string, hubPort int) *AuthStore {
	return &AuthStore{
		hubHost: hubHost,
		hubPort: hubPort,
		localClient: &http.Client{
			Transport: &http.Transport{
				Proxy:             nil, // Direct loopback only
				DisableKeepAlives: true,
			},
			Timeout: 5 * time.Second,
		},
		exchangeSem: make(chan struct{}, 1),
	}
}

func (a *AuthStore) SetBootstrap(token string) bool {
	if token == "" {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.bootstrapToken == token {
		return false
	}
	a.bootstrapToken = token
	a.sessionToken = ""
	a.lastForceRefresh = time.Time{}
	a.updatedAt = float64(time.Now().UnixNano()) / 1e9
	return true
}

func (a *AuthStore) MatchesBootstrap(token string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return token != "" && a.bootstrapToken == token
}

func (a *AuthStore) GetSession() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sessionToken
}

func (a *AuthStore) SetSessionForTest(token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sessionToken = token
	a.updatedAt = float64(time.Now().UnixNano()) / 1e9
}

func (a *AuthStore) CSRFHash() string {
	sess := a.GetSession()
	if sess == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(sess))
	return hex.EncodeToString(sum[:])[:8]
}

func (a *AuthStore) VerifyCSRF(provided string) bool {
	sess := a.GetSession()
	if sess == "" || provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(sess)) == 1
}

func (a *AuthStore) Clear() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.bootstrapToken = ""
	a.sessionToken = ""
	a.lastForceRefresh = time.Time{}
	a.updatedAt = 0
}

func (a *AuthStore) Snapshot() (bootstrapReady, sessionReady bool, updatedAt float64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.bootstrapToken != "", a.sessionToken != "", a.updatedAt
}

// EnsureSessionToken exchanges bootstrapToken -> sessionToken via POST /auth (singleflight + 5s force cooldown).
func (a *AuthStore) EnsureSessionToken(forceRefresh bool) string {
	return a.EnsureSessionTokenCtx(context.Background(), forceRefresh, true)
}

func (a *AuthStore) EnsureSessionTokenEx(forceRefresh, respectCooldown bool) string {
	return a.EnsureSessionTokenCtx(context.Background(), forceRefresh, respectCooldown)
}

// EnsureSessionTokenCtx exchanges bootstrapToken -> sessionToken honoring ctx cancellation both while waiting
// for the singleflight exchange lock and during the loopback POST /auth request.
func (a *AuthStore) EnsureSessionTokenCtx(ctx context.Context, forceRefresh, respectCooldown bool) string {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		if forceRefresh {
			return ""
		}
		return a.GetSession()
	}
	a.mu.Lock()
	if !forceRefresh && a.sessionToken != "" {
		s := a.sessionToken
		a.mu.Unlock()
		return s
	}
	if forceRefresh && respectCooldown && a.sessionToken != "" && !a.lastForceRefresh.IsZero() && time.Since(a.lastForceRefresh) < forceRefreshCooldown {
		s := a.sessionToken
		a.mu.Unlock()
		return s
	}
	boot := a.bootstrapToken
	if boot == "" {
		a.mu.Unlock()
		return ""
	}
	sem := a.exchangeSem
	if sem == nil {
		sem = make(chan struct{}, 1)
		a.exchangeSem = sem
	}
	cli := a.localClient
	if cli == nil {
		cli = &http.Client{
			Transport: &http.Transport{
				Proxy:             nil,
				DisableKeepAlives: true,
			},
			Timeout: 5 * time.Second,
		}
		a.localClient = cli
	}
	a.mu.Unlock()

	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-ctx.Done():
		if forceRefresh {
			return ""
		}
		return a.GetSession()
	}

	// Re-check ctx after acquiring sem so a pre-canceled caller can never poison lastForceRefresh.
	if ctx.Err() != nil {
		if forceRefresh {
			return ""
		}
		return a.GetSession()
	}

	a.mu.Lock()
	if !forceRefresh && a.sessionToken != "" {
		s := a.sessionToken
		a.mu.Unlock()
		return s
	}
	if forceRefresh && respectCooldown && a.sessionToken != "" && !a.lastForceRefresh.IsZero() && time.Since(a.lastForceRefresh) < forceRefreshCooldown {
		s := a.sessionToken
		a.mu.Unlock()
		return s
	}
	boot = a.bootstrapToken
	if boot == "" {
		a.mu.Unlock()
		return ""
	}
	prevForceRefresh := a.lastForceRefresh
	if forceRefresh {
		a.lastForceRefresh = time.Now()
	}
	a.mu.Unlock()

	rollbackForceCooldown := func() {
		if forceRefresh {
			a.mu.Lock()
			if a.bootstrapToken == boot {
				a.lastForceRefresh = prevForceRefresh
			}
			a.mu.Unlock()
		}
	}

	hp := config.FormatHostPort(config.DialHost(a.hubHost), a.hubPort)
	urlStr := fmt.Sprintf("http://%s/auth", hp)
	payload, _ := json.Marshal(map[string]string{"bootstrapToken": boot})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, urlStr, bytes.NewReader(payload))
	if err != nil {
		rollbackForceCooldown()
		return ""
	}
	req.Host = fmt.Sprintf("localhost:%d", a.hubPort)
	req.Header.Set("Origin", fmt.Sprintf("http://localhost:%d", a.hubPort))
	req.Header.Set("Content-Type", "application/json")

	resp, err := cli.Do(req)
	if err != nil {
		// Roll back cooldown on transport/timeout/cancel failures so subsequent retries are not stuck on stale tokens.
		rollbackForceCooldown()
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		rollbackForceCooldown()
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		rollbackForceCooldown()
		return ""
	}
	var parsed struct {
		SessionToken string `json:"sessionToken"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed.SessionToken == "" {
		rollbackForceCooldown()
		return ""
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.bootstrapToken != boot {
		return a.sessionToken
	}
	a.sessionToken = parsed.SessionToken
	a.updatedAt = float64(time.Now().UnixNano()) / 1e9
	return a.sessionToken
}
