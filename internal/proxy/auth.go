package proxy

import (
	"bytes"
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
	exchangeMu       sync.Mutex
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
	return a.EnsureSessionTokenEx(forceRefresh, true)
}

func (a *AuthStore) EnsureSessionTokenEx(forceRefresh, respectCooldown bool) string {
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
	a.mu.Unlock()

	a.exchangeMu.Lock()
	defer a.exchangeMu.Unlock()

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
	if forceRefresh {
		a.lastForceRefresh = time.Now()
	}
	a.mu.Unlock()

	hp := config.FormatHostPort(config.DialHost(a.hubHost), a.hubPort)
	urlStr := fmt.Sprintf("http://%s/auth", hp)
	payload, _ := json.Marshal(map[string]string{"bootstrapToken": boot})
	req, err := http.NewRequest(http.MethodPost, urlStr, bytes.NewReader(payload))
	if err != nil {
		return ""
	}
	req.Host = fmt.Sprintf("localhost:%d", a.hubPort)
	req.Header.Set("Origin", fmt.Sprintf("http://localhost:%d", a.hubPort))
	req.Header.Set("Content-Type", "application/json")

	resp, err := a.localClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return ""
	}
	var parsed struct {
		SessionToken string `json:"sessionToken"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed.SessionToken == "" {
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
