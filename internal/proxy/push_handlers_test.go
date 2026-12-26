package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hughcube/agy-hub/internal/config"
)

func newPushTestServer(hooks Hooks) (*Server, string) {
	cfg := config.Default()
	cfg.ProxyHost = "127.0.0.1"
	cfg.ProxyPort = 4401
	paths := config.ResolvePaths(cfg, "/tmp/agy-test", "/tmp/agy-test/config.json", config.Overrides{})
	auth := NewAuthStore(cfg.HubHost, cfg.HubPort)
	auth.SetSessionForTest("test-csrf-token-123456")
	return NewServer(cfg, paths, auth, hooks), "test-csrf-token-123456"
}

func TestServiceWorkerHeadersAndMethod(t *testing.T) {
	srv, _ := newPushTestServer(Hooks{})

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/__agy_sw.js", nil)
	req.Host = "127.0.0.1:4401"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /__agy_sw.js, got %d", rec.Code)
	}
	if got := rec.Header().Get("Service-Worker-Allowed"); got != "/" {
		t.Fatalf("expected Service-Worker-Allowed=/, got %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("expected Cache-Control=no-cache, got %q", got)
	}
	if !strings.Contains(rec.Body.String(), "showNotification") {
		t.Fatalf("unexpected sw.js body: %q", rec.Body.String())
	}

	reqPost := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4401/__agy_sw.js", nil)
	reqPost.Host = "127.0.0.1:4401"
	reqPost.Header.Set("Origin", "http://127.0.0.1:4401")
	recPost := httptest.NewRecorder()
	srv.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /__agy_sw.js, got %d", recPost.Code)
	}
}

func TestPushEndpointsFiveGateSecurityAndRouting(t *testing.T) {
	var gotSubEP, gotPresenceCID string
	var gotPresenceVis bool
	srv, csrf := newPushTestServer(Hooks{
		PushStatus: func(ep string) (int, map[string]any) {
			return 200, map[string]any{"enabled": true, "vapid_public_key": "PUB", "subscription_count": 1, "subscribed": ep != "", "suppress_when_visible": false}
		},
		PushSubscribe: func(ep, p256dh, auth, ua string) (int, map[string]any) {
			gotSubEP = ep
			return 200, map[string]any{"ok": true, "subscription_count": 1}
		},
		PushUnsubscribe: func(ep string) (int, map[string]any) {
			return 200, map[string]any{"ok": true, "removed": true, "subscription_count": 0}
		},
		PushTest: func(ctx context.Context) (int, map[string]any) {
			return 200, map[string]any{"ok": true, "sent": 1, "failed": 0}
		},
		PushPresence: func(cid string, visible bool) {
			gotPresenceCID = cid
			gotPresenceVis = visible
		},
	})

	// Gate 2: Missing Origin on write endpoints must be rejected with 403.
	for _, ep := range []string{"/__agy_push/subscribe", "/__agy_push/unsubscribe", "/__agy_push/test", "/__agy_push/presence"} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4401"+ep, bytes.NewBufferString(`{}`))
		req.Host = "127.0.0.1:4401"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Codeium-Csrf-Token", csrf)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s without Origin: expected 403, got %d", ep, rec.Code)
		}
	}

	// Gate 3: Missing CSRF token must be rejected with 403.
	reqNoCSRF := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4401/__agy_push/subscribe", bytes.NewBufferString(`{}`))
	reqNoCSRF.Host = "127.0.0.1:4401"
	reqNoCSRF.Header.Set("Origin", "http://127.0.0.1:4401")
	reqNoCSRF.Header.Set("Content-Type", "application/json")
	recNoCSRF := httptest.NewRecorder()
	srv.ServeHTTP(recNoCSRF, reqNoCSRF)
	if recNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF: expected 403, got %d", recNoCSRF.Code)
	}

	// Gate 4: Non-JSON Content-Type must be rejected with 415.
	reqBadCT := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4401/__agy_push/subscribe", bytes.NewBufferString(`{}`))
	reqBadCT.Host = "127.0.0.1:4401"
	reqBadCT.Header.Set("Origin", "http://127.0.0.1:4401")
	reqBadCT.Header.Set("Content-Type", "text/plain")
	reqBadCT.Header.Set("X-Codeium-Csrf-Token", csrf)
	recBadCT := httptest.NewRecorder()
	srv.ServeHTTP(recBadCT, reqBadCT)
	if recBadCT.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("bad Content-Type: expected 415, got %d", recBadCT.Code)
	}

	// Valid 5-gate subscribe.
	reqSub := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4401/__agy_push/subscribe", bytes.NewBufferString(`{"endpoint":"https://web.push.apple.com/abc","keys":{"p256dh":"a","auth":"b"}}`))
	reqSub.Host = "127.0.0.1:4401"
	reqSub.Header.Set("Origin", "http://127.0.0.1:4401")
	reqSub.Header.Set("Content-Type", "application/json")
	reqSub.Header.Set("X-Codeium-Csrf-Token", csrf)
	recSub := httptest.NewRecorder()
	srv.ServeHTTP(recSub, reqSub)
	if recSub.Code != http.StatusOK || gotSubEP != "https://web.push.apple.com/abc" {
		t.Fatalf("subscribe failed: code=%d ep=%q body=%s", recSub.Code, gotSubEP, recSub.Body.String())
	}

	// Presence records valid CID.
	reqPres := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4401/__agy_push/presence", bytes.NewBufferString(`{"cid":"conv-123","visible":true}`))
	reqPres.Host = "127.0.0.1:4401"
	reqPres.Header.Set("Origin", "http://127.0.0.1:4401")
	reqPres.Header.Set("Content-Type", "application/json")
	reqPres.Header.Set("X-Codeium-Csrf-Token", csrf)
	recPres := httptest.NewRecorder()
	srv.ServeHTTP(recPres, reqPres)
	if recPres.Code != http.StatusOK || gotPresenceCID != "conv-123" || !gotPresenceVis {
		t.Fatalf("presence failed: code=%d cid=%q vis=%v", recPres.Code, gotPresenceCID, gotPresenceVis)
	}

	// GET and HEAD status both succeed.
	reqSt := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4401/__agy_push/status", nil)
	reqSt.Host = "127.0.0.1:4401"
	recSt := httptest.NewRecorder()
	srv.ServeHTTP(recSt, reqSt)
	var st map[string]any
	if err := json.Unmarshal(recSt.Body.Bytes(), &st); err != nil || st["vapid_public_key"] != "PUB" {
		t.Fatalf("unexpected status response: code=%d body=%s", recSt.Code, recSt.Body.String())
	}

	reqHead := httptest.NewRequest(http.MethodHead, "http://127.0.0.1:4401/__agy_push/status", nil)
	reqHead.Host = "127.0.0.1:4401"
	recHead := httptest.NewRecorder()
	srv.ServeHTTP(recHead, reqHead)
	if recHead.Code != http.StatusOK || recHead.Body.Len() != 0 {
		t.Fatalf("unexpected HEAD status: code=%d len=%d", recHead.Code, recHead.Body.Len())
	}
}
