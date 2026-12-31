package push

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hughcube/agy-hub/internal/config"
)

// TestRFC8291AppendixAVector verifies our aes128gcm encryption byte-for-byte against RFC 8291 Appendix A.
func TestRFC8291AppendixAVector(t *testing.T) {
	mustB64 := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("decode %q: %v", s, err)
		}
		return b
	}

	uaPub := mustB64("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4")
	asPriv := mustB64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")
	authSecret := mustB64("BTBZMqHH6r4Tts7J_aSIgg")
	salt := mustB64("DGv6ra1nlYgDCS1FRnbzlw")
	plaintext := []byte("When I grow up, I want to be a watermelon")

	expected := mustB64(
		"DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml" +
			"mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT" +
			"pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN",
	)

	got, err := encryptPayloadWithParams(plaintext, uaPub, authSecret, asPriv, salt)
	if err != nil {
		t.Fatalf("encryptPayloadWithParams failed: %v", err)
	}
	if !bytes.Equal(got, expected) {
		t.Fatalf("RFC 8291 Appendix A mismatch:\ngot:  %x\nwant: %x", got, expected)
	}
}

func TestEncryptDecryptRoundTripUTF8(t *testing.T) {
	uaPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var auth [16]byte
	_, _ = rand.Read(auth[:])

	msg := []byte(`{"title":"任务已完成","body":"修复登录超时 · 点击查看结果","url":"/c/abc-123"}`)
	enc, err := EncryptPayload(msg, uaPriv.PublicKey().Bytes(), auth[:])
	if err != nil {
		t.Fatalf("EncryptPayload: %v", err)
	}
	dec, err := DecryptPayload(enc, uaPriv.Bytes(), auth[:])
	if err != nil {
		t.Fatalf("DecryptPayload: %v", err)
	}
	if !bytes.Equal(dec, msg) {
		t.Fatalf("round-trip mismatch: got %q want %q", dec, msg)
	}
}

func TestVAPIDHeaderSignVerifyAndNormalization(t *testing.T) {
	kp, err := GenerateVAPIDKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	priv, pubRaw, err := ParseVAPIDKeyPair(kp)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0).UTC()
	// Uppercase host and explicit :443 must normalize to lowercase without :443.
	hdr, err := BuildVAPIDAuthHeader("https://WEB.PUSH.APPLE.COM:443/Q12345", "", priv, pubRaw, now)
	if err != nil {
		t.Fatalf("BuildVAPIDAuthHeader: %v", err)
	}
	if !strings.HasPrefix(hdr, "vapid t=") || !strings.Contains(hdr, ", k="+kp.PublicKey) {
		t.Fatalf("unexpected VAPID header format: %s", hdr)
	}
	parts := strings.SplitN(strings.TrimPrefix(hdr, "vapid t="), ", k=", 2)
	jwtParts := strings.Split(parts[0], ".")
	if len(jwtParts) != 3 {
		t.Fatalf("invalid JWT parts: %d", len(jwtParts))
	}
	claimsBytes, err := base64.RawURLEncoding.DecodeString(jwtParts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Aud string `json:"aud"`
		Exp int64  `json:"exp"`
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Aud != "https://web.push.apple.com" || claims.Sub != defaultVAPIDSubject || claims.Exp != now.Add(vapidTokenLifetime).Unix() {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if strings.Contains(claims.Sub, ".local") || strings.Contains(claims.Sub, "localhost") {
		t.Fatalf("default VAPID subject must not use .local/localhost: %q", claims.Sub)
	}
	sigRaw, err := base64.RawURLEncoding.DecodeString(jwtParts[2])
	if err != nil || len(sigRaw) != 64 {
		t.Fatalf("invalid raw ES256 signature len=%d err=%v", len(sigRaw), err)
	}
	digest := sha256.Sum256([]byte(jwtParts[0] + "." + jwtParts[1]))
	r := new(big.Int).SetBytes(sigRaw[:32])
	s := new(big.Int).SetBytes(sigRaw[32:])
	if !ecdsa.Verify(&priv.PublicKey, digest[:], r, s) {
		t.Fatal("VAPID JWT signature failed ECDSA verification")
	}

	// .local subject must be rejected.
	if _, err := BuildVAPIDAuthHeader("https://web.push.apple.com/Q1", "mailto:a@agy-hub.local", priv, pubRaw, now); err == nil {
		t.Fatal("expected .local VAPID subject to be rejected")
	}
}

func TestValidateEndpointSSRFGuards(t *testing.T) {
	bad := []string{
		"",
		"http://web.push.apple.com/abc",
		"https://127.0.0.1/push",
		"https://localhost/push",
		"https://sub.localhost/push",
		"https://10.0.0.5/push",
		"https://192.168.1.1/push",
		"https://172.16.0.1/push",
		"https://169.254.169.254/latest/meta-data",
		"https://100.64.0.1/push",
		"https://192.0.0.1/push",
		"https://2130706433/push",
		"https://[::1]/push",
		"https://[::127.0.0.1]/push",
		"https://[2001:db8::1]/push",
		"https://[64:ff9b::169.254.169.254]/push",
		"https://[fc00::1]/push",
		"https://[fe80::1]/push",
		"https://web.push.apple.com:8443/abc",
		"https://user:pass@web.push.apple.com/abc",
		"https://web.push.apple.com/abc#frag",
		"https://web.push.apple.com/abc\nX-Inject: 1",
		"https://internal.local/abc",
	}
	for _, u := range bad {
		if _, err := ValidateEndpointURL(u); err == nil {
			t.Errorf("expected endpoint %q to be rejected", u)
		}
	}
	good := []string{
		"https://web.push.apple.com/QABCD1234",
		"https://fcm.googleapis.com/fcm/send/abc",
		"https://updates.push.services.mozilla.com/wpush/v2/xyz",
	}
	for _, u := range good {
		if _, err := ValidateEndpointURL(u); err != nil {
			t.Errorf("expected endpoint %q to be accepted, got: %v", u, err)
		}
	}

	// Fake-IP (198.18.0.0/15) must be allowed ONLY for verified official push gateways, never for arbitrary hosts or real private IPs.
	fakeIP := netip.MustParseAddr("198.18.1.52")
	if !isAllowedPushDestinationIP("web.push.apple.com", fakeIP) {
		t.Error("expected TUN Fake-IP 198.18.1.52 to be allowed for web.push.apple.com")
	}
	if !isAllowedPushDestinationIP("web.push.apple.com.", fakeIP) {
		t.Error("expected single trailing dot official gateway to be allowed")
	}
	if !isAllowedPushDestinationIP("fcm.googleapis.com", fakeIP) {
		t.Error("expected TUN Fake-IP 198.18.1.52 to be allowed for fcm.googleapis.com")
	}
	for _, spoof := range []string{"evil.example.com", "evilpush.apple.com", "web.push.apple.com.evil.com", "web.push.apple.com.."} {
		if isAllowedPushDestinationIP(spoof, fakeIP) {
			t.Errorf("expected TUN Fake-IP to be rejected for spoofed host %q", spoof)
		}
	}
	for _, lit := range []string{"https://198.18.1.52/push", "https://[::ffff:198.18.1.52]/push"} {
		if _, err := ValidateEndpointURL(lit); err == nil {
			t.Errorf("expected direct Fake-IP literal %q to be rejected", lit)
		}
	}
	for _, priv := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "::1"} {
		if isAllowedPushDestinationIP("web.push.apple.com", netip.MustParseAddr(priv)) {
			t.Errorf("expected real private/loopback IP %s to remain blocked even for official gateway", priv)
		}
	}
}

func makeTestSub(t *testing.T, ep string) (string, string, string) {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var auth [16]byte
	_, _ = rand.Read(auth[:])
	return ep, base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()), base64.RawURLEncoding.EncodeToString(auth[:])
}

func TestConfigPushRoundTripAndValidation(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	raw := `{
		"launch_mode": "local",
		"push": {
			"enabled": true,
			"min_duration_secs": 5,
			"cooldown_secs": 10,
			"suppress_when_visible": true,
			"subject": "mailto:ops@example.com"
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, paths, err := config.LoadStrict(cfgPath, true, config.Overrides{HomeDir: tmp, ConfigFile: cfgPath}, true)
	if err != nil {
		t.Fatalf("LoadStrict with push section failed: %v", err)
	}
	if !cfg.Push.Enabled || cfg.Push.MinDurationSecs != 5 || !cfg.Push.SuppressWhenVisible || cfg.Push.Subject != "mailto:ops@example.com" {
		t.Fatalf("unexpected push config: %+v", cfg.Push)
	}
	if paths.VAPIDKeyFile == "" || paths.PushSubsFile == "" {
		t.Fatalf("missing push paths: %+v", paths)
	}

	// Config.Save() output must be re-loadable under DisallowUnknownFields.
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	if _, _, err := config.LoadStrict(cfgPath, true, config.Overrides{HomeDir: tmp, ConfigFile: cfgPath}, true); err != nil {
		t.Fatalf("Reload after Save failed: %v", err)
	}

	// Invalid .local subject must fail validation.
	badRaw := `{"launch_mode":"local","push":{"subject":"mailto:a@agy.local"}}`
	if err := os.WriteFile(cfgPath, []byte(badRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := config.LoadStrict(cfgPath, true, config.Overrides{HomeDir: tmp, ConfigFile: cfgPath}, true); err == nil {
		t.Fatal("expected .local push.subject to fail validation")
	}
}

func TestManagerLifecycleAndTransitions(t *testing.T) {
	tmp := t.TempDir()
	vapidPath := filepath.Join(tmp, "vapid.json")
	subsPath := filepath.Join(tmp, "push_subs.json")

	cfg := config.Default().Push
	if cfg.SuppressWhenVisible {
		t.Fatal("expected default SuppressWhenVisible=false so in-app notifications are not suppressed")
	}
	cfg.MinDurationSecs = 10
	cfg.CooldownSecs = 15
	cfg.SuppressWhenVisible = true

	curTime := time.Unix(1700000000, 0)
	mgr := NewManager(cfg, "https://hub.example.com/", vapidPath, subsPath)
	mgr.nowFn = func() time.Time { return curTime }

	if !mgr.Enabled() {
		t.Fatal("expected manager to be enabled")
	}
	if got := mgr.effectiveSubjectLocked(); got != "https://hub.example.com" {
		t.Fatalf("expected subject derived from public_url, got %q", got)
	}

	ep, p256dh, auth := makeTestSub(t, "https://web.push.apple.com/test-sub-1")
	if _, err := mgr.Subscribe(ep, p256dh, auth, "Mozilla/5.0 iPhone"); err != nil {
		t.Fatalf("Subscribe failed: %v", err)
	}
	if !mgr.HasSubscriptions() {
		t.Fatal("expected HasSubscriptions=true")
	}

	// Reload from disk into a fresh manager to verify persistence.
	mgr2 := NewManager(cfg, "https://hub.example.com/", vapidPath, subsPath)
	if st := mgr2.Status(ep); !st.Subscribed || st.SubscriptionCount != 1 || st.VAPIDPublicKey == "" || !st.SuppressWhenVisible {
		t.Fatalf("persisted reload mismatch: %+v", st)
	}

	sentCh := make(chan NotificationPayload, 8)
	mgr.sendOverride = func(_ context.Context, _ Subscription, payload []byte) (int, error) {
		var np NotificationPayload
		_ = json.Unmarshal(payload, &np)
		sentCh <- np
		return http.StatusCreated, nil
	}

	// 1) Initial seed snapshot must NOT trigger notifications.
	mgr.ObserveSummaries(map[string]any{
		"c-old": map[string]any{"status": "CASCADE_RUN_STATUS_IDLE", "waitingSteps": []any{map[string]any{"stepIndex": 1}}, "summary": "Old"},
	})
	select {
	case got := <-sentCh:
		t.Fatalf("unexpected notification on initial seed: %+v", got)
	case <-time.After(60 * time.Millisecond):
	}

	// 2) Short task (< MinDurationSecs) completing must NOT trigger notification.
	mgr.ObserveSummaries(map[string]any{
		"c-short": map[string]any{"status": "CASCADE_RUN_STATUS_RUNNING", "summary": "Quick Q"},
	})
	curTime = curTime.Add(5 * time.Second)
	mgr.ObserveSummaries(map[string]any{
		"c-short": map[string]any{"status": "CASCADE_RUN_STATUS_IDLE", "summary": "Quick Q"},
	})
	select {
	case got := <-sentCh:
		t.Fatalf("unexpected notification for short task: %+v", got)
	case <-time.After(60 * time.Millisecond):
	}

	// 3) CASCADE_RUN_STATUS_CANCELING must NOT prematurely fire "complete"; final interrupted IDLE fires "error".
	mgr.ObserveSummaries(map[string]any{
		"c-cancel": map[string]any{"status": "CASCADE_RUN_STATUS_RUNNING", "summary": "Long Job"},
	})
	curTime = curTime.Add(20 * time.Second)
	mgr.ObserveSummaries(map[string]any{
		"c-cancel": map[string]any{"status": "CASCADE_RUN_STATUS_CANCELING", "summary": "Long Job"},
	})
	select {
	case got := <-sentCh:
		t.Fatalf("CANCELING must not trigger notification, got: %+v", got)
	case <-time.After(60 * time.Millisecond):
	}
	curTime = curTime.Add(2 * time.Second)
	mgr.ObserveSummaries(map[string]any{
		"c-cancel": map[string]any{"status": "CASCADE_RUN_STATUS_IDLE", "interrupted": true, "summary": "Long Job"},
	})
	select {
	case got := <-sentCh:
		if got.Kind != "error" || got.URL != "/c/c-cancel" {
			t.Fatalf("expected error notification after cancel, got: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for cancel error notification")
	}

	// 4) Historical pre-warmed conversations & background-task-only notFullyIdle (empty waitingSteps)
	// must NOT fire false alerts; only non-empty waitingSteps triggers "waiting".
	mgr.ObserveSummaries(map[string]any{
		"c-hist-err":  map[string]any{"status": "CASCADE_RUN_STATUS_IDLE", "interrupted": true, "lastModifiedTime": curTime.Add(-48 * time.Hour).UTC().Format(time.RFC3339), "summary": "Old Failed"},
		"c-hist-wait": map[string]any{"status": "CASCADE_RUN_STATUS_IDLE", "waitingSteps": []any{map[string]any{"stepIndex": 2}}, "summary": "Old No Timestamp"},
		"c-bg-only":   map[string]any{"status": "CASCADE_RUN_STATUS_IDLE", "notFullyIdle": true, "backgroundTaskCount": float64(1), "lastModifiedTime": curTime.Add(-2 * time.Second).UTC().Format(time.RFC3339), "summary": "Running Bg Task"},
	})
	select {
	case got := <-sentCh:
		t.Fatalf("historical or background-task-only session must not trigger push, got: %+v", got)
	case <-time.After(60 * time.Millisecond):
	}

	mgr.ObserveSummaries(map[string]any{
		"c-wait": map[string]any{
			"status":           "CASCADE_RUN_STATUS_RUNNING",
			"notFullyIdle":     true,
			"waitingSteps":     []any{map[string]any{"stepIndex": 5}},
			"lastModifiedTime": curTime.Add(-3 * time.Second).UTC().Format(time.RFC3339),
			"summary":          "Deploy Prod",
		},
	})
	select {
	case got := <-sentCh:
		if got.Kind != "waiting" || got.URL != "/c/c-wait" || !strings.Contains(got.Body, "Deploy Prod") {
			t.Fatalf("unexpected waiting notification: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for approval notification")
	}

	// 5) RUNNING -> WAITING (waitingSteps) -> RUNNING -> IDLE preserves total elapsed time across approval pause.
	mgr.ObserveSummaries(map[string]any{
		"c-resume": map[string]any{"status": "CASCADE_RUN_STATUS_RUNNING", "summary": "Resumed"},
	})
	curTime = curTime.Add(8 * time.Second)
	mgr.ObserveSummaries(map[string]any{
		"c-resume": map[string]any{"status": "CASCADE_RUN_STATUS_RUNNING", "waitingSteps": []any{map[string]any{"stepIndex": 3}}, "summary": "Resumed"},
	})
	<-sentCh // consume waiting
	curTime = curTime.Add(4 * time.Second)
	mgr.ObserveSummaries(map[string]any{
		"c-resume": map[string]any{"status": "CASCADE_RUN_STATUS_RUNNING", "summary": "Resumed"},
	})
	curTime = curTime.Add(3 * time.Second)
	mgr.ObserveSummaries(map[string]any{
		"c-resume": map[string]any{"status": "CASCADE_RUN_STATUS_IDLE", "summary": "Resumed"},
	})
	select {
	case got := <-sentCh:
		if got.Kind != "complete" || got.URL != "/c/c-resume" {
			t.Fatalf("expected complete notification preserving elapsed time, got: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for resumed completion notification")
	}

	// 6) Subagent completion/error must NOT spam; subagent waiting routes to root conversation.
	mgr.ObserveSummaries(map[string]any{
		"c-root": map[string]any{"status": "CASCADE_RUN_STATUS_RUNNING", "summary": "Main Task"},
		"c-sub-1": map[string]any{
			"status":             "CASCADE_RUN_STATUS_RUNNING",
			"trajectoryMetadata": map[string]any{"parentConversationId": "c-root", "rootConversationId": "c-root", "nestingDepth": float64(1)},
		},
	})
	curTime = curTime.Add(20 * time.Second)
	mgr.ObserveSummaries(map[string]any{
		"c-root": map[string]any{"status": "CASCADE_RUN_STATUS_RUNNING", "summary": "Main Task"},
		"c-sub-1": map[string]any{
			"status":             "CASCADE_RUN_STATUS_IDLE",
			"trajectoryMetadata": map[string]any{"parentConversationId": "c-root", "rootConversationId": "c-root", "nestingDepth": float64(1)},
		},
	})
	select {
	case got := <-sentCh:
		t.Fatalf("subagent completion must not trigger push, got: %+v", got)
	case <-time.After(60 * time.Millisecond):
	}

	// Subagent waiting for permission approval routes notification directly to /c/c-root with parent title,
	// and a second sibling subagent entering waiting within CooldownSecs is debounced against c-root.
	mgr.ObserveSummaries(map[string]any{
		"c-root": map[string]any{"status": "CASCADE_RUN_STATUS_RUNNING", "summary": "Main Task"},
		"c-sub-2": map[string]any{
			"status":             "CASCADE_RUN_STATUS_RUNNING",
			"waitingSteps":       []any{map[string]any{"stepIndex": 7}},
			"lastModifiedTime":   curTime.Add(-2 * time.Second).UTC().Format(time.RFC3339),
			"trajectoryMetadata": map[string]any{"parentConversationId": "c-root", "rootConversationId": "c-root", "nestingDepth": float64(1)},
		},
	})
	select {
	case got := <-sentCh:
		if got.Kind != "waiting" || got.URL != "/c/c-root" || !strings.Contains(got.Body, "Main Task") {
			t.Fatalf("expected subagent waiting routed to /c/c-root, got: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for subagent approval notification")
	}
	curTime = curTime.Add(2 * time.Second)
	mgr.ObserveSummaries(map[string]any{
		"c-root": map[string]any{"status": "CASCADE_RUN_STATUS_RUNNING", "summary": "Main Task"},
		"c-sub-3": map[string]any{
			"status":             "CASCADE_RUN_STATUS_RUNNING",
			"waitingSteps":       []any{map[string]any{"stepIndex": 8}},
			"lastModifiedTime":   curTime.Add(-1 * time.Second).UTC().Format(time.RFC3339),
			"trajectoryMetadata": map[string]any{"parentConversationId": "c-root", "rootConversationId": "c-root", "nestingDepth": float64(1)},
		},
	})
	select {
	case got := <-sentCh:
		t.Fatalf("sibling subagent waiting within c-root cooldown must be debounced, got: %+v", got)
	case <-time.After(60 * time.Millisecond):
	}

	// Root conversation with null/empty subagentSpec must NOT be misclassified as subagent.
	mgr.ObserveSummaries(map[string]any{
		"c-root-empty-spec": map[string]any{
			"status":             "CASCADE_RUN_STATUS_RUNNING",
			"summary":            "Root With Empty Spec",
			"trajectoryMetadata": map[string]any{"subagentSpec": map[string]any{}, "nestingDepth": float64(0)},
		},
	})
	curTime = curTime.Add(20 * time.Second)
	mgr.ObserveSummaries(map[string]any{
		"c-root-empty-spec": map[string]any{
			"status":             "CASCADE_RUN_STATUS_IDLE",
			"summary":            "Root With Empty Spec",
			"trajectoryMetadata": map[string]any{"subagentSpec": nil, "nestingDepth": float64(0)},
		},
	})
	select {
	case got := <-sentCh:
		if got.Kind != "complete" || got.URL != "/c/c-root-empty-spec" {
			t.Fatalf("expected root with empty/null subagentSpec to fire complete, got: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for root-empty-spec completion notification")
	}

	// User-initiated cancel (EXECUTOR_TERMINATION_REASON_USER_CANCELED) must NOT fire error/complete,
	// and a subsequent normal turn on the same conversation MUST still fire complete.
	mgr.ObserveSummaries(map[string]any{
		"c-user-cancel": map[string]any{"status": "CASCADE_RUN_STATUS_RUNNING", "summary": "User Stop"},
	})
	curTime = curTime.Add(20 * time.Second)
	mgr.ObserveSummaries(map[string]any{
		"c-user-cancel": map[string]any{
			"status":                          "CASCADE_RUN_STATUS_IDLE",
			"interrupted":                     true,
			"latestExecutorTerminationReason": "EXECUTOR_TERMINATION_REASON_USER_CANCELED",
			"summary":                         "User Stop",
		},
	})
	select {
	case got := <-sentCh:
		t.Fatalf("USER_CANCELED must not trigger push, got: %+v", got)
	case <-time.After(60 * time.Millisecond):
	}
	curTime = curTime.Add(5 * time.Second)
	mgr.ObserveSummaries(map[string]any{
		"c-user-cancel": map[string]any{"status": "CASCADE_RUN_STATUS_RUNNING", "summary": "User Stop"},
	})
	curTime = curTime.Add(20 * time.Second)
	mgr.ObserveSummaries(map[string]any{
		"c-user-cancel": map[string]any{
			"status":                          "CASCADE_RUN_STATUS_IDLE",
			"latestExecutorTerminationReason": "EXECUTOR_TERMINATION_REASON_NO_TOOL_CALL",
			"summary":                         "User Stop",
		},
	})
	select {
	case got := <-sentCh:
		if got.Kind != "complete" || got.URL != "/c/c-user-cancel" {
			t.Fatalf("expected subsequent turn after USER_CANCELED to fire complete, got: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for post-cancel completion notification")
	}

	// 7) Foreground visible presence suppresses notification when SuppressWhenVisible=true.
	mgr.RecordPresence("c-vis", true)
	mgr.ObserveSummaries(map[string]any{
		"c-vis": map[string]any{"status": "CASCADE_RUN_STATUS_RUNNING", "summary": "Active Tab"},
	})
	curTime = curTime.Add(20 * time.Second)
	mgr.ObserveSummaries(map[string]any{
		"c-vis": map[string]any{"status": "CASCADE_RUN_STATUS_IDLE", "summary": "Active Tab"},
	})
	select {
	case got := <-sentCh:
		t.Fatalf("expected foreground presence to suppress push, got: %+v", got)
	case <-time.After(60 * time.Millisecond):
	}

	// 7) Error sanitization never leaks secret endpoint URLs.
	mgr.sendOverride = func(_ context.Context, sub Subscription, _ []byte) (int, error) {
		return 0, &url.Error{Op: "Post", URL: sub.Endpoint, Err: context.DeadlineExceeded}
	}
	resErr := mgr.SendTest(context.Background())
	if resErr.OK || len(resErr.Errors) == 0 || strings.Contains(resErr.Errors[0], "web.push.apple.com") {
		t.Fatalf("error message leaked secret endpoint URL: %+v", resErr)
	}

	// 8) Rate-limited SendTest rejects immediate repeat, then HTTP 410 prunes dead subscription.
	resRate := mgr.SendTest(context.Background())
	if resRate.OK {
		t.Fatalf("expected rate-limited SendTest to fail: %+v", resRate)
	}
	curTime = curTime.Add(testCooldown + time.Second)
	mgr.sendOverride = func(_ context.Context, _ Subscription, _ []byte) (int, error) {
		return http.StatusGone, nil
	}
	res := mgr.SendTest(context.Background())
	if res.OK || res.Removed != 1 {
		t.Fatalf("expected 410 to prune subscription, got: %+v", res)
	}
	if mgr.HasSubscriptions() {
		t.Fatal("expected dead subscription to be removed")
	}
}

func TestSendOneBlocksCustomEndpointOverOutboundProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:18080")
	t.Setenv("https_proxy", "http://127.0.0.1:18080")
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	tmp := t.TempDir()
	cfg := config.Default().Push
	mgr := NewManager(cfg, "https://agy.example.com", filepath.Join(tmp, "vapid.json"), filepath.Join(tmp, "subs.json"))
	uaPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uaPub := uaPriv.PublicKey().Bytes()
	authRaw := make([]byte, 16)
	if _, err := rand.Read(authRaw); err != nil {
		t.Fatal(err)
	}
	sub := Subscription{
		Endpoint: "https://evil-rebinding.example.com/push/123",
		P256dh:   base64.RawURLEncoding.EncodeToString(uaPub),
		Auth:     base64.RawURLEncoding.EncodeToString(authRaw),
	}
	_, err = mgr.sendOne(context.Background(), sub, []byte(`{"title":"t"}`), mgr.privKey, mgr.pubRaw, "mailto:test@example.com")
	if err == nil || !strings.Contains(err.Error(), "outbound proxy") {
		t.Fatalf("expected custom endpoint over outbound proxy to be rejected, got err=%v", err)
	}
}

func TestRecordPresenceBoundsAndStopDrainsBroadcasts(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default().Push
	mgr := NewManager(cfg, "https://agy.example.com", filepath.Join(tmp, "vapid.json"), filepath.Join(tmp, "subs.json"))

	// Reject unsafe CIDs and enforce hard cap (256) on presenceCID.
	mgr.RecordPresence("../escape", true)
	for i := 0; i < 300; i++ {
		mgr.RecordPresence(fmt.Sprintf("cid-%04d", i), true)
	}
	mgr.mu.Lock()
	gotLen := len(mgr.presenceCID)
	_, hasUnsafe := mgr.presenceCID["../escape"]
	mgr.mu.Unlock()
	if hasUnsafe {
		t.Fatal("expected unsafe CID to be ignored by RecordPresence")
	}
	if gotLen > 256 {
		t.Fatalf("expected presenceCID bounded <= 256, got %d", gotLen)
	}

	// Verify Stop waits for in-flight async broadcasts.
	mgr.wg.Add(1)
	drained := false
	go func() {
		defer mgr.wg.Done()
		time.Sleep(40 * time.Millisecond)
		drained = true
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	mgr.Stop(ctx)
	if !drained {
		t.Fatal("expected Manager.Stop to wait for in-flight broadcasts")
	}

	// Verify stopped manager refuses new async broadcasts without panicking on WaitGroup.
	mgr.ObserveSummaries(map[string]any{
		"cid-after-stop": map[string]any{"status": "IDLE"},
	})
}
