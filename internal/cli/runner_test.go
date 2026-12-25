package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/service"
)

func TestBuildHandoffRunArgsPreservesOverrides(t *testing.T) {
	paths := &config.ResolvedPaths{ConfigFile: "/tmp/custom/config.json"}
	base := []string{
		"run", "--daemon",
		"--config", "/tmp/custom/config.json",
		"--home", "/tmp/custom-home",
		"--log-file", "/tmp/custom.log",
		"--run-dir", "/tmp/run",
		"--cache-dir", "/tmp/cache",
		"--agy-bin", "/opt/agy",
		"--launch-mode", "local",
		"--hub-port", "4410",
		"--debug",
	}
	noProbe := true
	req := &service.RestartRequest{
		LaunchMode: "tunnel",
		SSHBackend: "gossh",
		ProxyPort:  4499,
		NoProbe:    &noProbe,
	}
	got := buildHandoffRunArgs(base, paths, req)
	want := []string{
		"run", "--daemon",
		"--config", "/tmp/custom/config.json",
		"--home", "/tmp/custom-home",
		"--log-file", "/tmp/custom.log",
		"--run-dir", "/tmp/run",
		"--cache-dir", "/tmp/cache",
		"--agy-bin", "/opt/agy",
		"--launch-mode", "tunnel",
		"--hub-port", "4410",
		"--debug",
		"--ssh-backend", "gossh",
		"--proxy-port", "4499",
		"--no-probe",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("handoff args mismatch:\n got: %v\nwant: %v", got, want)
	}
}

func TestRenderRestartSummaryProducesSingleValidJSONObject(t *testing.T) {
	var buf bytes.Buffer
	rep := &Reporter{out: &buf, errW: &buf, asJS: true}
	cfg := config.Default()
	paths := &config.ResolvedPaths{
		ConfigFile: "/tmp/c.json",
		LogFile:    "/tmp/a.log",
		ErrLogFile: "/tmp/e.log",
	}
	stopRes := &service.StopResult{OK: true, WasRunning: true, PID: 1234, Elapsed: 0.4}
	startRes := &service.StartResult{OK: true, DaemonPID: 5678, Elapsed: 1.2}
	rep.RenderRestartSummary(cfg, paths, stopRes, startRes)

	dec := json.NewDecoder(&buf)
	var parsed map[string]any
	if err := dec.Decode(&parsed); err != nil {
		t.Fatalf("expected valid single JSON object, got decode err: %v\nraw=%s", err, buf.String())
	}
	if parsed["action"] != "restart" || parsed["ok"] != true {
		t.Fatalf("unexpected restart JSON payload: %#v", parsed)
	}
	var trailing any
	if err := dec.Decode(&trailing); err == nil {
		t.Fatalf("expected exactly one JSON object, found trailing value: %#v", trailing)
	}
}

func TestCLIExplicitMissingConfigReturnsValidationError(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.json")
	cmd := NewRootCmd(BuildInfo{Version: "test"})
	cmd.SetArgs([]string{"--config", missing, "validate"})
	err := cmd.Execute()
	if err == nil {
		t.Fatalf("expected error for missing explicit --config")
	}
	var valErr *config.ValidationError
	if !errors.As(err, &valErr) {
		t.Fatalf("expected ValidationError (exit code 2), got %T: %v", err, err)
	}
}

func TestCLIProbeWorksWhenDisabledInConfigAndUnrelatedSSHInvalid(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.json")
	raw := `{
		"launch_mode": "tunnel",
		"ssh": {"enabled": true, "host": "", "host_key": ""},
		"network_probe": {
			"enabled": false,
			"url": "` + srv.URL + `",
			"method": "GET",
			"consecutive_successes": 1,
			"timeout_secs": 3,
			"success_interval_secs": 0.1
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := NewRootCmd(BuildInfo{Version: "test"})
	cmd.SetArgs([]string{"--config", cfgPath, "probe"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("probe should ignore unrelated SSH validation and force-enable probing, got err: %v", err)
	}
}

func TestCLIStatusDegradesGracefullyOnMalformedConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(cfgPath, []byte(`{not valid json`), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := NewRootCmd(BuildInfo{Version: "test"})
	cmd.SetArgs([]string{"--config", cfgPath, "--home", dir, "status", "--json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("status should degrade gracefully on malformed config, got err: %v", err)
	}

	// stop must also work on malformed config so operators can stop a running daemon.
	cmdStop := NewRootCmd(BuildInfo{Version: "test"})
	cmdStop.SetArgs([]string{"--config", cfgPath, "--home", dir, "stop", "--json"})
	if err := cmdStop.Execute(); err != nil {
		t.Fatalf("stop should degrade gracefully on malformed config, got err: %v", err)
	}
}

func TestExecuteHubRefreshFrontendContractMatrix(t *testing.T) {
	ctx := context.Background()
	noRestart := func() (bool, float64) { return false, 0 }
	okRestart := func() (bool, string, float64) { return true, "", 0 }
	inspectOK := func(synced, stale, busy int) func(context.Context) map[string]any {
		return func(context.Context) map[string]any {
			return map[string]any{"ok": true, "synced": synced, "stale_count": stale, "hub_busy_count": busy}
		}
	}

	// 1. Already restarting -> 409 reason=restarting
	code, body := executeHubRefresh(ctx, func() (bool, float64) { return true, 0 }, inspectOK(0, 0, 0), okRestart, false, false, false)
	if code != 409 || body["reason"] != "restarting" || body["action"] != "restarting" {
		t.Fatalf("restarting mismatch: code=%d body=%#v", code, body)
	}

	// 2. Synced=0, stale=0 -> 200 action=noop (even during cooldown)
	code, body = executeHubRefresh(ctx, func() (bool, float64) { return false, 3.2 }, inspectOK(0, 0, 0), okRestart, false, false, false)
	if code != 200 || body["action"] != "noop" {
		t.Fatalf("noop mismatch: code=%d body=%#v", code, body)
	}

	// 3. Synced>0, stale=0 -> 200 action=synced
	code, body = executeHubRefresh(ctx, noRestart, inspectOK(2, 0, 0), okRestart, false, false, false)
	if code != 200 || body["action"] != "synced" {
		t.Fatalf("synced mismatch: code=%d body=%#v", code, body)
	}

	// 4. reload_anyway=true without confirm_restart MUST still return 409 restart_confirm_required
	code, body = executeHubRefresh(ctx, noRestart, inspectOK(0, 0, 0), okRestart, false, true, false)
	if code != 409 || body["reason"] != "restart_confirm_required" {
		t.Fatalf("reload_anyway confirm gate mismatch: code=%d body=%#v", code, body)
	}

	// 5. reload_anyway=true with confirm_restart=true -> 202 action=restarting
	code, body = executeHubRefresh(ctx, noRestart, inspectOK(0, 0, 0), okRestart, false, true, true)
	if code != 202 || body["action"] != "restarting" {
		t.Fatalf("confirmed reload_anyway mismatch: code=%d body=%#v", code, body)
	}

	// 6. stale>0 with busy>0 and force=false -> 409 hub_busy
	code, body = executeHubRefresh(ctx, noRestart, inspectOK(0, 1, 1), okRestart, false, false, true)
	if code != 409 || body["reason"] != "hub_busy" {
		t.Fatalf("hub_busy mismatch: code=%d body=%#v", code, body)
	}

	// 7. force=true bypasses inspect failure -> 202 action=restarting
	failInspect := func(context.Context) map[string]any { return map[string]any{"ok": false, "reason": "db_unavailable"} }
	code, body = executeHubRefresh(ctx, noRestart, failInspect, okRestart, true, false, false)
	if code != 202 || body["action"] != "restarting" {
		t.Fatalf("force bypass inspect failure mismatch: code=%d body=%#v", code, body)
	}

	// 8. Cooldown blocks confirmed restart -> 429 cooldown
	code, body = executeHubRefresh(ctx, func() (bool, float64) { return false, 2.5 }, inspectOK(0, 1, 0), okRestart, false, false, true)
	if code != 429 || body["reason"] != "cooldown" {
		t.Fatalf("cooldown mismatch: code=%d body=%#v", code, body)
	}
}
