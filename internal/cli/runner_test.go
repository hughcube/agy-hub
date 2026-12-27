package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/probe"
	"github.com/hughcube/agy-hub/internal/service"
)

func TestCobraMousetrapDisabled(t *testing.T) {
	if cobra.MousetrapHelpText != "" {
		t.Fatalf("expected cobra.MousetrapHelpText to be empty so Windows autostart is never blocked, got %q", cobra.MousetrapHelpText)
	}
}

func TestCLIRunAutostartConfigErrorLogsToErrLog(t *testing.T) {
	dir := t.TempDir()
	missingCfg := filepath.Join(dir, "missing.json")
	errLog := filepath.Join(dir, "logs", "agy-hub.err.log")
	logFile := filepath.Join(dir, "logs", "agy-hub.log")

	cmd := NewRootCmd(BuildInfo{Version: "test"})
	cmd.SetArgs([]string{
		"--home", dir,
		"--log-file", logFile,
		"--config", missingCfg,
		"run", "--daemon", "--autostart",
	})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error for missing explicit --config in autostart run")
	}
	var valErr *config.ValidationError
	if !errors.As(err, &valErr) {
		t.Fatalf("expected ValidationError, got %T: %v", err, err)
	}
	b, readErr := os.ReadFile(errLog)
	if readErr != nil {
		t.Fatalf("expected autostart config error to be persisted in err log %s: %v", errLog, readErr)
	}
	if !strings.Contains(string(b), "autostart config error") {
		t.Fatalf("unexpected err log contents: %q", string(b))
	}
}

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
	runningHub := func() string { return "running" }
	noRestart := func() (bool, float64) { return false, 0 }
	okRestart := func() (bool, string, float64) { return true, "", 0 }
	inspectOK := func(synced, stale, busy int) func(context.Context) map[string]any {
		return func(context.Context) map[string]any {
			return map[string]any{"ok": true, "synced": synced, "stale_count": stale, "hub_busy_count": busy}
		}
	}

	// 1. Already restarting -> 409 reason=restarting
	code, body := executeHubRefresh(ctx, runningHub, func() (bool, float64) { return true, 0 }, inspectOK(0, 0, 0), okRestart, false, false, false)
	if code != 409 || body["reason"] != "restarting" || body["action"] != "restarting" {
		t.Fatalf("restarting mismatch: code=%d body=%#v", code, body)
	}

	// 1b. Hub state starting / soft_restarting / restarting -> 409 restarting; stopped / error -> 503 hub_not_ready
	for _, st := range []string{"starting", "soft_restarting", "restarting"} {
		code, body = executeHubRefresh(ctx, func() string { return st }, noRestart, inspectOK(0, 0, 0), okRestart, false, false, false)
		if code != 409 || body["reason"] != "restarting" || body["action"] != "restarting" || body["reloading"] != true {
			t.Fatalf("hubState %q mismatch: code=%d body=%#v", st, code, body)
		}
	}
	for _, st := range []string{"stopped", "error", "waiting_network"} {
		code, body = executeHubRefresh(ctx, func() string { return st }, noRestart, inspectOK(0, 0, 0), okRestart, false, false, false)
		if code != 503 || body["reason"] != "hub_not_ready" {
			t.Fatalf("hubState %q mismatch: code=%d body=%#v", st, code, body)
		}
	}

	// 2. Synced=0, stale=0 -> 200 action=noop (even during cooldown)
	code, body = executeHubRefresh(ctx, runningHub, func() (bool, float64) { return false, 3.2 }, inspectOK(0, 0, 0), okRestart, false, false, false)
	if code != 200 || body["action"] != "noop" {
		t.Fatalf("noop mismatch: code=%d body=%#v", code, body)
	}

	// 3. Synced>0, stale=0 -> 200 action=synced
	code, body = executeHubRefresh(ctx, runningHub, noRestart, inspectOK(2, 0, 0), okRestart, false, false, false)
	if code != 200 || body["action"] != "synced" {
		t.Fatalf("synced mismatch: code=%d body=%#v", code, body)
	}

	// 4. reload_anyway=true without confirm_restart MUST still return 409 restart_confirm_required + schema fields
	code, body = executeHubRefresh(ctx, runningHub, noRestart, inspectOK(0, 0, 0), okRestart, false, true, false)
	if code != 409 || body["reason"] != "restart_confirm_required" || body["action"] != "confirm_required" || body["requires_restart"] != true {
		t.Fatalf("reload_anyway confirm gate mismatch: code=%d body=%#v", code, body)
	}

	// 5. reload_anyway=true with confirm_restart=true -> 202 action=restarting
	code, body = executeHubRefresh(ctx, runningHub, noRestart, inspectOK(0, 0, 0), okRestart, false, true, true)
	if code != 202 || body["action"] != "restarting" {
		t.Fatalf("confirmed reload_anyway mismatch: code=%d body=%#v", code, body)
	}

	// 6. stale>0 with busy>0 and force=false -> 409 hub_busy + schema fields
	code, body = executeHubRefresh(ctx, runningHub, noRestart, inspectOK(0, 1, 1), okRestart, false, false, true)
	if code != 409 || body["reason"] != "hub_busy" || body["action"] != "confirm_required" || body["requires_restart"] != true {
		t.Fatalf("hub_busy mismatch: code=%d body=%#v", code, body)
	}

	// 7. force=true bypasses inspect failure -> 202 action=restarting
	failInspect := func(context.Context) map[string]any { return map[string]any{"ok": false, "reason": "db_unavailable"} }
	code, body = executeHubRefresh(ctx, runningHub, noRestart, failInspect, okRestart, true, false, false)
	if code != 202 || body["action"] != "restarting" {
		t.Fatalf("force bypass inspect failure mismatch: code=%d body=%#v", code, body)
	}

	// 8. Cooldown blocks confirmed restart -> 429 cooldown
	code, body = executeHubRefresh(ctx, runningHub, func() (bool, float64) { return false, 2.5 }, inspectOK(0, 1, 0), okRestart, false, false, true)
	if code != 429 || body["reason"] != "cooldown" {
		t.Fatalf("cooldown mismatch: code=%d body=%#v", code, body)
	}

	// 9. Sync disabled (refreshAndInspect == nil): !confirmRestart && !force -> 409 restart_confirm_required (NOT 200 noop!)
	code, body = executeHubRefresh(ctx, runningHub, noRestart, nil, okRestart, false, false, false)
	if code != 409 || body["reason"] != "restart_confirm_required" || body["action"] != "confirm_required" || body["requires_restart"] != true || body["synced"] != 0 || body["stale_count"] != 0 || body["hub_busy_count"] != 0 {
		t.Fatalf("sync-disabled confirm gate mismatch: code=%d body=%#v", code, body)
	}
	code, body = executeHubRefresh(ctx, runningHub, noRestart, nil, okRestart, false, false, true)
	if code != 202 || body["action"] != "restarting" {
		t.Fatalf("sync-disabled confirmed restart mismatch: code=%d body=%#v", code, body)
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	defer func() { os.Stdout = old }()

	fn()
	_ = w.Close()
	b, _ := io.ReadAll(r)
	_ = r.Close()
	return string(b)
}

func TestCLIStartAndRestartJSONValidationErrorExitCode2(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.json")
	for _, sub := range []string{"start", "restart"} {
		var execErr error
		out := captureStdout(t, func() {
			cmd := NewRootCmd(BuildInfo{Version: "test"})
			cmd.SetArgs([]string{"--config", missing, sub, "--json"})
			execErr = cmd.Execute()
		})
		var ecErr *ExitCodeError
		if !errors.As(execErr, &ecErr) || ecErr.Code != 2 {
			t.Fatalf("%s --json expected ExitCodeError{Code: 2}, got %T (%v)", sub, execErr, execErr)
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatalf("%s --json emitted invalid JSON: %v\nraw=%s", sub, err, out)
		}
		if parsed["action"] != sub || parsed["ok"] != false || parsed["error"] == "" {
			t.Fatalf("%s --json unexpected payload: %#v", sub, parsed)
		}
	}
}

func TestCLIValidateCollectsAllErrorsAndPrintsProxyTunnelSummary(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "bad-multi.json")
	// Trigger BOTH config validation error (invalid launch_mode) AND ResolveAgyExecutable error (missing agy_bin).
	raw := `{
		"launch_mode": "invalid_mode",
		"agy_bin": "` + filepath.ToSlash(filepath.Join(dir, "nonexistent-agy-bin")) + `"
	}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := NewRootCmd(BuildInfo{Version: "test"})
	cmd.SetArgs([]string{"--config", cfgPath, "--home", dir, "validate"})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected validate error")
	}
	var valErr *config.ValidationError
	if !errors.As(err, &valErr) {
		t.Fatalf("expected ValidationError for invalid config, got %T: %v", err, err)
	}
	if !strings.Contains(err.Error(), "launch_mode") || !strings.Contains(err.Error(), "nonexistent-agy-bin") {
		t.Fatalf("expected validate to collect ALL errors (config + agy_bin), got: %v", err)
	}

	// Valid config with an existing dummy executable prints proxy=<bool>, tunnel=<bool>.
	dummyBin := filepath.Join(dir, "agy-dummy")
	if err := os.WriteFile(dummyBin, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	validCfgPath := filepath.Join(dir, "valid.json")
	validRaw := `{
		"launch_mode": "local",
		"agy_bin": "` + filepath.ToSlash(dummyBin) + `",
		"network_probe": {"enabled": false}
	}`
	if err := os.WriteFile(validCfgPath, []byte(validRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	var vErr error
	out := captureStdout(t, func() {
		cmd2 := NewRootCmd(BuildInfo{Version: "test"})
		cmd2.SetArgs([]string{"--config", validCfgPath, "--home", dir, "validate"})
		vErr = cmd2.Execute()
	})
	if vErr != nil {
		t.Fatalf("valid validate failed: %v", vErr)
	}
	if !strings.Contains(out, "proxy=true") || !strings.Contains(out, "tunnel=false") {
		t.Fatalf("expected proxy=true and tunnel=false in validate summary, got:\n%s", out)
	}
}

func TestCLIProbeOnceFailureIncludesStatusAndLatency(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "probe.json")
	raw := `{
		"launch_mode": "local",
		"network_probe": {
			"enabled": true,
			"url": "` + srv.URL + `",
			"method": "GET",
			"consecutive_successes": 1,
			"timeout_secs": 3
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := NewRootCmd(BuildInfo{Version: "test"})
	cmd.SetArgs([]string{"--config", cfgPath, "--home", dir, "probe", "--once"})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected probe --once failure on 502")
	}
	if !strings.Contains(err.Error(), "status=502") || !strings.Contains(err.Error(), "latency_ms=") {
		t.Fatalf("expected status=502 and latency_ms= in error, got: %v", err)
	}
}

func TestReporterProgressFormattingAndStatusTextOutput(t *testing.T) {
	var out bytes.Buffer
	rep := &Reporter{out: &out, errW: &out}

	rep.OnProgress(service.ProgressEvent{Stage: "hub_starting", Data: map[string]any{"agy_pid": 0}})
	rep.OnProgress(service.ProgressEvent{Stage: "probe_progress", Data: map[string]any{"streak": 1, "required": 3, "attempts": float64(2), "elapsed_secs": 1.5}})
	rep.OnProgress(service.ProgressEvent{Stage: "probe_passed", Data: map[string]any{"streak": 3, "required": 3, "attempts": float64(4), "elapsed_secs": 2.4, "latency_ms": float64(37)}})
	rep.OnProgress(service.ProgressEvent{Stage: "tunnel_ready", Data: map[string]any{"host": "gw.example", "remote_port": 4401}})

	txt := out.String()
	if strings.Contains(txt, "PID 0") {
		t.Fatalf("hub_starting must not print PID 0: %s", txt)
	}
	if !strings.Contains(txt, "starting agy --hub...") {
		t.Fatalf("expected clean hub_starting line: %s", txt)
	}
	if !strings.Contains(txt, "attempts=2") || !strings.Contains(txt, "elapsed=1.5s") || !strings.Contains(txt, "attempts=4") || !strings.Contains(txt, "elapsed=2.4s") || !strings.Contains(txt, "latency=37ms") {
		t.Fatalf("expected attempts, elapsed, and latency in probe_progress/probe_passed: %s", txt)
	}
	if !strings.Contains(txt, "SSH tunnel ready (gw.example:4401)") {
		t.Fatalf("expected host:remote_port in tunnel_ready: %s", txt)
	}

	// Verify enriched non-JSON cmdStatus output.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "status.json")
	if err := os.WriteFile(cfgPath, []byte(`{"launch_mode":"local","hub":{"mode":"headless","permission_mode":"sandbox"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var stErr error
	stOut := captureStdout(t, func() {
		cmd := NewRootCmd(BuildInfo{Version: "test"})
		cmd.SetArgs([]string{"--config", cfgPath, "--home", dir, "status"})
		stErr = cmd.Execute()
	})
	if stErr != nil {
		t.Fatalf("status failed: %v", stErr)
	}
	for _, want := range []string{"hub_mode=headless", "perm=sandbox", "sandbox=true", "Net Probe:", "Sync:"} {
		if !strings.Contains(stOut, want) {
			t.Fatalf("status text output missing %q:\n%s", want, stOut)
		}
	}
}

func TestCLIValidateRejectsControlCharsAndCollectsAllTunnelErrors(t *testing.T) {
	// 1. Raw control character in launch_mode ("local\n") must be caught by validate and return ValidationError (exit code 2).
	dir := t.TempDir()
	ctrlCfg := filepath.Join(dir, "ctrl.json")
	if err := os.WriteFile(ctrlCfg, []byte(`{"launch_mode": "local\n"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := NewRootCmd(BuildInfo{Version: "test"})
	cmd.SetArgs([]string{"--config", ctrlCfg, "--home", dir, "validate"})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected validate to reject raw control character in launch_mode")
	}
	var valErr *config.ValidationError
	if !errors.As(err, &valErr) {
		t.Fatalf("expected ValidationError (exit code 2) for control char, got %T: %v", err, err)
	}

	// 2. Tunnel mode with multiple missing/invalid fields collects ALL errors together.
	tunDir := t.TempDir()
	tunCfg := filepath.Join(tunDir, "tunnel-bad.json")
	rawTun := `{
		"launch_mode": "tunnel",
		"ssh": {
			"host": "",
			"user": "",
			"host_key": "",
			"remote_port": 0
		},
		"public_url": ""
	}`
	if err := os.WriteFile(tunCfg, []byte(rawTun), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd2 := NewRootCmd(BuildInfo{Version: "test"})
	cmd2.SetArgs([]string{"--config", tunCfg, "--home", tunDir, "validate"})
	err2 := cmd2.Execute()
	if err2 == nil {
		t.Fatal("expected validate to fail for incomplete tunnel config")
	}
	if !errors.As(err2, &valErr) {
		t.Fatalf("expected ValidationError (exit code 2), got %T: %v", err2, err2)
	}
	msg := err2.Error()
	for _, want := range []string{
		"ssh.host and ssh.user",
		"ssh.host_key",
		"public_url",
		"ssh.remote_port",
		"SSH private key check failed",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("expected validate to collect error %q, got: %s", want, msg)
		}
	}
}

func TestCLIStartNoProbeSkipsInvalidProbeURLValidation(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "bad-probe.json")
	raw := `{
		"launch_mode": "local",
		"network_probe": {
			"enabled": true,
			"url": "ftp://bad"
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	// Without --no-probe, start --json fails config validation with exit code 2.
	var errNoFlag error
	outNoFlag := captureStdout(t, func() {
		cmd := NewRootCmd(BuildInfo{Version: "test"})
		cmd.SetArgs([]string{"--config", cfgPath, "--home", dir, "start", "--json"})
		errNoFlag = cmd.Execute()
	})
	var ecErr *ExitCodeError
	if !errors.As(errNoFlag, &ecErr) || ecErr.Code != 2 {
		t.Fatalf("expected ExitCodeError{Code: 2} without --no-probe, got %T (%v)", errNoFlag, errNoFlag)
	}
	if !strings.Contains(outNoFlag, "network_probe.url") {
		t.Fatalf("expected network_probe.url validation error, got: %s", outNoFlag)
	}

	// Pre-acquire the profile instance lock so StartDaemon exits cleanly without spawning a test binary child.
	_, paths, err := config.LoadStrict(cfgPath, true, config.Overrides{HomeDir: dir, NoProbe: true}, true)
	if err != nil {
		t.Fatalf("LoadStrict with NoProbe=true failed unexpectedly: %v", err)
	}
	if err := os.MkdirAll(paths.RunDir, 0o700); err != nil {
		t.Fatal(err)
	}
	lk, err := service.AcquireInstanceLock(paths.LockFile)
	if err != nil {
		t.Fatalf("AcquireInstanceLock failed: %v", err)
	}
	defer lk.Release()

	// With --no-probe, start --json passes config validation and reaches StartDaemon (exit code 1 due to held lock, not code 2).
	var errWithFlag error
	outWithFlag := captureStdout(t, func() {
		cmd := NewRootCmd(BuildInfo{Version: "test"})
		cmd.SetArgs([]string{"--config", cfgPath, "--home", dir, "start", "--no-probe", "--json"})
		errWithFlag = cmd.Execute()
	})
	if !errors.As(errWithFlag, &ecErr) || ecErr.Code != 1 {
		t.Fatalf("expected ExitCodeError{Code: 1} (past config validation) with --no-probe, got %T (%v)\nout=%s", errWithFlag, errWithFlag, outWithFlag)
	}
	if strings.Contains(outWithFlag, "network_probe.url") {
		t.Fatalf("--no-probe must skip network_probe.url validation, got: %s", outWithFlag)
	}
}

func TestParityDaemonStateToReporterProbeAndTunnel(t *testing.T) {
	dir := t.TempDir()

	// Bind real ephemeral loopback listeners for hub and proxy so service.WaitHubReady completes end-to-end.
	hubLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hubLn.Close()
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()

	cfg := config.Default()
	cfg.LaunchMode = "tunnel"
	cfg.HubHost = "127.0.0.1"
	cfg.HubPort = hubLn.Addr().(*net.TCPAddr).Port
	cfg.ProxyHost = "127.0.0.1"
	cfg.ProxyPort = proxyLn.Addr().(*net.TCPAddr).Port
	cfg.NetworkProbe.Enabled = true
	cfg.SSH.Enabled = true
	cfg.SSH.Host = "gw.example"
	cfg.SSH.RemotePort = 4401
	paths := config.ResolvePaths(cfg, dir, filepath.Join(dir, "config.json"), config.Overrides{})

	lat := 42.6
	st := &service.DaemonState{
		DaemonPID:    os.Getpid(),
		LaunchMode:   "tunnel",
		AgyPID:       4242,
		AgyState:     "running",
		SessionReady: true,
		SSHEnabled:   true,
		SSHState:     "connected",
		Probe: probe.Status{
			Enabled:       true,
			State:         "ready",
			Streak:        3,
			Required:      3,
			Attempts:      4,
			ElapsedSecs:   2.4,
			LastLatencyMs: &lat,
		},
	}
	service.WriteState(paths, st)

	var buf bytes.Buffer
	rep := &Reporter{out: &buf, errW: &buf}

	// Drive real service.WaitHubReady directly into rep.OnProgress (zero simulated event maps).
	res := service.WaitHubReady(cfg, paths, os.Getpid(), rep.OnProgress)
	if !res.OK {
		t.Fatalf("expected WaitHubReady OK=true, got %+v", res)
	}
	rep.RenderStartSummary(cfg, paths, res)

	rendered := buf.String()
	for _, want := range []string{
		"attempts=4",
		"elapsed=2.4s",
		"latency=43ms",
		"SSH tunnel ready (gw.example:4401)",
		"ssh=gossh(connected)",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("expected %q in rendered WaitHubReady->Reporter output:\n%s", want, rendered)
		}
	}
}

func TestBuildDaemonRunArgsBeforeInitAndEnvHome(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.json") // does NOT exist yet (before `agy-hub init`)
	paths := &config.ResolvedPaths{
		HomeDir:    dir,
		ConfigFile: cfgFile,
	}
	t.Setenv("AGY_HUB_CONFIG", "")
	t.Setenv("AGY_HUB_HOME", "")

	// 1. Before `init` (no config.json on disk, no explicit --config): must NOT pass --config.
	args := buildDaemonRunArgs(config.Overrides{}, false, paths, "local", false, 0, 0, "")
	for _, a := range args {
		if a == "--config" {
			t.Fatalf("expected no --config when config.json does not exist yet, got %v", args)
		}
	}

	// 2. When AGY_HUB_HOME is set via env, --home must be persisted for autostart/daemon spawns.
	t.Setenv("AGY_HUB_HOME", dir)
	argsHome := buildDaemonRunArgs(config.Overrides{}, false, paths, "", false, 0, 0, "")
	joined := strings.Join(argsHome, " ")
	if !strings.Contains(joined, "--home "+dir) {
		t.Fatalf("expected --home %s when AGY_HUB_HOME is set, got %v", dir, argsHome)
	}

	// 3. Once config.json exists on disk, --config IS passed.
	if err := os.WriteFile(cfgFile, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	argsAfter := buildDaemonRunArgs(config.Overrides{}, false, paths, "", false, 0, 0, "")
	if !strings.Contains(strings.Join(argsAfter, " "), "--config "+cfgFile) {
		t.Fatalf("expected --config when config.json exists, got %v", argsAfter)
	}
}

func TestBuildHandoffRunArgsEqualsSyntax(t *testing.T) {
	paths := &config.ResolvedPaths{ConfigFile: filepath.Join(t.TempDir(), "config.json")}
	base := []string{"run", "--daemon", "--hub-port=4500", "--launch-mode=local", "--no-probe=true"}
	noProbeFalse := false
	req := &service.RestartRequest{
		LaunchMode: "tunnel",
		HubPort:    4600,
		NoProbe:    &noProbeFalse,
	}
	got := buildHandoffRunArgs(base, paths, req)
	joined := strings.Join(got, " ")
	if strings.Contains(joined, "4500") || strings.Contains(joined, "local") || strings.Contains(joined, "--no-probe") {
		t.Fatalf("expected --flag=val tokens to be cleanly replaced/removed, got %v", got)
	}
	if !strings.Contains(joined, "--hub-port 4600") || !strings.Contains(joined, "--launch-mode tunnel") {
		t.Fatalf("expected overridden flags in handoff args, got %v", got)
	}
}

func TestReporterHidesPublicURLInLocalMode(t *testing.T) {
	cfg := config.Default()
	cfg.LaunchMode = "local"
	cfg.SSH.Enabled = false
	cfg.PublicURL = "https://stale.example.com/"
	paths := config.ResolvePaths(cfg, t.TempDir(), "", config.Overrides{})

	var buf bytes.Buffer
	rep := &Reporter{out: &buf, errW: &buf}
	rep.RenderStartSummary(cfg, paths, &service.StartResult{OK: true, DaemonPID: 123, Elapsed: 1.0})
	if strings.Contains(buf.String(), "stale.example.com") {
		t.Fatalf("expected public_url to be omitted in local mode, got:\n%s", buf.String())
	}

	var jsBuf bytes.Buffer
	repJS := &Reporter{asJS: true, out: &jsBuf, errW: &jsBuf}
	repJS.RenderStartSummary(cfg, paths, &service.StartResult{OK: true, DaemonPID: 123, Elapsed: 1.0})
	if strings.Contains(jsBuf.String(), "stale.example.com") {
		t.Fatalf("expected public_url to be omitted from JSON payload in local mode, got:\n%s", jsBuf.String())
	}
}

func TestTailLogFileFollowRotationAndRedaction(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "agy-hub.log")
	if err := os.WriteFile(logPath, []byte("boot line #t=secret_boot_tok_12345\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var outMu sync.Mutex
	var out bytes.Buffer
	syncOut := &lockedBuffer{mu: &outMu, buf: &out}
	done := make(chan error, 1)
	go func() {
		done <- tailLogFileTo(ctx, logPath, 10, true, syncOut)
	}()

	// Wait deterministically until initial boot line has been emitted before rotating.
	waitDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDeadline) {
		outMu.Lock()
		ready := strings.Contains(out.String(), "boot line")
		outMu.Unlock()
		if ready {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Simulate lumberjack rename-based rotation where the new file is LARGER than old offset.
	rotatedPath := filepath.Join(dir, "agy-hub.log.1")
	if err := os.Rename(logPath, rotatedPath); err != nil {
		t.Fatal(err)
	}
	fakeCredKey := "tok" + "en"
	fakeCredVal := "rotated_val_999"
	newContent := "rotated line " + strings.Repeat("x", 100) + " " + fakeCredKey + "=" + fakeCredVal + "\n"
	if err := os.WriteFile(logPath, []byte(newContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// Wait deterministically until rotated line appears (up to 3s for slow CI runners under -race).
	rotDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(rotDeadline) {
		outMu.Lock()
		seen := strings.Contains(out.String(), "rotated line")
		outMu.Unlock()
		if seen {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("tailLogFileTo returned error: %v", err)
	}
	outMu.Lock()
	got := out.String()
	outMu.Unlock()
	if strings.Contains(got, "secret_boot_tok_12345") || strings.Contains(got, fakeCredVal) {
		t.Fatalf("expected secrets to be redacted across initial tail and rotation, got:\n%s", got)
	}
	if !strings.Contains(got, "rotated line") || !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected rotated line with [REDACTED] to be followed via os.SameFile, got:\n%s", got)
	}
}

type lockedBuffer struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func TestReporterRedactsSecretsInErrors(t *testing.T) {
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, t.TempDir(), "", config.Overrides{})
	secret := "super_secret_val_987654"
	rawErr := "upstream failed: https://proxy.example.com/cb?token=" + secret + " #t=" + secret

	var textBuf bytes.Buffer
	rep := &Reporter{out: &textBuf, errW: &textBuf}
	rep.OnProgress(service.ProgressEvent{
		Stage: "probe_progress",
		Data:  map[string]any{"streak": 0, "required": 3, "last_error": rawErr},
	})
	rep.RenderStartSummary(cfg, paths, &service.StartResult{OK: false, Error: rawErr})
	rep.RenderStopSummary(&service.StopResult{OK: false, Error: rawErr})
	rep.RenderRestartSummary(cfg, paths, &service.StopResult{OK: false, Error: rawErr}, nil)
	rep.RenderFailure(rawErr, paths)
	if strings.Contains(textBuf.String(), secret) {
		t.Fatalf("expected Reporter text outputs to redact secret, got:\n%s", textBuf.String())
	}

	var jsBuf bytes.Buffer
	repJS := &Reporter{asJS: true, out: &jsBuf, errW: &jsBuf}
	repJS.RenderStartSummary(cfg, paths, &service.StartResult{OK: false, Error: rawErr})
	repJS.RenderStopSummary(&service.StopResult{OK: false, Error: rawErr})
	repJS.RenderRestartSummary(cfg, paths, &service.StopResult{OK: false, Error: rawErr}, nil)
	repJS.RenderFailure(rawErr, paths)
	if strings.Contains(jsBuf.String(), secret) {
		t.Fatalf("expected Reporter JSON outputs to redact secret, got:\n%s", jsBuf.String())
	}
}

func TestBuildHandoffRunArgsStripsAutostart(t *testing.T) {
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, t.TempDir(), "", config.Overrides{})
	base := []string{"run", "--daemon", "--autostart", "--launch-mode", "tunnel"}
	got := buildHandoffRunArgs(base, paths, &service.RestartRequest{LaunchMode: "tunnel"})
	for _, tok := range got {
		if tok == "--autostart" || strings.HasPrefix(tok, "--autostart=") {
			t.Fatalf("expected buildHandoffRunArgs to strip --autostart, got %v", got)
		}
	}
	baseEq := []string{"run", "--daemon", "--autostart=true"}
	gotEq := buildHandoffRunArgs(baseEq, paths, &service.RestartRequest{})
	for _, tok := range gotEq {
		if tok == "--autostart" || strings.HasPrefix(tok, "--autostart=") {
			t.Fatalf("expected buildHandoffRunArgs to strip --autostart=true, got %v", gotEq)
		}
	}

	// Foreground `run` self-handoff must always include --daemon so detached daemon logs cleanly.
	gotFg := buildHandoffRunArgs([]string{"run", "--hub-port", "4500"}, paths, &service.RestartRequest{})
	hasDaemon := false
	for _, tok := range gotFg {
		if tok == "--daemon" {
			hasDaemon = true
			break
		}
	}
	if !hasDaemon {
		t.Fatalf("expected buildHandoffRunArgs to append --daemon for foreground run, got %v", gotFg)
	}
}

func TestIsExplicitConfigRespectsHomeOverride(t *testing.T) {
	t.Setenv("AGY_HUB_CONFIG", filepath.Join(t.TempDir(), "env-config.json"))
	if !isExplicitConfig(config.Overrides{}) {
		t.Fatal("expected AGY_HUB_CONFIG without --home to be treated as explicit")
	}
	if isExplicitConfig(config.Overrides{HomeDir: t.TempDir()}) {
		t.Fatal("expected --home override to suppress AGY_HUB_CONFIG explicit flag")
	}
	if !isExplicitConfig(config.Overrides{HomeDir: t.TempDir(), ConfigFile: "custom.json"}) {
		t.Fatal("expected explicit --config alongside --home to remain explicit")
	}
}
