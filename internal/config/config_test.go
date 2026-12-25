package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDefaultAndValidation(t *testing.T) {
	cfg := Default()
	if cfg.LaunchMode != "local" {
		t.Fatalf("expected default launch_mode=local, got %q", cfg.LaunchMode)
	}
	if cfg.PublicURL != "" || cfg.SSH.Host != "" || cfg.SSH.HostKey != "" {
		t.Fatalf("default open-source config must not bind personal host/url/host_key")
	}
	paths := ResolvePaths(cfg, filepath.Join(t.TempDir(), "hub"), filepath.Join(t.TempDir(), "hub", "config.json"), Overrides{})
	if err := cfg.Validate(paths); err != nil {
		t.Fatalf("default config should validate cleanly: %v", err)
	}
}

func TestPathPrecedenceAndProfileIsolation(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "hub")
	customCfg := filepath.Join(tmp, "custom.json")
	if err := os.WriteFile(customCfg, []byte(`{
		"launch_mode": "local",
		"paths": { "log_file": "my-custom.log" },
		"hub_port": 4410,
		"proxy_port": 4411
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Config file specifies relative log_file -> resolves relative to customCfg dir; profile is isolated!
	cfg, paths, err := Load(Overrides{HomeDir: home, ConfigFile: customCfg}, true)
	if err != nil {
		t.Fatalf("load custom config failed: %v", err)
	}
	if paths.ProfileID == "default" {
		t.Fatalf("expected isolated profile ID for custom config, got default")
	}
	wantLog := filepath.Join(tmp, "my-custom.log")
	if paths.LogFile != wantLog {
		t.Fatalf("expected relative log_file=%s, got %s", wantLog, paths.LogFile)
	}
	if cfg.HubPort != 4410 || cfg.ProxyPort != 4411 {
		t.Fatalf("unexpected ports: %d/%d", cfg.HubPort, cfg.ProxyPort)
	}

	// Runtime CLI override beats config file & env!
	t.Setenv("AGY_HUB_LOG_FILE", filepath.Join(tmp, "env.log"))
	cliLog := filepath.Join(tmp, "cli.log")
	_, paths2, err := Load(Overrides{HomeDir: home, ConfigFile: customCfg, LogFile: cliLog}, true)
	if err != nil {
		t.Fatalf("load with CLI override failed: %v", err)
	}
	if paths2.LogFile != cliLog {
		t.Fatalf("CLI override should take precedence: want %s, got %s", cliLog, paths2.LogFile)
	}
}

func TestPortCollisionAndUnknownKeyRejection(t *testing.T) {
	tmp := t.TempDir()
	badCfg := filepath.Join(tmp, "bad.json")
	_ = os.WriteFile(badCfg, []byte(`{"unknown_field": 123}`), 0o600)
	if _, _, err := Load(Overrides{ConfigFile: badCfg}, true); err == nil {
		t.Fatal("expected unknown field to be rejected")
	}

	collCfg := filepath.Join(tmp, "coll.json")
	_ = os.WriteFile(collCfg, []byte(`{"launch_mode":"local","hub_host":"127.0.0.1","hub_port":4400,"proxy_host":"0.0.0.0","proxy_port":4400}`), 0o600)
	if _, _, err := Load(Overrides{ConfigFile: collCfg}, true); err == nil {
		t.Fatal("expected hub_port/proxy_port collision to fail validation")
	}
}

func TestSecretRedaction(t *testing.T) {
	in := `http://localhost:4400/#t=AbCdEf1234567890 Authorization: Bearer secret_token_value https://user:pass123@proxy.example:8080/a?token=xyz999`
	out := RedactSecrets(in)
	for _, leak := range []string{"AbCdEf1234567890", "secret_token_value", "pass123", "xyz999"} {
		if strings.Contains(out, leak) {
			t.Fatalf("secret %q leaked in redacted output: %s", leak, out)
		}
	}
}

func TestControlCharsRejected(t *testing.T) {
	cases := []struct {
		name string
		json string
	}{
		{"public_url_nl", `{"public_url": "https://example.com\n"}`},
		{"agy_bin_nul", `{"agy_bin": "agy\u0000bin"}`},
		{"hub_mode_cr", `{"hub": {"mode": "auto\r"}}`},
		{"hub_model_nl", `{"hub": {"model": "sonnet\n"}}`},
		{"hub_effort_nl", `{"hub": {"effort": "high\n"}}`},
		{"hub_cwd_nl", `{"hub": {"cwd": "/tmp\n"}}`},
		{"hub_add_dirs_nl", `{"hub": {"add_dirs": ["ok", "bad\ndir"]}}`},
		{"probe_url_nl", `{"network_probe": {"url": "https://example.com/\n"}}`},
		{"sync_db_path_cr", `{"sync": {"db_path": "a\rb.db"}}`},
		{"sync_conv_dir_nul", `{"sync": {"conversations_dir": "a\u0000b"}}`},
		{"paths_run_dir", `{"paths": {"run_dir": "r\n"}}`},
		{"paths_cache_dir", `{"paths": {"cache_dir": "c\r"}}`},
		{"paths_log_file", `{"paths": {"log_file": "l\u0000"}}`},
		{"paths_err_log_file", `{"paths": {"err_log_file": "e\n"}}`},
		{"paths_takeover", `{"paths": {"takeover_events_dir": "t\r"}}`},
		{"paths_presence", `{"paths": {"presence_dir": "p\n"}}`},
		{"paths_projects", `{"paths": {"projects_dir": "j\n"}}`},
		{"paths_privacy", `{"paths": {"privacy_guard_file": "g\r"}}`},
	}

	tmp := t.TempDir()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(tmp, tc.name+".json")
			if err := os.WriteFile(p, []byte(tc.json), 0o600); err != nil {
				t.Fatal(err)
			}
			_, _, err := Load(Overrides{ConfigFile: p}, true)
			if err == nil {
				t.Fatalf("expected control char rejection for %s", tc.name)
			}
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("expected *ValidationError, got %T: %v", err, err)
			}
		})
	}
}

func TestLegacyFlatSyncAndNoWriteBack(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "legacy.json")
	if err := os.WriteFile(cfgPath, []byte(`{
		"launch_mode": "local",
		"sync_interval_secs": 0,
		"sync_lookback_days": 14,
		"sync_include_default_cli": true
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, _, err := Load(Overrides{ConfigFile: cfgPath}, true)
	if err != nil {
		t.Fatalf("legacy config load failed: %v", err)
	}
	if cfg.Sync.Enabled {
		t.Fatal("expected Sync.Enabled=false when sync_interval_secs=0 and sync.enabled omitted")
	}
	if cfg.Sync.IntervalSecs != 0 || cfg.Sync.LookbackDays != 14 || !cfg.Sync.IncludeDefaultCLI {
		t.Fatalf("unexpected sync fields: %+v", cfg.Sync)
	}

	savedPath := filepath.Join(tmp, "saved.json")
	if err := cfg.Save(savedPath); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(savedPath)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, legacyKey := range []string{"sync_interval_secs", "sync_lookback_days", "sync_include_default_cli"} {
		if _, exists := m[legacyKey]; exists {
			t.Fatalf("legacy flat key %q must not be serialized back", legacyKey)
		}
	}
	if _, ok := m["sync"]; !ok {
		t.Fatal("expected nested sync section in saved JSON")
	}

	// Explicit sync.enabled=true overrides interval_secs=0 inference.
	explicitPath := filepath.Join(tmp, "explicit_sync.json")
	_ = os.WriteFile(explicitPath, []byte(`{"sync": {"enabled": true, "interval_secs": 0}}`), 0o600)
	cfg2, _, err := Load(Overrides{ConfigFile: explicitPath}, true)
	if err != nil {
		t.Fatalf("load explicit sync failed: %v", err)
	}
	if !cfg2.Sync.Enabled {
		t.Fatal("expected explicit sync.enabled=true to be preserved")
	}
}

func TestHubEnvLenientTypesAndRedactEnvMap(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "env.json")
	if err := os.WriteFile(cfgPath, []byte(`{
		"hub": {
			"env": {
				"NUM_INT": 123,
				"NUM_FLOAT": 3.5,
				"BOOL_T": true,
				"BOOL_F": false,
				"DEL_ME": null,
				"API_TOKEN": "supersecret",
				"EMPTY_SECRET": "",
				"NORMAL_URL": "https://user:pass@example.com/a?token=abc"
			}
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, _, err := Load(Overrides{ConfigFile: cfgPath}, true)
	if err != nil {
		t.Fatalf("load hub.env failed: %v", err)
	}
	if got := cfg.Hub.Env["NUM_INT"]; got == nil || *got != "123" {
		t.Fatalf("expected NUM_INT=123, got %v", got)
	}
	if got := cfg.Hub.Env["NUM_FLOAT"]; got == nil || *got != "3.5" {
		t.Fatalf("expected NUM_FLOAT=3.5, got %v", got)
	}
	if got := cfg.Hub.Env["BOOL_T"]; got == nil || *got != "1" {
		t.Fatalf("expected BOOL_T=1, got %v", got)
	}
	if got := cfg.Hub.Env["BOOL_F"]; got == nil || *got != "0" {
		t.Fatalf("expected BOOL_F=0, got %v", got)
	}
	if got, ok := cfg.Hub.Env["DEL_ME"]; !ok || got != nil {
		t.Fatalf("expected DEL_ME=nil, got %v (present=%v)", got, ok)
	}

	red := RedactEnvMap(cfg.Hub.Env)
	if red["API_TOKEN"] != "[REDACTED]" {
		t.Fatalf("expected API_TOKEN redacted, got %v", red["API_TOKEN"])
	}
	if red["EMPTY_SECRET"] != "" {
		t.Fatalf("expected EMPTY_SECRET='', got %v", red["EMPTY_SECRET"])
	}
	if v, ok := red["DEL_ME"]; !ok || v != nil {
		t.Fatalf("expected DEL_ME=nil in redacted map, got %v", v)
	}
	if s, _ := red["NORMAL_URL"].(string); strings.Contains(s, "pass") || strings.Contains(s, "abc") {
		t.Fatalf("secret leaked in NORMAL_URL: %q", s)
	}
}

func TestStrictValidationNoSilentDefaults(t *testing.T) {
	tmp := t.TempDir()
	cases := []struct {
		name string
		json string
	}{
		{"max_size_zero", `{"logging": {"max_size_mb": 0}}`},
		{"max_backups_neg", `{"logging": {"max_backups": -1}}`},
		{"log_level_empty", `{"logging": {"level": ""}}`},
		{"perm_mode_empty", `{"hub": {"permission_mode": ""}}`},
		{"server_mode_empty", `{"hub": {"server_mode": ""}}`},
		{"ssh_backend_empty", `{"ssh": {"backend": ""}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(tmp, tc.name+".json")
			_ = os.WriteFile(p, []byte(tc.json), 0o600)
			_, _, err := Load(Overrides{ConfigFile: p}, true)
			if err == nil {
				t.Fatalf("expected explicit invalid field %s to fail validation", tc.name)
			}
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("expected *ValidationError, got %T: %v", err, err)
			}
		})
	}
}

func TestLoadStrictMissingExplicitAndValidateProbeConfig(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.json")
	if _, _, err := LoadStrict(missing, true, Overrides{}, true); err == nil {
		t.Fatal("expected LoadStrict with explicitConfig=true to error on missing file")
	} else {
		var ve *ValidationError
		if !errors.As(err, &ve) {
			t.Fatalf("expected *ValidationError, got %T: %v", err, err)
		}
	}

	if _, _, err := LoadStrict(missing, false, Overrides{}, true); err != nil {
		t.Fatalf("expected LoadStrict with explicitConfig=false to fall back to default: %v", err)
	}

	probeCfg := Default().NetworkProbe
	probeCfg.Enabled = false
	probeCfg.URL = "ftp://invalid.example.com"
	if err := ValidateProbeConfig(probeCfg, false); err != nil {
		t.Fatalf("expected disabled probe with checkURLWhenDisabled=false to pass, got %v", err)
	}
	if err := ValidateProbeConfig(probeCfg, true); err == nil {
		t.Fatal("expected disabled probe with invalid URL and checkURLWhenDisabled=true to fail")
	}
}

func TestExpandPathPreservesUndefinedVars(t *testing.T) {
	t.Setenv("AGY_TEST_DEFINED_VAR", "hello")
	got := ExpandPath("$AGY_TEST_DEFINED_VAR/$AGY_TEST_UNDEFINED_XYZ/${AGY_TEST_ALSO_UNDEF}/tail", "")
	want := filepath.Clean("hello/$AGY_TEST_UNDEFINED_XYZ/${AGY_TEST_ALSO_UNDEF}/tail")
	if got != want {
		t.Fatalf("ExpandPath mismatch: want %q, got %q", want, got)
	}

	// Test Windows %VAR% expansion including '.' and '-' in env var names.
	t.Setenv("AGY.TEST-VAR", "winval")
	winGot := expandWindowsEnv(`%AGY.TEST-VAR%\%UNDEF.WIN-VAR%`)
	if winGot != `winval\%UNDEF.WIN-VAR%` {
		t.Fatalf("expandWindowsEnv mismatch: got %q", winGot)
	}
	if runtime.GOOS == "windows" {
		ep := ExpandPath(`%AGY.TEST-VAR%\sub\%UNDEF.WIN-VAR%`, "")
		if ep != filepath.Clean(`winval\sub\%UNDEF.WIN-VAR%`) {
			t.Fatalf("Windows ExpandPath mismatch: got %q", ep)
		}
	}
}

func TestMinimalStarterConfigAndSparseTunnelInference(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	cfg, created, err := EnsureFile(cfgPath)
	if err != nil || !created {
		t.Fatalf("EnsureFile failed: created=%v err=%v", created, err)
	}
	if cfg.LaunchMode != "local" {
		t.Fatalf("expected default local mode, got %q", cfg.LaunchMode)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	// Starter config must keep all active sections while omitting empty placeholder fields (paths, blank strings).
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("starter config invalid JSON: %v", err)
	}
	for _, forbidden := range []string{"paths", "agy_bin", "public_url"} {
		if _, exists := m[forbidden]; exists {
			t.Fatalf("starter config must omit empty placeholder %q:\n%s", forbidden, string(raw))
		}
	}
	for _, required := range []string{"launch_mode", "hub_port", "proxy_port", "logging", "hub", "network_probe", "sync", "ssh"} {
		if _, exists := m[required]; !exists {
			t.Fatalf("starter config missing active section %q:\n%s", required, string(raw))
		}
	}
	sshSec, _ := m["ssh"].(map[string]any)
	if sshSec["key_path"] != "tunnel.key" {
		t.Fatalf("expected starter config to declare explicit ssh.key_path=tunnel.key, got %#v", sshSec["key_path"])
	}
	if _, _, err := Load(Overrides{ConfigFile: cfgPath, HomeDir: tmp}, true); err != nil {
		t.Fatalf("starter config must load and validate cleanly: %v", err)
	}

	// Tunnel mode without explicit ssh.enabled must automatically enable SSH.
	tunCfgPath := filepath.Join(tmp, "tunnel.json")
	if err := os.WriteFile(tunCfgPath, []byte(`{
		"launch_mode": "tunnel",
		"public_url": "https://agy.example.com/",
		"ssh": {
			"host": "tunnel.example.com",
			"user": "tunnel",
			"remote_port": 50205,
			"key_path": "my-tunnel.key",
			"host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData1234567890"
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	tCfg, tPaths, err := Load(Overrides{ConfigFile: tunCfgPath, HomeDir: tmp}, true)
	if err != nil {
		t.Fatalf("sparse tunnel config failed validation: %v", err)
	}
	if !tCfg.TunnelEnabled() {
		t.Fatal("expected TunnelEnabled()=true when launch_mode=tunnel and ssh.enabled is omitted")
	}
	if !tPaths.SSHKeyExplicit || tPaths.SSHKeyPath != filepath.Join(tmp, "my-tunnel.key") {
		t.Fatalf("expected explicit SSH key path, got explicit=%v path=%q", tPaths.SSHKeyExplicit, tPaths.SSHKeyPath)
	}
	if tPaths.SSHKnownHostsExplicit {
		t.Fatal("expected SSHKnownHostsExplicit=false when omitted")
	}
	wantKH := filepath.Join(tPaths.RunDir, "known_hosts")
	if tPaths.SSHKnownHostsPath != wantKH {
		t.Fatalf("expected known_hosts inside runDir %q, got %q", wantKH, tPaths.SSHKnownHostsPath)
	}

	// Explicit ssh.enabled=false must still be respected even when launch_mode=tunnel.
	disabledPath := filepath.Join(tmp, "tunnel_disabled.json")
	_ = os.WriteFile(disabledPath, []byte("\xef\xbb\xbf{\"launch_mode\":\"tunnel\",\"ssh\":{\"enabled\":false}}"), 0o600)
	dCfg, _, err := Load(Overrides{ConfigFile: disabledPath, HomeDir: tmp}, true)
	if err != nil {
		t.Fatalf("tunnel with explicit ssh.enabled=false failed: %v", err)
	}
	if dCfg.TunnelEnabled() {
		t.Fatal("expected TunnelEnabled()=false when ssh.enabled is explicitly false")
	}
}

func TestDefaultConfigAndStateDirsSeparated(t *testing.T) {
	cfg := Default()
	defHome := defaultConfigRoot()
	defCfg := filepath.Join(defHome, "config.json")
	paths := ResolvePaths(cfg, defHome, defCfg, Overrides{})

	defState, _ := filepath.Abs(DefaultStateDir())
	if !strings.HasPrefix(strings.ToLower(paths.RunDir), strings.ToLower(defState)) {
		t.Fatalf("expected default RunDir under %q, got %q", defState, paths.RunDir)
	}
	if !strings.HasPrefix(strings.ToLower(paths.CacheDir), strings.ToLower(defState)) {
		t.Fatalf("expected default CacheDir under %q, got %q", defState, paths.CacheDir)
	}
	if !strings.HasPrefix(strings.ToLower(paths.LogFile), strings.ToLower(defState)) {
		t.Fatalf("expected default LogFile under %q, got %q", defState, paths.LogFile)
	}
	if paths.SSHKnownHostsPath != filepath.Join(paths.RunDir, "known_hosts") {
		t.Fatalf("expected known_hosts under RunDir, got %q", paths.SSHKnownHostsPath)
	}
	if paths.SSHKeyExplicit {
		t.Fatal("expected SSHKeyExplicit=false by default")
	}

	// Custom --home keeps all dirs self-contained (portable mode).
	customHome := t.TempDir()
	customPaths := ResolvePaths(cfg, customHome, filepath.Join(customHome, "config.json"), Overrides{})
	if customPaths.RunDir != filepath.Join(customHome, "run") {
		t.Fatalf("expected custom home RunDir self-contained, got %q", customPaths.RunDir)
	}
}
