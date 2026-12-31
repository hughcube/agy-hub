package config

import (
	"encoding/json"
	"errors"
	"os"
	"os/user"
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
	in := `http://localhost:4400/#t=AbCdEf1234567890 Authorization: Bearer secret_token_value "Authorization": "Basic dXNlcjpwYXNz" https://user:pass123@proxy.example:8080/a?token=xyz999&keep=1`
	out := RedactSecrets(in)
	for _, leak := range []string{"AbCdEf1234567890", "secret_token_value", "dXNlcjpwYXNz", "pass123", "xyz999"} {
		if strings.Contains(out, leak) {
			t.Fatalf("secret %q leaked in redacted output: %s", leak, out)
		}
	}
	if !strings.Contains(out, "&keep=1") {
		t.Fatalf("expected non-secret query param &keep=1 to be preserved, got: %s", out)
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
	if _, hasEnabled := sshSec["enabled"]; hasEnabled {
		t.Fatalf("starter config must omit ssh.enabled so launch_mode=tunnel auto-enables SSH, got:\n%s", string(raw))
	}
	if sshSec["key_path"] != "tunnel.key" {
		t.Fatalf("expected starter config to declare explicit ssh.key_path=tunnel.key, got %#v", sshSec["key_path"])
	}
	initCfg, _, err := Load(Overrides{ConfigFile: cfgPath, HomeDir: tmp}, true)
	if err != nil {
		t.Fatalf("starter config must load and validate cleanly: %v", err)
	}
	if initCfg.SSH.Enabled || initCfg.TunnelEnabled() {
		t.Fatalf("fresh local starter config must have SSH disabled, got enabled=%v tunnel=%v", initCfg.SSH.Enabled, initCfg.TunnelEnabled())
	}

	// Editing ONLY launch_mode="tunnel" (plus required public_url and ssh fields) in the starter JSON must auto-enable SSH.
	m["launch_mode"] = "tunnel"
	m["public_url"] = "https://agy.example.com/"
	sshSec["host"] = "tunnel.example.com"
	sshSec["user"] = "tunnel"
	sshSec["remote_port"] = 50205
	sshSec["host_key"] = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBERERERERERERERERERERERERERERERERERERERERER"
	editedRaw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	editedPath := filepath.Join(tmp, "starter_edited_tunnel.json")
	if err := os.WriteFile(editedPath, editedRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	editedCfg, _, err := Load(Overrides{ConfigFile: editedPath, HomeDir: tmp}, true)
	if err != nil {
		t.Fatalf("edited starter tunnel config failed validation: %v", err)
	}
	if !editedCfg.SSH.Enabled || !editedCfg.TunnelEnabled() {
		t.Fatalf("expected edited starter config with launch_mode=tunnel to auto-enable SSH, got enabled=%v tunnel=%v", editedCfg.SSH.Enabled, editedCfg.TunnelEnabled())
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
			"host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBERERERERERERERERERERERERERERERERERERERERER"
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

func TestRejectUnexpectedNulls(t *testing.T) {
	tmp := t.TempDir()
	badCases := []struct {
		name string
		json string
	}{
		{"hub_port_null", `{"hub_port": null}`},
		{"launch_mode_null", `{"launch_mode": null}`},
		{"ssh_enabled_null", `{"ssh": {"enabled": null}}`},
		{"sync_enabled_null", `{"sync": {"enabled": null}}`},
		{"sync_db_path_null", `{"sync": {"db_path": null}}`},
		{"hub_section_null", `{"hub": null}`},
		{"hub_env_null", `{"hub": {"env": null}}`},
		{"add_dirs_elem_null", `{"hub": {"add_dirs": ["a", null]}}`},
		{"extra_args_elem_null", `{"hub": {"extra_args": [null]}}`},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(tmp, tc.name+".json")
			if err := os.WriteFile(p, []byte(tc.json), 0o600); err != nil {
				t.Fatal(err)
			}
			_, _, err := Load(Overrides{ConfigFile: p}, true)
			if err == nil {
				t.Fatalf("expected null rejection for %s", tc.name)
			}
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("expected *ValidationError, got %T: %v", err, err)
			}
		})
	}

	// Map values inside hub.env ARE allowed to be null.
	okPath := filepath.Join(tmp, "hub_env_value_null.json")
	if err := os.WriteFile(okPath, []byte(`{"hub": {"env": {"UNSET_ME": null, "KEEP_ME": "1"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := Load(Overrides{ConfigFile: okPath}, true)
	if err != nil {
		t.Fatalf("expected hub.env null value to be allowed, got: %v", err)
	}
	if val, ok := cfg.Hub.Env["UNSET_ME"]; !ok || val != nil {
		t.Fatalf("expected UNSET_ME=nil in Hub.Env, got %v (present=%v)", val, ok)
	}
}

func TestRawControlCharsAndQuotesExtended(t *testing.T) {
	tmp := t.TempDir()
	cases := []struct {
		name string
		json string
	}{
		{"launch_mode_nl", `{"launch_mode": "local\n"}`},
		{"hub_host_cr", `{"hub_host": "127.0.0.1\r"}`},
		{"proxy_host_nl", `{"proxy_host": "127.0.0.1\n"}`},
		{"logging_level_nl", `{"logging": {"level": "info\n"}}`},
		{"hub_perm_mode_cr", `{"hub": {"permission_mode": "default\r"}}`},
		{"hub_server_mode_nl", `{"hub": {"server_mode": "default\n"}}`},
		{"probe_method_nl", `{"network_probe": {"method": "HEAD\n"}}`},
		{"probe_on_timeout_cr", `{"network_probe": {"on_timeout": "proceed\r"}}`},
		{"ssh_host_nl", `{"ssh": {"host": "example.com\n"}}`},
		{"ssh_user_cr", `{"ssh": {"user": "tunnel\r"}}`},
		{"ssh_host_key_nl", `{"ssh": {"host_key": "ssh-ed25519 AAAA\n"}}`},
		{"ssh_ciphers_nl", `{"ssh": {"ciphers": "aes128-gcm@openssh.com\n"}}`},
		{"ssh_key_path_nl", `{"ssh": {"key_path": "id_ed25519\n"}}`},
		{"ssh_known_hosts_cr", `{"ssh": {"known_hosts_path": "kh\r"}}`},
		{"ssh_key_path_quote", `{"ssh": {"key_path": "bad\"key"}}`},
		{"ssh_known_hosts_quote", `{"ssh": {"known_hosts_path": "bad\"kh"}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(tmp, tc.name+".json")
			if err := os.WriteFile(p, []byte(tc.json), 0o600); err != nil {
				t.Fatal(err)
			}
			_, _, err := Load(Overrides{ConfigFile: p}, true)
			if err == nil {
				t.Fatalf("expected rejection for %s", tc.name)
			}
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("expected *ValidationError, got %T: %v", err, err)
			}
		})
	}
}

func TestStrictEnvPortValidation(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	if err := SaveStarter(cfgPath); err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{"abc", "0", "-1", "65536"} {
		t.Run("hub_port_"+bad, func(t *testing.T) {
			t.Setenv("AGY_HUB_PORT", bad)
			_, _, err := Load(Overrides{ConfigFile: cfgPath, HomeDir: tmp}, true)
			if err == nil {
				t.Fatalf("expected ValidationError for AGY_HUB_PORT=%q", bad)
			}
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("expected *ValidationError, got %T: %v", err, err)
			}
		})
		t.Run("proxy_port_"+bad, func(t *testing.T) {
			t.Setenv("AGY_HUB_PROXY_PORT", bad)
			_, _, err := Load(Overrides{ConfigFile: cfgPath, HomeDir: tmp}, true)
			if err == nil {
				t.Fatalf("expected ValidationError for AGY_HUB_PROXY_PORT=%q", bad)
			}
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("expected *ValidationError, got %T: %v", err, err)
			}
		})
	}

	t.Setenv("AGY_HUB_PORT", "4550")
	t.Setenv("AGY_HUB_PROXY_PORT", "4551")
	cfg, _, err := Load(Overrides{ConfigFile: cfgPath, HomeDir: tmp}, true)
	if err != nil {
		t.Fatalf("expected valid env ports to succeed: %v", err)
	}
	if cfg.HubPort != 4550 || cfg.ProxyPort != 4551 {
		t.Fatalf("expected env ports 4550/4551, got %d/%d", cfg.HubPort, cfg.ProxyPort)
	}
}

func TestEnsureFileValidatesExistingConfig(t *testing.T) {
	tmp := t.TempDir()
	badPath := filepath.Join(tmp, "bad.json")
	badJSON := `{"hub_port": 99999}`
	if err := os.WriteFile(badPath, []byte(badJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	_, created, err := EnsureFile(badPath)
	if err == nil || created {
		t.Fatalf("expected EnsureFile to reject existing invalid config (created=%v, err=%v)", created, err)
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("expected *ValidationError, got %T: %v", err, err)
	}
	raw, _ := os.ReadFile(badPath)
	if string(raw) != badJSON {
		t.Fatalf("EnsureFile must not overwrite existing invalid file")
	}
}

func TestExpandPathTildeUser(t *testing.T) {
	// Unknown user must be preserved safely without prepending baseDir.
	unknown := "~agy_nonexistent_user_987654/sub/dir"
	gotUnknown := ExpandPath(unknown, filepath.Join(t.TempDir(), "base"))
	if gotUnknown != filepath.Clean(unknown) {
		t.Fatalf("expected unknown ~user path preserved as %q, got %q", filepath.Clean(unknown), gotUnknown)
	}

	cur, err := user.Current()
	if err != nil || cur.HomeDir == "" {
		t.Skip("user.Current() unavailable in environment")
	}
	// On Windows user.Current().Username may include DOMAIN\; test short name if lookup succeeds.
	lookupName := cur.Username
	if idx := strings.LastIndexAny(lookupName, `\/`); idx >= 0 {
		short := lookupName[idx+1:]
		if u, err := user.Lookup(short); err == nil && u.HomeDir != "" {
			lookupName = short
		}
	}
	if u, err := user.Lookup(lookupName); err == nil && u.HomeDir != "" && !strings.ContainsAny(lookupName, `/\`) {
		gotUser := ExpandPath("~"+lookupName+"/sub/file.txt", "")
		wantUser := filepath.Join(u.HomeDir, "sub", "file.txt")
		if gotUser != wantUser {
			t.Fatalf("ExpandPath(~user/...) mismatch: want %q, got %q", wantUser, gotUser)
		}
		gotOnly := ExpandPath("~"+lookupName, "")
		if gotOnly != filepath.Clean(u.HomeDir) {
			t.Fatalf("ExpandPath(~user) mismatch: want %q, got %q", filepath.Clean(u.HomeDir), gotOnly)
		}
	}
}

func TestLoadForValidateControlCharsAndCollectsAllTunnelErrors(t *testing.T) {
	tmp := t.TempDir()

	// 1) Raw control character in launch_mode must be caught BEFORE normalizeConfig trims it.
	ctrlPath := filepath.Join(tmp, "ctrl.json")
	if err := os.WriteFile(ctrlPath, []byte(`{"launch_mode": "local\n"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, errs := LoadForValidate(ctrlPath, true, Overrides{HomeDir: tmp})
	if len(errs) == 0 {
		t.Fatal("expected LoadForValidate to reject raw control character in launch_mode")
	}
	joined := errors.Join(errs...).Error()
	if !strings.Contains(joined, "launch_mode") || !strings.Contains(joined, "control characters") {
		t.Fatalf("expected launch_mode control character error, got: %v", errs)
	}
	for _, e := range errs {
		var ve *ValidationError
		if !errors.As(e, &ve) {
			t.Fatalf("expected every error to be *ValidationError, got %T: %v", e, e)
		}
	}

	// 2) Missing/invalid tunnel fields must ALL be collected together rather than stopping at first failure.
	tunPath := filepath.Join(tmp, "tunnel_missing_all.json")
	if err := os.WriteFile(tunPath, []byte(`{
		"launch_mode": "tunnel",
		"ssh": {
			"port": 0,
			"remote_port": 0,
			"keepalive_interval": 0,
			"connect_timeout": 0,
			"ciphers": "-bad"
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, tunErrs := LoadForValidate(tunPath, true, Overrides{HomeDir: tmp})
	if len(tunErrs) < 6 {
		t.Fatalf("expected all tunnel errors to be collected together, got %d: %v", len(tunErrs), tunErrs)
	}
	tunMsg := errors.Join(tunErrs...).Error()
	for _, want := range []string{
		"public_url",
		"ssh.port",
		"ssh.remote_port",
		"ssh.keepalive_interval",
		"ssh.connect_timeout",
		"ssh.host and ssh.user",
		"ssh.host_key",
		"ssh.ciphers",
	} {
		if !strings.Contains(tunMsg, want) {
			t.Fatalf("expected collected validation errors to include %q, got:\n%s", want, tunMsg)
		}
	}
	for _, e := range tunErrs {
		var ve *ValidationError
		if !errors.As(e, &ve) {
			t.Fatalf("expected *ValidationError, got %T: %v", e, e)
		}
	}
}

func TestNoProbeOverrideSkipsProbeURLValidation(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "bad_probe.json")
	if err := os.WriteFile(cfgPath, []byte(`{
		"launch_mode": "local",
		"network_probe": {
			"enabled": true,
			"url": "ftp://invalid.example.com/"
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Without NoProbe, validation fails.
	if _, _, err := Load(Overrides{HomeDir: tmp, ConfigFile: cfgPath}, true); err == nil {
		t.Fatal("expected invalid network_probe.url to fail without NoProbe")
	}

	// With NoProbe: true, network_probe.enabled is forced false before Validate().
	cfg, _, err := Load(Overrides{HomeDir: tmp, ConfigFile: cfgPath, NoProbe: true}, true)
	if err != nil {
		t.Fatalf("expected NoProbe override to allow loading config with invalid probe URL, got: %v", err)
	}
	if cfg.NetworkProbe.Enabled {
		t.Fatal("expected cfg.NetworkProbe.Enabled to be false when Overrides.NoProbe is true")
	}
	if _, _, errs := LoadForValidate(cfgPath, true, Overrides{HomeDir: tmp, NoProbe: true}); len(errs) != 0 {
		t.Fatalf("expected LoadForValidate with NoProbe=true to succeed, got: %v", errs)
	}
}

func TestRejectUnexpectedNullsCaseInsensitiveHubEnv(t *testing.T) {
	tmp := t.TempDir()
	okPath := filepath.Join(tmp, "case_hub_env.json")
	if err := os.WriteFile(okPath, []byte(`{"Hub": {"Env": {"FOO": null, "BAR": "1"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := Load(Overrides{HomeDir: tmp, ConfigFile: okPath}, true)
	if err != nil {
		t.Fatalf("expected case-insensitive Hub.Env null value to be accepted, got: %v", err)
	}
	if v, ok := cfg.Hub.Env["FOO"]; !ok || v != nil {
		t.Fatalf("expected FOO=nil in Hub.Env, got %v (present=%v)", v, ok)
	}
	if v := cfg.Hub.Env["BAR"]; v == nil || *v != "1" {
		t.Fatalf("expected BAR=1 in Hub.Env, got %v", v)
	}
}

func TestValidationErrorsRedactURLSecretsAndRejectLegacySSHFields(t *testing.T) {
	tmp := t.TempDir()

	// public_url and network_probe.url errors must redact credentials.
	badURLPath := filepath.Join(tmp, "bad_urls.json")
	if err := os.WriteFile(badURLPath, []byte(`{
		"launch_mode": "local",
		"public_url": "ftp://alice:supersecret@public.example.com/",
		"network_probe": {
			"enabled": true,
			"url": "ftp://bob:anothersecret@probe.example.com/"
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, errs := LoadForValidate(badURLPath, true, Overrides{HomeDir: tmp})
	if len(errs) < 2 {
		t.Fatalf("expected both public_url and network_probe.url errors, got: %v", errs)
	}
	msg := errors.Join(errs...).Error()
	for _, secret := range []string{"supersecret", "anothersecret"} {
		if strings.Contains(msg, secret) {
			t.Fatalf("validation error leaked secret %q: %s", secret, msg)
		}
	}
	if !strings.Contains(msg, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in validation error, got: %s", msg)
	}

	// Scheme A: legacy ssh.backend and ssh.executable must be rejected as unknown fields.
	for _, field := range []string{`{"ssh":{"backend":"openssh"}}`, `{"ssh":{"executable":"/usr/bin/ssh"}}`} {
		p := filepath.Join(tmp, "legacy_ssh.json")
		if err := os.WriteFile(p, []byte(field), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Load(Overrides{HomeDir: tmp, ConfigFile: p}, true); err == nil {
			t.Fatalf("expected legacy ssh field %s to be rejected under Scheme A", field)
		}
	}
}

func TestConfigPercentPathCLITunnelOverrideAndBuildEnv(t *testing.T) {
	tmp := t.TempDir()
	pctDir := filepath.Join(tmp, "dir%20home")
	if err := os.MkdirAll(pctDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(pctDir, "config.json")
	raw := `{
		"launch_mode": "local",
		"public_url": "https://agy.example.com/",
		"ssh": {
			"enabled": false,
			"host": "gw.example.com",
			"user": "tunnel",
			"host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBERERERERERERERERERERERERERERERERERERERERER"
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Paths inside a directory containing '%' must pass validation (pure-Go SSH has no OpenSSH % expansion risk),
	//    and explicit CLI --launch-mode tunnel OR AGY_HUB_LAUNCH_MODE=tunnel must enable SSH even when config.json had ssh.enabled=false.
	cfg, paths, err := LoadStrict(cfgPath, true, Overrides{HomeDir: pctDir, LaunchMode: "tunnel"}, true)
	if err != nil {
		t.Fatalf("expected percent-containing path and CLI tunnel override to succeed, got: %v", err)
	}
	if !cfg.TunnelEnabled() {
		t.Fatalf("expected CLI --launch-mode tunnel to enable cfg.SSH.Enabled")
	}
	t.Setenv("AGY_HUB_LAUNCH_MODE", "tunnel")
	cfgEnv, _, err := LoadStrict(cfgPath, true, Overrides{HomeDir: pctDir}, true)
	if err != nil || !cfgEnv.TunnelEnabled() {
		t.Fatalf("expected AGY_HUB_LAUNCH_MODE=tunnel to enable cfg.SSH.Enabled, err=%v enabled=%v", err, cfgEnv != nil && cfgEnv.TunnelEnabled())
	}
	t.Setenv("AGY_HUB_LAUNCH_MODE", "")
	if !strings.Contains(paths.SSHKeyPath, "%") {
		t.Fatalf("expected SSHKeyPath to retain percent dir, got %q", paths.SSHKeyPath)
	}

	// 2. BuildCLIArgs, BuildEnv (tri-state null deletion), and RedactedClone regression checks.
	cfg.Hub.Mode = "auto"
	cfg.Hub.PermissionMode = "sandbox"
	dummyVal := "synthetic-val-123"
	cfg.Hub.ExtraArgs = []string{"--token=" + dummyVal, "--flag"}
	args := cfg.Hub.BuildCLIArgs("agy", 4400, pctDir)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--hub") || !strings.Contains(joined, "--hub-port 4400") || !strings.Contains(joined, "--sandbox") {
		t.Fatalf("unexpected BuildCLIArgs output: %v", args)
	}
	cfg.Hub.Env = map[string]*string{
		"AGY_TEST_ADD":    strPtr("hello"),
		"AGY_TEST_REMOVE": nil,
	}
	envOut := EnvSliceToMap(cfg.Hub.BuildEnv([]string{"AGY_TEST_REMOVE=old", "KEEP=1"}))
	if envOut["AGY_TEST_ADD"] != "hello" || envOut["KEEP"] != "1" {
		t.Fatalf("unexpected BuildEnv result: %v", envOut)
	}
	if _, exists := envOut["AGY_TEST_REMOVE"]; exists {
		t.Fatalf("expected null hub.env key to strip inherited var")
	}
	red := cfg.RedactedClone()
	if strings.Contains(strings.Join(red.Hub.ExtraArgs, " "), dummyVal) {
		t.Fatalf("RedactedClone leaked secret in extra_args: %v", red.Hub.ExtraArgs)
	}
}

func TestHubEnvMergesDefaultsAndKnownHostsStripsIPv6Brackets(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "env_merge.json")
	if err := os.WriteFile(cfgPath, []byte(`{
		"hub": {
			"env": {
				"CUSTOM_KEY": "abc"
			}
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := Load(Overrides{HomeDir: tmp, ConfigFile: cfgPath}, true)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if v := cfg.Hub.Env["CUSTOM_KEY"]; v == nil || *v != "abc" {
		t.Fatalf("expected CUSTOM_KEY=abc, got %v", v)
	}
	if v := cfg.Hub.Env["AI_HOOK_NO_GUI"]; v == nil || *v != "1" {
		t.Fatalf("expected default AI_HOOK_NO_GUI=1 to be preserved on partial hub.env, got %v", v)
	}
	if v, ok := cfg.Hub.Env["AGY_DANGEROUSLY_SKIP_PERMISSIONS"]; !ok || v != nil {
		t.Fatalf("expected default AGY_DANGEROUSLY_SKIP_PERMISSIONS=nil to be preserved, got %v (present=%v)", v, ok)
	}

	// On Windows, case-variant overrides (e.g. "ai_hook_no_gui": "0") must replace the uppercase default deterministically.
	if runtime.GOOS == "windows" {
		ciPath := filepath.Join(tmp, "env_case.json")
		if err := os.WriteFile(ciPath, []byte(`{"hub":{"env":{"ai_hook_no_gui":"0"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgCI, _, err := Load(Overrides{HomeDir: tmp, ConfigFile: ciPath}, true)
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}
		if _, dup := cfgCI.Hub.Env["AI_HOOK_NO_GUI"]; dup {
			t.Fatalf("expected uppercase AI_HOOK_NO_GUI default to be replaced by lowercase override on Windows, env=%v", cfgCI.Hub.Env)
		}
		envMap := EnvSliceToMap(cfgCI.Hub.BuildEnv([]string{}))
		if envMap["ai_hook_no_gui"] != "0" {
			t.Fatalf("expected deterministic ai_hook_no_gui=0, got %v", envMap)
		}
	}

	sshCfg := SSHConfig{
		Host:    "[2001:db8::1]",
		Port:    2222,
		HostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITEST",
	}
	want := "[2001:db8::1]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITEST"
	if got := sshCfg.KnownHostsEntry(); got != want {
		t.Fatalf("KnownHostsEntry() = %q, want %q", got, want)
	}
}

func TestRedactSecretsPrefixedEnvAndMixedEncoding(t *testing.T) {
	fakeGH := "ghp" + "_1234567890abcdefghij1234567890"
	in := "GITHUB_TOKEN=" + fakeGH + " MY_API_SECRET=s3cr3t http://127.0.0.1/%23t=abc123456789"
	got := RedactSecrets(in)
	for _, leaked := range []string{fakeGH, "s3cr3t", "abc123456789"} {
		if strings.Contains(got, leaked) {
			t.Fatalf("secret %q leaked in RedactSecrets output: %q", leaked, got)
		}
	}
	args := RedactCLIArgs([]string{"--github-token", "ghp_secretval", "--other", "ok"})
	if args[1] != "[REDACTED]" || args[3] != "ok" {
		t.Fatalf("unexpected RedactCLIArgs result: %v", args)
	}
}

func TestCustomHomeGetsIsolatedProfileAndServiceNames(t *testing.T) {
	cfg := Default()
	customHome := t.TempDir()
	p := ResolvePaths(cfg, customHome, filepath.Join(customHome, "config.json"), Overrides{})
	if p.ProfileID == "default" {
		t.Fatalf("custom --home must not reuse default profileID")
	}
	if p.ServiceName == "AgyHub" || p.MacOSLabel == "io.agy-hub.daemon" || p.LinuxServiceName == "agy-hub.service" {
		t.Fatalf("custom --home must have isolated OS service names, got %q / %q / %q", p.ServiceName, p.MacOSLabel, p.LinuxServiceName)
	}
	if p.RunDir != filepath.Join(customHome, "run") {
		t.Fatalf("custom --home should keep portable RunDir, got %q", p.RunDir)
	}
	if p.VAPIDKeyFile != filepath.Join(customHome, "vapid.json") {
		t.Fatalf("custom --home should keep portable VAPIDKeyFile in cfgDir, got %q", p.VAPIDKeyFile)
	}
}

func TestSSHHostKeyCryptographicValidationAndPushSubjectRedaction(t *testing.T) {
	cfg := Default()
	cfg.LaunchMode = "tunnel"
	cfg.PublicURL = "https://agy.example.com/"
	cfg.SSH.Enabled = true
	cfg.SSH.Host = "tunnel.example.com"
	cfg.SSH.User = "tunnel"
	cfg.SSH.HostKey = "ssh-ed25519 AAAAAAAAAAAAAAAA"
	err := cfg.Validate(nil)
	if err == nil || !strings.Contains(err.Error(), "invalid ssh.host_key") {
		t.Fatalf("expected truncated/malformed ssh.host_key to be rejected, got err=%v", err)
	}
	cfg.SSH.HostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBERERERERERERERERERERERERERERERERERERERERER \x1b[31mred"
	if err := cfg.Validate(nil); err == nil || !strings.Contains(err.Error(), "control characters") {
		t.Fatalf("expected ESC control char in ssh.host_key comment to be rejected, got err=%v", err)
	}

	cfg.Push.Subject = "https://user:supersecret@example.com/?token=tok_1234567890"
	red := cfg.RedactedClone()
	if strings.Contains(red.Push.Subject, "supersecret") || strings.Contains(red.Push.Subject, "tok_1234567890") {
		t.Fatalf("expected RedactedClone to scrub Push.Subject, got %q", red.Push.Subject)
	}
}
