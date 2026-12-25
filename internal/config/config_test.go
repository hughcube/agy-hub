package config

import (
	"os"
	"path/filepath"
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
