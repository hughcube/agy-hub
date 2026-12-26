package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCLIHomeOverridesEnvConfig(t *testing.T) {
	envDir := t.TempDir()
	cliDir := t.TempDir()

	envCfg := filepath.Join(envDir, "env-config.json")
	cliCfg := filepath.Join(cliDir, "config.json")
	if err := os.WriteFile(envCfg, []byte(`{"hub_port": 4410}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cliCfg, []byte(`{"hub_port": 4420}`), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("AGY_HUB_CONFIG", envCfg)
	cfg, paths, err := LoadStrict("", false, Overrides{HomeDir: cliDir}, true)
	if err != nil {
		t.Fatalf("LoadStrict failed: %v", err)
	}
	if cfg.HubPort != 4420 {
		t.Fatalf("expected CLI --home config hub_port=4420, got %d (config=%s)", cfg.HubPort, paths.ConfigFile)
	}
}

func TestCLIOverridesRejectNegativeAndOverflowPorts(t *testing.T) {
	tmp := t.TempDir()
	for _, ov := range []Overrides{
		{HomeDir: tmp, HubPort: -1},
		{HomeDir: tmp, HubPort: 70000},
		{HomeDir: tmp, ProxyPort: -5},
		{HomeDir: tmp, ProxyPort: 65536},
	} {
		_, _, err := LoadStrict("", false, ov, false)
		var valErr *ValidationError
		if !errors.As(err, &valErr) {
			t.Fatalf("override %+v: expected ValidationError, got %v", ov, err)
		}
	}
}

func TestIsSensitiveEnvKeyAllowsPWD(t *testing.T) {
	if IsSensitiveEnvKey("PWD") || IsSensitiveEnvKey("OLDPWD") {
		t.Fatalf("PWD and OLDPWD should not be classified as sensitive secrets")
	}
	if !IsSensitiveEnvKey("DB_PWD") || !IsSensitiveEnvKey("API_TOKEN") {
		t.Fatalf("DB_PWD and API_TOKEN must remain classified as sensitive secrets")
	}
}
