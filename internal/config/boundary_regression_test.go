package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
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

func TestRedactSecretsQueryPreservesFragment(t *testing.T) {
	in := "https://example.com/cb?token=secret123#section-1"
	got := RedactSecrets(in)
	want := "https://example.com/cb?token=[REDACTED]#section-1"
	if got != want {
		t.Fatalf("RedactSecrets(%q) = %q, want %q", in, got, want)
	}
}

func TestValidateRedactsSSHCredentials(t *testing.T) {
	cfg := Default()
	cfg.SSH.Host = "ssh_user:ssh_secret_pw_999@bad host"
	cfg.SSH.User = "alice:user_secret_pw_888@host"
	err := cfg.Validate(nil)
	if err == nil {
		t.Fatal("expected validation error for invalid ssh.host/ssh.user")
	}
	if strings.Contains(err.Error(), "ssh_secret_pw_999") || strings.Contains(err.Error(), "user_secret_pw_888") {
		t.Fatalf("expected ssh validation error to redact credentials, got: %v", err)
	}
	rc := cfg.RedactedClone()
	if strings.Contains(rc.SSH.Host, "ssh_secret_pw_999") || strings.Contains(rc.SSH.User, "user_secret_pw_888") {
		t.Fatalf("expected RedactedClone to redact ssh credentials, got host=%q user=%q", rc.SSH.Host, rc.SSH.User)
	}
}

func TestValidateProbeProxyAndRedaction(t *testing.T) {
	// Valid values: empty, direct (case-insensitive), http/socks5h URLs.
	for _, good := range []string{"", "direct", "DIRECT", "http://127.0.0.1:7891", "socks5h://127.0.0.1:7891"} {
		cfg := Default()
		cfg.NetworkProbe.Proxy = good
		normalizeConfig(cfg)
		if err := ValidateProbeConfig(cfg.NetworkProbe, true); err != nil {
			t.Fatalf("expected proxy %q to be valid, got: %v", good, err)
		}
		if strings.EqualFold(good, "direct") && cfg.NetworkProbe.Proxy != "direct" {
			t.Fatalf("expected %q normalized to \"direct\", got %q", good, cfg.NetworkProbe.Proxy)
		}
	}

	// Invalid values must be rejected without leaking embedded credentials.
	const credFixture = "proxy_cred_fixture_7711"
	for _, bad := range []string{
		"ftp://127.0.0.1:7891",
		"http://",
		"http://127.0.0.1:99999",
		"http://u:" + credFixture + "@127.0.0.1:7891/path",
		"http://u:" + credFixture + "@127.0.0.1:7891?k=v",
		"http://u:" + credFixture + "@127.0.0.1:7891\n",
		"u:" + credFixture + "@bad host",
	} {
		p := Default().NetworkProbe
		p.Proxy = bad
		err := ValidateProbeConfig(p, true)
		if err == nil {
			t.Fatalf("expected ValidateProbeConfig to reject proxy %q", bad)
		}
		if strings.Contains(err.Error(), credFixture) {
			t.Fatalf("ValidateProbeConfig leaked proxy credential for %q: %v", bad, err)
		}
	}

	// RedactedClone and RedactProxyURL must scrub credentials (including '@' inside password).
	cfg := Default()
	cfg.NetworkProbe.Proxy = "http://alice:p%40ss_" + credFixture + "@127.0.0.1:7891"
	rc := cfg.RedactedClone()
	if strings.Contains(rc.NetworkProbe.Proxy, credFixture) || !strings.Contains(rc.NetworkProbe.Proxy, "[REDACTED]") {
		t.Fatalf("expected RedactedClone to scrub network_probe.proxy, got %q", rc.NetworkProbe.Proxy)
	}
	if got := RedactProxyURL("direct"); got != "direct" {
		t.Fatalf("RedactProxyURL(\"direct\") = %q, want \"direct\"", got)
	}
}
