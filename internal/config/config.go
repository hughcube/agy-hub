package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

const (
	AppName        = "agy-hub"
	DefaultLogMB   = 10
	DefaultBackups = 3
	HealthyUptime  = 30.0
)

var (
	BackoffSteps = []int{1, 2, 5, 15}

	ValidLaunchModes     = map[string]bool{"local": true, "tunnel": true, "direct": true}
	ValidHubModes        = map[string]bool{"": true, "auto": true, "accept-edits": true, "plan": true}
	ValidPermissionModes = map[string]bool{"default": true, "skip": true, "sandbox": true}
	ValidServerModes     = map[string]bool{"default": true, "no-server": true, "server": true}
	ValidEfforts         = map[string]bool{"": true, "none": true, "low": true, "medium": true, "high": true, "xhigh": true, "max": true}
	ValidProbeMethods    = map[string]bool{"HEAD": true, "GET": true}
	ValidProbeOnTimeout  = map[string]bool{"proceed": true, "abort": true}
	ValidSSHBackends     = map[string]bool{"auto": true, "openssh": true, "gossh": true}
	ValidLogLevels       = map[string]bool{"debug": true, "info": true, "warn": true, "error": true}

	TokenRe = regexp.MustCompile(`#t=([a-zA-Z0-9_.\-=]{7,}[a-zA-Z0-9_\-=])`)

	hostNameRe        = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,253}[A-Za-z0-9])?$`)
	sshKeyTypeRe      = regexp.MustCompile(`^[A-Za-z0-9@._\-]+$`)
	sshKeyB64Re       = regexp.MustCompile(`^[A-Za-z0-9+/=]{16,}$`)
	sensitiveEnvKeyRe = regexp.MustCompile(`(?i)(KEY|TOKEN|SECRET|PASS|PWD|AUTH|COOKIE|CREDENTIAL|SIGNATURE)`)
	sensitiveCLIFlag  = regexp.MustCompile(`(?i)^--?(?:token|access[-_]token|refresh[-_]token|session[-_]token|api[-_]key|apikey|x[-_]goog[-_]api[-_]key|secret|password|passwd|private[-_]key|client[-_]secret|csrf[-_]token|cookie|auth|bearer)$`)
)

type scrubRule struct {
	re   *regexp.Regexp
	repl string
}

var scrubRules = []scrubRule{
	{regexp.MustCompile(`(?i)(#t=|%23t%3[dD])([a-zA-Z0-9_.\-=]+)`), `${1}[REDACTED]`},
	{regexp.MustCompile(`(?i)(["']?(?:sessionToken|csrfToken|bootstrapToken|accessToken|refreshToken|idToken|apiKey|api_key|access_token|refresh_token|client_secret|private_key|csrf_token|session_token|auth_token|x-goog-api-key|password|passwd|privateKey|clientSecret|token|secret)["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')`), `${1}"[REDACTED]"`},
	{regexp.MustCompile(`(?i)(\b(?:sessionToken|csrfToken|bootstrapToken|accessToken|refreshToken|idToken|apiKey|api_key|access_token|refresh_token|client_secret|private_key|csrf_token|session_token|auth_token|x-goog-api-key|password|passwd|privateKey|clientSecret|token|secret)\s*[:=]\s*)([^\s"',;}\])]+)`), `${1}[REDACTED]`},
	{regexp.MustCompile(`(?i)([?&](?:token|access_token|refresh_token|id_token|api_key|apikey|secret|password|passwd|key|auth|sig|signature)=)[^&\s"'<>)]+`), `${1}[REDACTED]`},
	{regexp.MustCompile(`(?i)(["']?(?:x-codeium-csrf-token|x-api-key|x-goog-api-key|cookie|set-cookie)["']?\s*:\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\r\n,}]+)`), `${1}[REDACTED]`},
	{regexp.MustCompile(`(?i)((?:proxy-)?authorization\s*:\s*(?:bearer|basic|token|digest)\s+)\S+`), `${1}[REDACTED]`},
	{regexp.MustCompile(`(?i)(\bbearer\s+)[A-Za-z0-9._\-+/=]{8,}`), `${1}[REDACTED]`},
	{regexp.MustCompile(`(?i)(--?(?:token|access-token|refresh-token|api-key|apikey|secret|password|passwd|private-key|client-secret|csrf-token|cookie|auth|bearer)(?:=|\s+))\S+`), `${1}[REDACTED]`},
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]*:)([^/\s@]+)(@)`), `${1}[REDACTED]${3}`},
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+)(@)`), `${1}[REDACTED]${3}`},
	{regexp.MustCompile(`(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`), `[REDACTED PRIVATE KEY]`},
}

// RedactSecrets scrubs tokens, credentials, private keys, and sensitive query params.
func RedactSecrets(s string) string {
	out := s
	for _, r := range scrubRules {
		out = r.re.ReplaceAllString(out, r.repl)
	}
	return out
}

// RedactCLIArgs redacts both `--token=xxx` and `["--token", "xxx"]` forms.
func RedactCLIArgs(args []string) []string {
	out := make([]string, 0, len(args))
	maskNext := false
	for _, a := range args {
		if maskNext {
			out = append(out, "[REDACTED]")
			maskNext = false
			continue
		}
		if sensitiveCLIFlag.MatchString(strings.TrimSpace(a)) {
			out = append(out, a)
			maskNext = true
			continue
		}
		out = append(out, RedactSecrets(a))
	}
	return out
}

// IsSensitiveEnvKey reports whether an environment variable name holds secrets.
func IsSensitiveEnvKey(name string) bool {
	return sensitiveEnvKeyRe.MatchString(name)
}

// DefaultHomeDir returns ~/.config/agy/hub (or $AGY_HUB_HOME if set).
func DefaultHomeDir() string {
	if v := strings.TrimSpace(os.Getenv("AGY_HUB_HOME")); v != "" {
		return ExpandPath(v, "")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".", ".agy-hub")
	}
	return filepath.Join(home, ".config", "agy", "hub")
}

// DefaultConfigFile returns <DefaultHomeDir>/config.json (or $AGY_HUB_CONFIG if set).
func DefaultConfigFile() string {
	if v := strings.TrimSpace(os.Getenv("AGY_HUB_CONFIG")); v != "" {
		return ExpandPath(v, "")
	}
	return filepath.Join(DefaultHomeDir(), "config.json")
}

// ExpandPath expands environment variables, leading ~, and resolves relative paths against baseDir if provided.
func ExpandPath(raw, baseDir string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Expand Windows %VAR% syntax as well as $VAR / ${VAR}.
	if runtime.GOOS == "windows" && strings.Contains(s, "%") {
		s = expandWindowsEnv(s)
	}
	s = os.ExpandEnv(s)
	if s == "~" || strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if s == "~" {
				s = home
			} else {
				s = filepath.Join(home, s[2:])
			}
		}
	}
	if !filepath.IsAbs(s) && baseDir != "" {
		s = filepath.Join(baseDir, s)
	}
	return filepath.Clean(s)
}

var winEnvRe = regexp.MustCompile(`%([A-Za-z0-9_()]+)%`)

func expandWindowsEnv(s string) string {
	return winEnvRe.ReplaceAllStringFunc(s, func(m string) string {
		key := m[1 : len(m)-1]
		if val, ok := os.LookupEnv(key); ok {
			return val
		}
		return m
	})
}

// FormatHostPort joins host and port, adding brackets around raw IPv6 literals.
func FormatHostPort(host string, port int) string {
	h := strings.TrimSpace(host)
	if strings.Contains(h, ":") && !(strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]")) {
		return fmt.Sprintf("[%s]:%d", h, port)
	}
	return fmt.Sprintf("%s:%d", h, port)
}

// DialHost maps wildcard bind addresses (0.0.0.0 / ::) to local loopback for outbound dialing.
func DialHost(bindHost string) string {
	switch strings.TrimSpace(bindHost) {
	case "", "0.0.0.0":
		return "127.0.0.1"
	case "::", "[::]":
		return "::1"
	default:
		return strings.Trim(strings.TrimSpace(bindHost), "[]")
	}
}

// PathsConfig allows overriding every runtime/log/cache/data path inside config.json.
type PathsConfig struct {
	RunDir            string `json:"run_dir"`
	CacheDir          string `json:"cache_dir"`
	LogFile           string `json:"log_file"`
	ErrLogFile        string `json:"err_log_file"`
	TakeoverEventsDir string `json:"takeover_events_dir"`
	PresenceDir       string `json:"presence_dir"`
	ProjectsDir       string `json:"projects_dir"`
	PrivacyGuardFile  string `json:"privacy_guard_file"`
}

// LoggingConfig configures log verbosity and rotation.
type LoggingConfig struct {
	Level      string `json:"level"`
	MaxSizeMB  int    `json:"max_size_mb"`
	MaxBackups int    `json:"max_backups"`
}

// HubConfig defines how `agy --hub` is launched and supervised.
type HubConfig struct {
	Mode           string             `json:"mode"`
	PermissionMode string             `json:"permission_mode"`
	Sandbox        bool               `json:"sandbox"`
	ServerMode     string             `json:"server_mode"`
	RemoteControl  bool               `json:"remote_control"`
	Model          string             `json:"model"`
	Effort         string             `json:"effort"`
	Cwd            string             `json:"cwd"`
	AddDirs        []string           `json:"add_dirs"`
	Settings       string             `json:"settings"`
	ExtraArgs      []string           `json:"extra_args"`
	Env            map[string]*string `json:"env"`
}

// NetworkProbeConfig controls the pre-flight stability probe before launching `agy --hub`.
type NetworkProbeConfig struct {
	Enabled              bool    `json:"enabled"`
	URL                  string  `json:"url"`
	Method               string  `json:"method"`
	TimeoutSecs          float64 `json:"timeout_secs"`
	ConsecutiveSuccesses int     `json:"consecutive_successes"`
	SuccessIntervalSecs  float64 `json:"success_interval_secs"`
	FailIntervalSecs     float64 `json:"fail_interval_secs"`
	MaxWaitSecs          float64 `json:"max_wait_secs"`
	OnTimeout            string  `json:"on_timeout"`
	OnRestart            bool    `json:"on_restart"`
}

// SyncConfig controls external CLI conversation summary pre-warming.
type SyncConfig struct {
	Enabled           bool    `json:"enabled"`
	IntervalSecs      float64 `json:"interval_secs"`
	LookbackDays      int     `json:"lookback_days"`
	IncludeDefaultCLI bool    `json:"include_default_cli"`
	DBPath            string  `json:"db_path"`
	ConversationsDir  string  `json:"conversations_dir"`
}

// SSHConfig controls the reverse SSH tunnel (openssh or pure-Go gossh backend).
type SSHConfig struct {
	Enabled           bool   `json:"enabled"`
	Backend           string `json:"backend"`
	Executable        string `json:"executable,omitempty"`
	Host              string `json:"host"`
	Port              int    `json:"port"`
	User              string `json:"user"`
	KeyPath           string `json:"key_path"`
	KnownHostsPath    string `json:"known_hosts_path"`
	HostKey           string `json:"host_key"`
	RemotePort        int    `json:"remote_port"`
	KeepaliveInterval int    `json:"keepalive_interval"`
	KeepaliveCountMax int    `json:"keepalive_count_max"`
	ConnectTimeout    int    `json:"connect_timeout"`
	Ciphers           string `json:"ciphers"`
}

// Config is the root schema for ~/.config/agy/hub/config.json.
type Config struct {
	LaunchMode   string             `json:"launch_mode"`
	PublicURL    string             `json:"public_url"`
	AgyBin       string             `json:"agy_bin"`
	HubHost      string             `json:"hub_host"`
	HubPort      int                `json:"hub_port"`
	ProxyHost    string             `json:"proxy_host"`
	ProxyPort    int                `json:"proxy_port"`
	Paths        PathsConfig        `json:"paths"`
	Logging      LoggingConfig      `json:"logging"`
	Hub          HubConfig          `json:"hub"`
	NetworkProbe NetworkProbeConfig `json:"network_probe"`
	Sync         SyncConfig         `json:"sync"`
	SSH          SSHConfig          `json:"ssh"`
}

// Overrides carries runtime overrides from CLI flags and environment variables.
// Empty/zero values mean "not overridden".
type Overrides struct {
	HomeDir    string
	ConfigFile string
	RunDir     string
	CacheDir   string
	LogFile    string
	LogLevel   string
	LaunchMode string
	HubPort    int
	ProxyHost  string
	ProxyPort  int
	SSHBackend string
	AgyBin     string
}

// ResolvedPaths contains fully resolved, absolute filesystem paths and service identifiers.
type ResolvedPaths struct {
	HomeDir           string
	ConfigFile        string
	ConfigDir         string
	ProfileID         string
	RunDir            string
	CacheDir          string
	AssetsCacheDir    string
	LogFile           string
	ErrLogFile        string
	PIDFile           string
	LockFile          string
	StateFile         string
	StopFlag          string
	RestartFlag       string
	TakeoverEventsDir string
	PresenceDir       string
	ProjectsDir       string
	SummaryDBFile     string
	ConversationsDir  string
	PrivacyGuardFile  string
	SSHKeyPath        string
	SSHPubPath        string
	SSHKnownHostsPath string
	ServiceName       string
	MacOSLabel        string
	LinuxServiceName  string
}

func strPtr(s string) *string { return &s }

// Default returns a neutral, open-source, out-of-the-box configuration (local mode, zero machine bindings).
func Default() *Config {
	return &Config{
		LaunchMode: "local",
		PublicURL:  "",
		AgyBin:     "",
		HubHost:    "127.0.0.1",
		HubPort:    4400,
		ProxyHost:  "127.0.0.1",
		ProxyPort:  4401,
		Paths:      PathsConfig{},
		Logging: LoggingConfig{
			Level:      "info",
			MaxSizeMB:  DefaultLogMB,
			MaxBackups: DefaultBackups,
		},
		Hub: HubConfig{
			Mode:           "",
			PermissionMode: "default",
			Sandbox:        false,
			ServerMode:     "default",
			RemoteControl:  false,
			AddDirs:        []string{},
			ExtraArgs:      []string{},
			Env: map[string]*string{
				"AI_HOOK_NO_GUI":                   strPtr("1"),
				"AGY_DANGEROUSLY_SKIP_PERMISSIONS": nil,
			},
		},
		NetworkProbe: NetworkProbeConfig{
			Enabled:              true,
			URL:                  "https://daily-cloudcode-pa.googleapis.com/",
			Method:               "HEAD",
			TimeoutSecs:          5.0,
			ConsecutiveSuccesses: 3,
			SuccessIntervalSecs:  1.5,
			FailIntervalSecs:     3.0,
			MaxWaitSecs:          0.0,
			OnTimeout:            "proceed",
			OnRestart:            true,
		},
		Sync: SyncConfig{
			Enabled:           true,
			IntervalSecs:      3.0,
			LookbackDays:      7,
			IncludeDefaultCLI: false,
			DBPath:            "",
			ConversationsDir:  "",
		},
		SSH: SSHConfig{
			Enabled:           false,
			Backend:           "auto",
			Host:              "",
			Port:              22,
			User:              "tunnel",
			KeyPath:           "",
			KnownHostsPath:    "",
			HostKey:           "",
			RemotePort:        50205,
			KeepaliveInterval: 5,
			KeepaliveCountMax: 3,
			ConnectTimeout:    10,
			Ciphers:           "aes128-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
		},
	}
}

// ProxyEnabled reports whether the local reverse proxy is active in this launch mode.
func (c *Config) ProxyEnabled() bool {
	return c.LaunchMode == "local" || c.LaunchMode == "tunnel"
}

// TunnelEnabled reports whether the SSH reverse tunnel is active.
func (c *Config) TunnelEnabled() bool {
	return c.LaunchMode == "tunnel" && c.SSH.Enabled
}

// AllowedHostnames returns the Host header allowlist (DNS Rebinding defense).
func (c *Config) AllowedHostnames() map[string]bool {
	hosts := map[string]bool{
		"127.0.0.1": true,
		"localhost": true,
		"::1":       true,
	}
	ph := strings.Trim(strings.ToLower(strings.TrimSpace(c.ProxyHost)), "[]")
	if ph != "" && ph != "0.0.0.0" && ph != "::" {
		hosts[ph] = true
	}
	if c.PublicURL != "" {
		if u, err := url.Parse(c.PublicURL); err == nil && u.Hostname() != "" {
			hosts[strings.ToLower(strings.TrimSpace(u.Hostname()))] = true
		}
	}
	return hosts
}

// BuildHubArgs builds the exact CLI arguments for launching `agy --hub`.
func (c *HubConfig) BuildCLIArgs(exe string, hubPort int, baseDir string) []string {
	args := []string{exe, "--hub", "--hub-port", strconv.Itoa(hubPort)}
	if c.Mode != "" {
		args = append(args, "--mode", c.Mode)
	}
	if c.PermissionMode == "skip" {
		args = append(args, "--dangerously-skip-permissions")
	}
	if c.Sandbox || c.PermissionMode == "sandbox" {
		args = append(args, "--sandbox")
	}
	switch c.ServerMode {
	case "no-server":
		args = append(args, "--no-server")
	case "server":
		args = append(args, "--server")
	}
	if c.RemoteControl {
		args = append(args, "--remote-control")
	}
	if c.Model != "" {
		args = append(args, "--model", c.Model)
	}
	if c.Effort != "" {
		args = append(args, "--effort", c.Effort)
	}
	for _, d := range c.AddDirs {
		if strings.TrimSpace(d) != "" {
			args = append(args, "--add-dir", ExpandPath(d, baseDir))
		}
	}
	if c.Settings != "" {
		args = append(args, "--settings", c.Settings)
	}
	for _, a := range c.ExtraArgs {
		if a != "" {
			args = append(args, a)
		}
	}
	return args
}

// BuildEnv merges baseEnv with HubConfig.Env (nil value explicitly deletes the key).
func (c *HubConfig) BuildEnv(baseEnv []string) []string {
	if baseEnv == nil {
		baseEnv = os.Environ()
	}
	isWin := runtime.GOOS == "windows"
	envMap := make(map[string]string, len(baseEnv)+len(c.Env))
	order := make([]string, 0, len(baseEnv)+len(c.Env))
	canonical := make(map[string]string, len(baseEnv)+len(c.Env))

	setKey := func(k, v string) {
		lookup := k
		if isWin {
			lookup = strings.ToLower(k)
		}
		if prev, ok := canonical[lookup]; ok {
			delete(envMap, prev)
		} else {
			order = append(order, lookup)
		}
		canonical[lookup] = k
		envMap[k] = v
	}
	delKey := func(k string) {
		lookup := k
		if isWin {
			lookup = strings.ToLower(k)
		}
		if prev, ok := canonical[lookup]; ok {
			delete(envMap, prev)
			delete(canonical, lookup)
		}
	}

	for _, kv := range baseEnv {
		if i := strings.IndexByte(kv, '='); i > 0 {
			setKey(kv[:i], kv[i+1:])
		}
	}
	for k, vp := range c.Env {
		if vp == nil {
			delKey(k)
		} else {
			setKey(k, *vp)
		}
	}

	out := make([]string, 0, len(envMap))
	for _, lk := range order {
		if k, ok := canonical[lk]; ok {
			if v, exists := envMap[k]; exists {
				out = append(out, k+"="+v)
			}
		}
	}
	return out
}

// EnvSliceToMap converts `KEY=VAL` slice into a map (for proxy resolution).
func EnvSliceToMap(env []string) map[string]string {
	m := make(map[string]string, len(env))
	for _, kv := range env {
		if i := strings.IndexByte(kv, '='); i > 0 {
			m[kv[:i]] = kv[i+1:]
		}
	}
	return m
}

// KnownHostsEntry formats the single-line OpenSSH known_hosts entry.
func (s *SSHConfig) KnownHostsEntry() string {
	target := s.Host
	if s.Port != 22 {
		target = fmt.Sprintf("[%s]:%d", s.Host, s.Port)
	}
	return fmt.Sprintf("%s %s", target, strings.TrimSpace(s.HostKey))
}

// Load reads config from disk (or creates defaults if absent), applies env & CLI overrides, resolves all paths, and validates.
func Load(ov Overrides, validate bool) (*Config, *ResolvedPaths, error) {
	homeDir := DefaultHomeDir()
	if ov.HomeDir != "" {
		homeDir = ExpandPath(ov.HomeDir, "")
	}
	cfgFile := filepath.Join(homeDir, "config.json")
	if v := strings.TrimSpace(os.Getenv("AGY_HUB_CONFIG")); v != "" {
		cfgFile = ExpandPath(v, "")
	}
	if ov.ConfigFile != "" {
		cfgFile = ExpandPath(ov.ConfigFile, "")
	}

	cfg := Default()
	if data, err := os.ReadFile(cfgFile); err == nil {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(cfg); err != nil {
			return nil, nil, fmt.Errorf("failed to parse config %s: %w", cfgFile, err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return nil, nil, fmt.Errorf("unexpected trailing JSON content in %s", cfgFile)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("failed to read config %s: %w", cfgFile, err)
	}

	applyEnvOverrides(cfg, &ov)
	applyCLIOverrides(cfg, ov)
	normalizeConfig(cfg)

	paths := ResolvePaths(cfg, homeDir, cfgFile, ov)

	if validate {
		if err := cfg.Validate(paths); err != nil {
			return nil, nil, err
		}
	}
	return cfg, paths, nil
}

func expandPathAbsFromCWD(raw string) string {
	p := ExpandPath(raw, "")
	if p == "" {
		return ""
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

func applyEnvOverrides(cfg *Config, ov *Overrides) {
	if v := strings.TrimSpace(os.Getenv("AGY_HUB_LAUNCH_MODE")); v != "" && ov.LaunchMode == "" {
		cfg.LaunchMode = v
	}
	if v := strings.TrimSpace(os.Getenv("AGY_HUB_BIN")); v != "" && ov.AgyBin == "" {
		cfg.AgyBin = expandPathAbsFromCWD(v)
	}
	if v := strings.TrimSpace(os.Getenv("AGY_HUB_LOG_FILE")); v != "" && ov.LogFile == "" {
		cfg.Paths.LogFile = expandPathAbsFromCWD(v)
	}
	if v := strings.TrimSpace(os.Getenv("AGY_HUB_LOG_LEVEL")); v != "" && ov.LogLevel == "" {
		cfg.Logging.Level = v
	}
	if v := strings.TrimSpace(os.Getenv("AGY_HUB_RUN_DIR")); v != "" && ov.RunDir == "" {
		cfg.Paths.RunDir = expandPathAbsFromCWD(v)
	}
	if v := strings.TrimSpace(os.Getenv("AGY_HUB_CACHE_DIR")); v != "" && ov.CacheDir == "" {
		cfg.Paths.CacheDir = expandPathAbsFromCWD(v)
	}
	if v := strings.TrimSpace(os.Getenv("AGY_HUB_SSH_BACKEND")); v != "" && ov.SSHBackend == "" {
		cfg.SSH.Backend = v
	}
	if v := strings.TrimSpace(os.Getenv("AGY_HUB_SSH_BIN")); v != "" && cfg.SSH.Executable == "" {
		cfg.SSH.Executable = expandPathAbsFromCWD(v)
	}
	if v := strings.TrimSpace(os.Getenv("AGY_HUB_PORT")); v != "" && ov.HubPort == 0 {
		if p, err := strconv.Atoi(v); err == nil {
			cfg.HubPort = p
		}
	}
	if v := strings.TrimSpace(os.Getenv("AGY_HUB_PROXY_PORT")); v != "" && ov.ProxyPort == 0 {
		if p, err := strconv.Atoi(v); err == nil {
			cfg.ProxyPort = p
		}
	}
	if v := strings.TrimSpace(os.Getenv("AGY_HUB_PROXY_HOST")); v != "" && ov.ProxyHost == "" {
		cfg.ProxyHost = v
	}
}

func applyCLIOverrides(cfg *Config, ov Overrides) {
	if ov.LaunchMode != "" {
		cfg.LaunchMode = ov.LaunchMode
	}
	if ov.AgyBin != "" {
		cfg.AgyBin = expandPathAbsFromCWD(ov.AgyBin)
	}
	if ov.LogFile != "" {
		cfg.Paths.LogFile = expandPathAbsFromCWD(ov.LogFile)
	}
	if ov.LogLevel != "" {
		cfg.Logging.Level = ov.LogLevel
	}
	if ov.RunDir != "" {
		cfg.Paths.RunDir = expandPathAbsFromCWD(ov.RunDir)
	}
	if ov.CacheDir != "" {
		cfg.Paths.CacheDir = expandPathAbsFromCWD(ov.CacheDir)
	}
	if ov.HubPort > 0 {
		cfg.HubPort = ov.HubPort
	}
	if ov.ProxyPort > 0 {
		cfg.ProxyPort = ov.ProxyPort
	}
	if ov.ProxyHost != "" {
		cfg.ProxyHost = ov.ProxyHost
	}
	if ov.SSHBackend != "" {
		cfg.SSH.Backend = ov.SSHBackend
	}
}

func normalizeConfig(cfg *Config) {
	cfg.LaunchMode = strings.ToLower(strings.TrimSpace(cfg.LaunchMode))
	cfg.PublicURL = strings.TrimSpace(cfg.PublicURL)
	cfg.AgyBin = strings.TrimSpace(cfg.AgyBin)
	cfg.HubHost = strings.TrimSpace(cfg.HubHost)
	cfg.ProxyHost = strings.TrimSpace(cfg.ProxyHost)
	cfg.Logging.Level = strings.ToLower(strings.TrimSpace(cfg.Logging.Level))
	if cfg.Logging.Level == "" {
		cfg.Logging.Level = "info"
	}
	if cfg.Logging.MaxSizeMB <= 0 {
		cfg.Logging.MaxSizeMB = DefaultLogMB
	}
	if cfg.Logging.MaxBackups < 0 {
		cfg.Logging.MaxBackups = DefaultBackups
	}
	cfg.Hub.Mode = strings.TrimSpace(cfg.Hub.Mode)
	cfg.Hub.PermissionMode = strings.ToLower(strings.TrimSpace(cfg.Hub.PermissionMode))
	if cfg.Hub.PermissionMode == "" {
		cfg.Hub.PermissionMode = "default"
	}
	cfg.Hub.ServerMode = strings.ToLower(strings.TrimSpace(cfg.Hub.ServerMode))
	if cfg.Hub.ServerMode == "" {
		cfg.Hub.ServerMode = "default"
	}
	cfg.Hub.Effort = strings.ToLower(strings.TrimSpace(cfg.Hub.Effort))
	cfg.NetworkProbe.Method = strings.ToUpper(strings.TrimSpace(cfg.NetworkProbe.Method))
	cfg.NetworkProbe.OnTimeout = strings.ToLower(strings.TrimSpace(cfg.NetworkProbe.OnTimeout))
	cfg.SSH.Backend = strings.ToLower(strings.TrimSpace(cfg.SSH.Backend))
	if cfg.SSH.Backend == "" {
		cfg.SSH.Backend = "auto"
	}
	cfg.SSH.Host = strings.TrimSpace(cfg.SSH.Host)
	cfg.SSH.User = strings.TrimSpace(cfg.SSH.User)
	cfg.SSH.HostKey = strings.TrimSpace(cfg.SSH.HostKey)
	cfg.SSH.Ciphers = strings.TrimSpace(cfg.SSH.Ciphers)
}

// ResolvePaths computes all concrete filesystem paths with profile isolation for non-default configs.
func ResolvePaths(cfg *Config, homeDir, cfgFile string, _ Overrides) *ResolvedPaths {
	absHome, _ := filepath.Abs(homeDir)
	if absHome == "" {
		absHome = homeDir
	}
	absCfg, _ := filepath.Abs(cfgFile)
	if absCfg == "" {
		absCfg = cfgFile
	}
	cfgDir := filepath.Dir(absCfg)
	defaultCfg := filepath.Join(absHome, "config.json")

	isDefault := samePath(absCfg, defaultCfg)
	profileID := "default"
	profileRoot := absHome
	if !isDefault {
		norm := absCfg
		if runtime.GOOS == "windows" {
			norm = strings.ToLower(norm)
		}
		sum := sha256.Sum256([]byte(norm))
		profileID = hex.EncodeToString(sum[:4])
		profileRoot = filepath.Join(absHome, "profiles", profileID)
	}

	runDir := filepath.Join(profileRoot, "run")
	if cfg.Paths.RunDir != "" {
		runDir = ExpandPath(cfg.Paths.RunDir, cfgDir)
	}
	cacheDir := filepath.Join(profileRoot, "cache")
	if cfg.Paths.CacheDir != "" {
		cacheDir = ExpandPath(cfg.Paths.CacheDir, cfgDir)
	}
	logFile := filepath.Join(profileRoot, "logs", "agy-hub.log")
	if cfg.Paths.LogFile != "" {
		logFile = ExpandPath(cfg.Paths.LogFile, cfgDir)
	}
	errLogFile := filepath.Join(filepath.Dir(logFile), "agy-hub.err.log")
	if cfg.Paths.ErrLogFile != "" {
		errLogFile = ExpandPath(cfg.Paths.ErrLogFile, cfgDir)
	}
	takeoverDir := filepath.Join(runDir, "takeover_events")
	if cfg.Paths.TakeoverEventsDir != "" {
		takeoverDir = ExpandPath(cfg.Paths.TakeoverEventsDir, cfgDir)
	}

	userHome, _ := os.UserHomeDir()
	defaultAgyCLI := filepath.Join(userHome, ".gemini", "antigravity-cli")
	presenceDir := filepath.Join(defaultAgyCLI, "presence")
	if cfg.Paths.PresenceDir != "" {
		presenceDir = ExpandPath(cfg.Paths.PresenceDir, cfgDir)
	}
	projectsDir := filepath.Join(userHome, ".gemini", "config", "projects")
	if cfg.Paths.ProjectsDir != "" {
		projectsDir = ExpandPath(cfg.Paths.ProjectsDir, cfgDir)
	}
	summaryDB := filepath.Join(defaultAgyCLI, "conversation_summaries.db")
	if cfg.Sync.DBPath != "" {
		summaryDB = ExpandPath(cfg.Sync.DBPath, cfgDir)
	}
	convsDir := filepath.Join(defaultAgyCLI, "conversations")
	if cfg.Sync.ConversationsDir != "" {
		convsDir = ExpandPath(cfg.Sync.ConversationsDir, cfgDir)
	}
	privacyGuardFile := ""
	if cfg.Paths.PrivacyGuardFile != "" {
		privacyGuardFile = ExpandPath(cfg.Paths.PrivacyGuardFile, cfgDir)
	}

	sshKey := filepath.Join(cfgDir, "tunnel.key")
	if cfg.SSH.KeyPath != "" {
		sshKey = ExpandPath(cfg.SSH.KeyPath, cfgDir)
	}
	sshPub := sshKey + ".pub"
	if strings.HasSuffix(strings.ToLower(sshKey), ".key") {
		sshPub = sshKey[:len(sshKey)-4] + ".pub"
	}
	sshKnownHosts := filepath.Join(cfgDir, "known_hosts")
	if cfg.SSH.KnownHostsPath != "" {
		sshKnownHosts = ExpandPath(cfg.SSH.KnownHostsPath, cfgDir)
	}

	svcName := "AgyHub"
	macLabel := "io.agy-hub.daemon"
	linuxSvc := "agy-hub.service"
	if profileID != "default" {
		svcName = "AgyHub-" + profileID
		macLabel = "io.agy-hub.daemon." + profileID
		linuxSvc = "agy-hub-" + profileID + ".service"
	}

	return &ResolvedPaths{
		HomeDir:           absHome,
		ConfigFile:        absCfg,
		ConfigDir:         cfgDir,
		ProfileID:         profileID,
		RunDir:            runDir,
		CacheDir:          cacheDir,
		AssetsCacheDir:    filepath.Join(cacheDir, "assets"),
		LogFile:           logFile,
		ErrLogFile:        errLogFile,
		PIDFile:           filepath.Join(runDir, "agy-hub.pid"),
		LockFile:          filepath.Join(runDir, "agy-hub.lock"),
		StateFile:         filepath.Join(runDir, "state.json"),
		StopFlag:          filepath.Join(runDir, "stop.flag"),
		RestartFlag:       filepath.Join(runDir, "restart.flag"),
		TakeoverEventsDir: takeoverDir,
		PresenceDir:       presenceDir,
		ProjectsDir:       projectsDir,
		SummaryDBFile:     summaryDB,
		ConversationsDir:  convsDir,
		PrivacyGuardFile:  privacyGuardFile,
		SSHKeyPath:        sshKey,
		SSHPubPath:        sshPub,
		SSHKnownHostsPath: sshKnownHosts,
		ServiceName:       svcName,
		MacOSLabel:        macLabel,
		LinuxServiceName:  linuxSvc,
	}
}

func samePath(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

// Validate checks every config section strictly.
func (c *Config) Validate(paths *ResolvedPaths) error {
	if !ValidLaunchModes[c.LaunchMode] {
		return fmt.Errorf("invalid launch_mode %q (allowed: local, tunnel, direct)", c.LaunchMode)
	}
	if err := validateBindHost(c.HubHost, "hub_host", false); err != nil {
		return err
	}
	if err := validateBindHost(c.ProxyHost, "proxy_host", true); err != nil {
		return err
	}
	if c.PublicURL != "" {
		u, err := url.Parse(c.PublicURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return fmt.Errorf("public_url must be a valid http/https URL: %q", c.PublicURL)
		}
	}
	if c.HubPort < 1 || c.HubPort > 65535 {
		return fmt.Errorf("hub_port out of range (1-65535): %d", c.HubPort)
	}
	if c.ProxyPort < 1 || c.ProxyPort > 65535 {
		return fmt.Errorf("proxy_port out of range (1-65535): %d", c.ProxyPort)
	}
	if c.ProxyEnabled() && c.HubPort == c.ProxyPort && hostsCollide(c.HubHost, c.ProxyHost) {
		return fmt.Errorf("hub_port and proxy_port collide on %s:%d vs %s:%d", c.HubHost, c.HubPort, c.ProxyHost, c.ProxyPort)
	}
	if !ValidLogLevels[c.Logging.Level] {
		return fmt.Errorf("invalid logging.level %q (allowed: debug, info, warn, error)", c.Logging.Level)
	}
	if err := c.validateHub(paths); err != nil {
		return err
	}
	if err := c.validateProbe(); err != nil {
		return err
	}
	if err := c.validateSync(); err != nil {
		return err
	}
	if err := c.validateSSH(paths); err != nil {
		return err
	}
	return nil
}

func (c *Config) validateHub(paths *ResolvedPaths) error {
	h := &c.Hub
	if !ValidHubModes[h.Mode] {
		return fmt.Errorf("invalid hub.mode %q", h.Mode)
	}
	if !ValidPermissionModes[h.PermissionMode] {
		return fmt.Errorf("invalid hub.permission_mode %q", h.PermissionMode)
	}
	if !ValidServerModes[h.ServerMode] {
		return fmt.Errorf("invalid hub.server_mode %q", h.ServerMode)
	}
	if !ValidEfforts[h.Effort] {
		return fmt.Errorf("invalid hub.effort %q", h.Effort)
	}
	if h.Cwd != "" {
		base := ""
		if paths != nil {
			base = paths.ConfigDir
		}
		dir := ExpandPath(h.Cwd, base)
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			return fmt.Errorf("hub.cwd directory does not exist: %s", dir)
		}
	}
	for _, a := range h.ExtraArgs {
		low := strings.ToLower(strings.TrimSpace(a))
		if low == "--hub-port" || low == "-hub-port" || strings.HasPrefix(low, "--hub-port=") || strings.HasPrefix(low, "-hub-port=") {
			return errors.New("hub.extra_args must not override --hub-port; set top-level hub_port instead")
		}
		if hasBadCtrl(a) {
			return fmt.Errorf("hub.extra_args contains control characters: %q", a)
		}
	}
	for k, vp := range h.Env {
		if strings.TrimSpace(k) == "" || strings.Contains(k, "=") || hasWhitespaceOrCtrl(k) {
			return fmt.Errorf("invalid hub.env key %q", k)
		}
		if vp != nil && strings.ContainsRune(*vp, 0) {
			return fmt.Errorf("hub.env[%q] contains NUL byte", k)
		}
	}
	return nil
}

func (c *Config) validateProbe() error {
	p := &c.NetworkProbe
	if p.Enabled || p.URL != "" {
		u, err := url.Parse(p.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			if p.Enabled {
				return fmt.Errorf("network_probe.url must be a valid http/https URL: %q", p.URL)
			}
		}
	}
	if !ValidProbeMethods[p.Method] {
		return fmt.Errorf("invalid network_probe.method %q (allowed: HEAD, GET)", p.Method)
	}
	if math.IsNaN(p.TimeoutSecs) || math.IsInf(p.TimeoutSecs, 0) || p.TimeoutSecs <= 0 {
		return errors.New("network_probe.timeout_secs must be > 0")
	}
	if p.ConsecutiveSuccesses < 1 {
		return errors.New("network_probe.consecutive_successes must be >= 1")
	}
	if math.IsNaN(p.SuccessIntervalSecs) || math.IsInf(p.SuccessIntervalSecs, 0) || p.SuccessIntervalSecs < 0 {
		return errors.New("network_probe.success_interval_secs must be >= 0")
	}
	if math.IsNaN(p.FailIntervalSecs) || math.IsInf(p.FailIntervalSecs, 0) || p.FailIntervalSecs < 0 {
		return errors.New("network_probe.fail_interval_secs must be >= 0")
	}
	if math.IsNaN(p.MaxWaitSecs) || math.IsInf(p.MaxWaitSecs, 0) || p.MaxWaitSecs < 0 {
		return errors.New("network_probe.max_wait_secs must be >= 0")
	}
	if !ValidProbeOnTimeout[p.OnTimeout] {
		return fmt.Errorf("invalid network_probe.on_timeout %q (allowed: proceed, abort)", p.OnTimeout)
	}
	return nil
}

func (c *Config) validateSync() error {
	if math.IsNaN(c.Sync.IntervalSecs) || math.IsInf(c.Sync.IntervalSecs, 0) || c.Sync.IntervalSecs < 0 {
		return errors.New("sync.interval_secs must be >= 0")
	}
	if c.Sync.LookbackDays < 0 {
		return errors.New("sync.lookback_days must be >= 0")
	}
	return nil
}

func (c *Config) validateSSH(paths *ResolvedPaths) error {
	s := &c.SSH
	if !ValidSSHBackends[s.Backend] {
		return fmt.Errorf("invalid ssh.backend %q (allowed: auto, openssh, gossh)", s.Backend)
	}
	if s.Port < 1 || s.Port > 65535 {
		return fmt.Errorf("ssh.port out of range (1-65535): %d", s.Port)
	}
	if s.RemotePort < 1 || s.RemotePort > 65535 {
		return fmt.Errorf("ssh.remote_port out of range (1-65535): %d", s.RemotePort)
	}
	if s.KeepaliveInterval < 1 || s.KeepaliveCountMax < 1 {
		return errors.New("ssh.keepalive_interval and ssh.keepalive_count_max must be >= 1")
	}
	if s.ConnectTimeout < 1 {
		return errors.New("ssh.connect_timeout must be >= 1")
	}
	if c.TunnelEnabled() {
		if s.Host == "" || s.User == "" {
			return errors.New("ssh.host and ssh.user are required when tunnel mode is enabled")
		}
		if s.HostKey == "" {
			return errors.New("ssh.host_key is required when tunnel mode is enabled (for strict host key verification)")
		}
	}
	for name, val := range map[string]string{"ssh.host": s.Host, "ssh.user": s.User} {
		if val == "" {
			continue
		}
		if strings.HasPrefix(val, "-") || strings.ContainsAny(val, "@\"'/\\%,*?!") || hasWhitespaceOrCtrl(val) {
			return fmt.Errorf("%s contains forbidden characters or starts with '-': %q", name, val)
		}
	}
	if paths != nil {
		for name, pval := range map[string]string{"ssh.key_path": paths.SSHKeyPath, "ssh.known_hosts_path": paths.SSHKnownHostsPath} {
			if strings.ContainsAny(pval, "\r\n\x00\"") || strings.HasPrefix(strings.TrimSpace(pval), "-") || strings.Contains(pval, "%") {
				return fmt.Errorf("%s contains unsafe OpenSSH characters: %q", name, pval)
			}
		}
	}
	if s.KnownHostsPath != "" {
		norm := strings.TrimLeft(strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s.KnownHostsPath), "\\", "/")), "./")
		if norm == "none" || norm == "dev/null" || norm == "nul" || norm == "nul:" || norm == "?/nul" {
			return fmt.Errorf("ssh.known_hosts_path cannot disable verification: %q", s.KnownHostsPath)
		}
	}
	if s.HostKey != "" {
		if strings.ContainsAny(s.HostKey, "\r\n\x00\x7f") {
			return errors.New("ssh.host_key must be a single line without control characters")
		}
		parts := strings.Fields(s.HostKey)
		if len(parts) < 2 || !sshKeyTypeRe.MatchString(parts[0]) || !sshKeyB64Re.MatchString(parts[1]) {
			return fmt.Errorf("invalid ssh.host_key format: %q", s.HostKey)
		}
	}
	if s.Ciphers != "" {
		if strings.HasPrefix(s.Ciphers, "-") || strings.ContainsAny(s.Ciphers, "\"'") || hasWhitespaceOrCtrl(s.Ciphers) {
			return fmt.Errorf("ssh.ciphers contains invalid characters: %q", s.Ciphers)
		}
	}
	return nil
}

func validateBindHost(host, field string, allowWildcard bool) error {
	if host == "" || hasWhitespaceOrCtrl(host) {
		return fmt.Errorf("%s cannot be empty or contain whitespace/control chars: %q", field, host)
	}
	if strings.ContainsAny(host, "/\\@[]") {
		return fmt.Errorf("%s contains invalid characters (use raw IPv6 without brackets like '::1'): %q", field, host)
	}
	if !allowWildcard && (host == "0.0.0.0" || host == "::") {
		return fmt.Errorf("%s cannot be a wildcard address: %q", field, host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if !allowWildcard && ip.IsUnspecified() {
			return fmt.Errorf("%s cannot be an unspecified address: %q", field, host)
		}
		return nil
	}
	if !hostNameRe.MatchString(host) {
		return fmt.Errorf("%s is not a valid IP or hostname: %q", field, host)
	}
	return nil
}

func hostsCollide(h1, h2 string) bool {
	norm := func(h string) string {
		s := strings.Trim(strings.ToLower(strings.TrimSpace(h)), "[]")
		if ip := net.ParseIP(s); ip != nil {
			return ip.String()
		}
		return s
	}
	a, b := norm(h1), norm(h2)
	if a == b {
		return true
	}
	if a == "0.0.0.0" || a == "::" || b == "0.0.0.0" || b == "::" {
		return true
	}
	isV4Loop := func(s string) bool { return s == "127.0.0.1" || s == "localhost" }
	isV6Loop := func(s string) bool { return s == "::1" || s == "localhost" }
	return (isV4Loop(a) && isV4Loop(b)) || (isV6Loop(a) && isV6Loop(b))
}

func hasBadCtrl(s string) bool {
	return strings.ContainsAny(s, "\x00\r\n")
}

func hasWhitespaceOrCtrl(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7F {
			return true
		}
	}
	return false
}

// RedactedClone returns a deep copy safe for display in CLI output or logs.
func (c *Config) RedactedClone() *Config {
	raw, _ := json.Marshal(c)
	var cp Config
	_ = json.Unmarshal(raw, &cp)
	if cp.PublicURL != "" {
		cp.PublicURL = RedactSecrets(cp.PublicURL)
	}
	if cp.NetworkProbe.URL != "" {
		cp.NetworkProbe.URL = RedactSecrets(cp.NetworkProbe.URL)
	}
	if cp.Hub.Env != nil {
		for k, vp := range cp.Hub.Env {
			if vp == nil {
				continue
			}
			if IsSensitiveEnvKey(k) {
				if *vp != "" {
					cp.Hub.Env[k] = strPtr("[REDACTED]")
				}
			} else {
				cp.Hub.Env[k] = strPtr(RedactSecrets(*vp))
			}
		}
	}
	if len(cp.Hub.ExtraArgs) > 0 {
		cp.Hub.ExtraArgs = RedactCLIArgs(cp.Hub.ExtraArgs)
	}
	if cp.Hub.Settings != "" {
		cp.Hub.Settings = RedactSecrets(cp.Hub.Settings)
	}
	return &cp
}

// Save atomically writes config JSON to path with restricted permissions.
func (c *Config) Save(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(dir, 0o700)
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".config.*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if runtime.GOOS != "windows" {
		_ = tmp.Chmod(0o600)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// EnsureFile ensures a config file exists at path (writes Default if absent).
func EnsureFile(path string) (*Config, bool, error) {
	if _, err := os.Stat(path); err == nil {
		cfg, _, err := Load(Overrides{ConfigFile: path}, false)
		return cfg, false, err
	}
	cfg := Default()
	if err := cfg.Save(path); err != nil {
		return nil, false, err
	}
	return cfg, true, nil
}
