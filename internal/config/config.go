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
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/hughcube/agy-hub/internal/fsguard"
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
	ValidLogLevels       = map[string]bool{"debug": true, "info": true, "warn": true, "error": true}

	TokenRe = regexp.MustCompile(`#t=([a-zA-Z0-9_.\-=]{7,}[a-zA-Z0-9_\-=])`)

	hostNameRe        = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,253}[A-Za-z0-9])?$`)
	sshKeyTypeRe      = regexp.MustCompile(`^[A-Za-z0-9@._\-]+$`)
	sshKeyB64Re       = regexp.MustCompile(`^[A-Za-z0-9+/=]{16,}$`)
	sensitiveEnvKeyRe = regexp.MustCompile(`(?i)(KEY|TOKEN|SECRET|PASS|PWD|AUTH|COOKIE|CREDENTIAL|SIGNATURE)`)
	sensitiveCLIFlag  = regexp.MustCompile(`(?i)^--?(?:[a-z0-9_-]*[-_])?(?:token|api[-_]?key|secret|password|passwd|private[-_]?key|csrf[-_]?token|cookie|auth|bearer)$`)
)

type scrubRule struct {
	re   *regexp.Regexp
	repl string
}

var scrubRules = []scrubRule{
	{regexp.MustCompile(`(?i)((?:#|%23)t(?:=|%3[dD]))([a-zA-Z0-9_.\-=]+)`), `${1}[REDACTED]`},
	{regexp.MustCompile(`(?i)(["']?(?:[A-Za-z0-9_-]*[-_])?(?:sessionToken|csrfToken|bootstrapToken|accessToken|refreshToken|idToken|apiKey|api_key|access_token|refresh_token|client_secret|private_key|csrf_token|session_token|auth_token|x-goog-api-key|password|passwd|privateKey|clientSecret|token|secret|signature|credential)["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')`), `${1}"[REDACTED]"`},
	{regexp.MustCompile(`(?i)(\b(?:[A-Za-z0-9_-]*[-_])?(?:sessionToken|csrfToken|bootstrapToken|accessToken|refreshToken|idToken|apiKey|api_key|access_token|refresh_token|client_secret|private_key|csrf_token|session_token|auth_token|x-goog-api-key|password|passwd|privateKey|clientSecret|token|secret|signature|credential)\s*[:=]\s*)([^\s"',;}\]&#)]+)`), `${1}[REDACTED]`},
	{regexp.MustCompile(`(?i)([?&](?:token|access_token|refresh_token|id_token|api_key|apikey|secret|password|passwd|key|auth|sig|signature|cookie)=)[^&#\s"'<>)]+`), `${1}[REDACTED]`},
	{regexp.MustCompile(`(?i)(["']?(?:x-codeium-csrf-token|x-api-key|x-goog-api-key|(?:[A-Za-z0-9_-]*[-_])?cookie|set-cookie)["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')`), `${1}"[REDACTED]"`},
	{regexp.MustCompile(`(?i)(\b(?:x-codeium-csrf-token|x-api-key|x-goog-api-key|set-cookie|(?:[A-Za-z0-9_-]*[-_])?cookie)\s*:\s*)([^\r\n"']+)`), `${1}[REDACTED]`},
	{regexp.MustCompile(`(?i)(\b(?:x-codeium-csrf-token|x-api-key|x-goog-api-key|set-cookie|(?:[A-Za-z0-9_-]*[-_])?cookie)\s*=\s*)([^\s"',;&}\]#)]+)`), `${1}[REDACTED]`},
	{regexp.MustCompile(`(?i)(["']?(?:proxy-)?authorization["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')`), `${1}"[REDACTED]"`},
	{regexp.MustCompile(`(?i)(\b(?:proxy-)?authorization\s*:\s*(?:(?:bearer|basic|token|digest)\s+)?)([^\r\n"',}]+)`), `${1}[REDACTED]`},
	{regexp.MustCompile(`(?i)(\b(?:proxy-)?authorization\s*=\s*(?:(?:bearer|basic|token|digest)\s+)?)([^\s"',;&}\]#)]+)`), `${1}[REDACTED]`},
	{regexp.MustCompile(`(?i)(\bbearer\s+)[A-Za-z0-9._\-+/=]{8,}`), `${1}[REDACTED]`},
	{regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b`), `[REDACTED]`},
	{regexp.MustCompile(`(?i)(--?(?:[a-z0-9_-]*[-_])?(?:token|api[-_]?key|secret|password|passwd|private[-_]?key|csrf[-_]?token|cookie|auth|bearer)(?:=|\s+))\S+`), `${1}[REDACTED]`},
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
	upper := strings.ToUpper(strings.TrimSpace(name))
	if upper == "PWD" || upper == "OLDPWD" {
		return false
	}
	return sensitiveEnvKeyRe.MatchString(name)
}

// DefaultConfigRoot returns ~/.config/agy/hub (ignoring AGY_HUB_HOME).
func defaultConfigRoot() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".", ".agy-hub")
	}
	return filepath.Join(home, ".config", "agy", "hub")
}

// DefaultStateDir returns ~/.cache/agy/hub for runtime state, logs, and caches.
func DefaultStateDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".", ".agy-hub-cache")
	}
	return filepath.Join(home, ".cache", "agy", "hub")
}

// DefaultHomeDir returns ~/.config/agy/hub (or $AGY_HUB_HOME if set).
func DefaultHomeDir() string {
	if v := strings.TrimSpace(os.Getenv("AGY_HUB_HOME")); v != "" {
		return ExpandPath(v, "")
	}
	return defaultConfigRoot()
}

// DefaultConfigFile returns <DefaultHomeDir>/config.json (or $AGY_HUB_CONFIG if set).
func DefaultConfigFile() string {
	if v := strings.TrimSpace(os.Getenv("AGY_HUB_CONFIG")); v != "" {
		return ExpandPath(v, "")
	}
	return filepath.Join(DefaultHomeDir(), "config.json")
}

// ValidationError wraps configuration loading and validation errors so callers
// (such as the CLI) can distinguish config errors from runtime failures.
type ValidationError struct {
	Err error
}

func (e *ValidationError) Error() string {
	if e == nil || e.Err == nil {
		return "configuration validation error"
	}
	return e.Err.Error()
}

func (e *ValidationError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func asValidationErr(err error) error {
	if err == nil {
		return nil
	}
	var ve *ValidationError
	if errors.As(err, &ve) {
		return err
	}
	return &ValidationError{Err: err}
}

// ExpandPath expands environment variables, leading ~, and resolves relative paths against baseDir if provided.
func ExpandPath(raw, baseDir string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Expand Windows %VAR% syntax as well as $VAR / ${VAR}, preserving undefined variables verbatim.
	if runtime.GOOS == "windows" && strings.Contains(s, "%") {
		s = expandWindowsEnv(s)
	}
	s = expandDollarEnv(s)
	if s == "~" || strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if s == "~" {
				s = home
			} else {
				s = filepath.Join(home, s[2:])
			}
		}
	} else if strings.HasPrefix(s, "~") && len(s) > 1 {
		restIdx := strings.IndexAny(s[1:], "/\\")
		username := s[1:]
		rest := ""
		if restIdx >= 0 {
			username = s[1 : 1+restIdx]
			rest = s[1+restIdx+1:]
		}
		if username != "" {
			if u, err := user.Lookup(username); err == nil && u.HomeDir != "" {
				if rest == "" {
					s = u.HomeDir
				} else {
					s = filepath.Join(u.HomeDir, rest)
				}
			}
		}
	}
	if !strings.HasPrefix(s, "~") && !filepath.IsAbs(s) && baseDir != "" {
		s = filepath.Join(baseDir, s)
	}
	return filepath.Clean(s)
}

var winEnvRe = regexp.MustCompile(`%([A-Za-z0-9_().-]+)%`)

func expandWindowsEnv(s string) string {
	return winEnvRe.ReplaceAllStringFunc(s, func(m string) string {
		key := m[1 : len(m)-1]
		if val, ok := os.LookupEnv(key); ok {
			return val
		}
		return m
	})
}

func isEnvNameChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func expandDollarEnv(s string) string {
	if !strings.ContainsRune(s, '$') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			b.WriteByte(s[i])
			continue
		}
		if i+1 < len(s) && s[i+1] == '{' {
			if closeIdx := strings.IndexByte(s[i+2:], '}'); closeIdx >= 0 {
				name := s[i+2 : i+2+closeIdx]
				if name != "" {
					if val, ok := os.LookupEnv(name); ok {
						b.WriteString(val)
						i = i + 2 + closeIdx
						continue
					}
				}
				b.WriteString(s[i : i+2+closeIdx+1])
				i = i + 2 + closeIdx
				continue
			}
		} else if i+1 < len(s) && isEnvNameChar(s[i+1]) && !(s[i+1] >= '0' && s[i+1] <= '9') {
			j := i + 1
			for j < len(s) && isEnvNameChar(s[j]) {
				j++
			}
			name := s[i+1 : j]
			if val, ok := os.LookupEnv(name); ok {
				b.WriteString(val)
			} else {
				b.WriteString(s[i:j])
			}
			i = j - 1
			continue
		}
		b.WriteByte('$')
	}
	return b.String()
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
	RunDir            string `json:"run_dir,omitempty"`
	CacheDir          string `json:"cache_dir,omitempty"`
	LogFile           string `json:"log_file,omitempty"`
	ErrLogFile        string `json:"err_log_file,omitempty"`
	TakeoverEventsDir string `json:"takeover_events_dir,omitempty"`
	PresenceDir       string `json:"presence_dir,omitempty"`
	ProjectsDir       string `json:"projects_dir,omitempty"`
	PrivacyGuardFile  string `json:"privacy_guard_file,omitempty"`
}

// LoggingConfig configures log verbosity and rotation.
type LoggingConfig struct {
	Level      string `json:"level"`
	MaxSizeMB  int    `json:"max_size_mb"`
	MaxBackups int    `json:"max_backups"`
}

// HubConfig defines how `agy --hub` is launched and supervised.
type HubConfig struct {
	Mode           string             `json:"mode,omitempty"`
	PermissionMode string             `json:"permission_mode"`
	Sandbox        bool               `json:"sandbox"`
	ServerMode     string             `json:"server_mode"`
	RemoteControl  bool               `json:"remote_control"`
	Model          string             `json:"model,omitempty"`
	Effort         string             `json:"effort,omitempty"`
	Cwd            string             `json:"cwd,omitempty"`
	AddDirs        []string           `json:"add_dirs,omitempty"`
	Settings       string             `json:"settings,omitempty"`
	ExtraArgs      []string           `json:"extra_args,omitempty"`
	Env            map[string]*string `json:"env,omitempty"`
}

// NetworkProbeConfig controls the pre-flight stability probe before launching `agy --hub`.
type NetworkProbeConfig struct {
	Enabled              bool    `json:"enabled"`
	URL                  string  `json:"url"`
	Method               string  `json:"method"`
	Proxy                string  `json:"proxy,omitempty"`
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
	DBPath            string  `json:"db_path,omitempty"`
	ConversationsDir  string  `json:"conversations_dir,omitempty"`
}

// PushConfig controls native PWA Web Push (RFC 8291/8292 VAPID) notifications.
type PushConfig struct {
	Enabled             bool    `json:"enabled"`
	MinDurationSecs     float64 `json:"min_duration_secs"`
	CooldownSecs        float64 `json:"cooldown_secs"`
	NotifyOnComplete    bool    `json:"notify_on_complete"`
	NotifyOnWaiting     bool    `json:"notify_on_waiting"`
	NotifyOnError       bool    `json:"notify_on_error"`
	SuppressWhenVisible bool    `json:"suppress_when_visible"`
	Subject             string  `json:"subject,omitempty"`
}

// SSHConfig controls the built-in pure-Go reverse SSH tunnel.
type SSHConfig struct {
	Enabled           bool   `json:"enabled"`
	Host              string `json:"host,omitempty"`
	Port              int    `json:"port"`
	User              string `json:"user,omitempty"`
	KeyPath           string `json:"key_path,omitempty"`
	KnownHostsPath    string `json:"known_hosts_path,omitempty"`
	HostKey           string `json:"host_key,omitempty"`
	RemotePort        int    `json:"remote_port,omitempty"`
	KeepaliveInterval int    `json:"keepalive_interval"`
	KeepaliveCountMax int    `json:"keepalive_count_max"`
	ConnectTimeout    int    `json:"connect_timeout"`
	Ciphers           string `json:"ciphers,omitempty"`
}

// Config is the root schema for ~/.config/agy/hub/config.json.
type Config struct {
	LaunchMode   string             `json:"launch_mode"`
	PublicURL    string             `json:"public_url,omitempty"`
	AgyBin       string             `json:"agy_bin,omitempty"`
	HubHost      string             `json:"hub_host"`
	HubPort      int                `json:"hub_port"`
	ProxyHost    string             `json:"proxy_host"`
	ProxyPort    int                `json:"proxy_port"`
	Paths        PathsConfig        `json:"paths,omitzero"`
	Logging      LoggingConfig      `json:"logging"`
	Hub          HubConfig          `json:"hub"`
	NetworkProbe NetworkProbeConfig `json:"network_probe"`
	Sync         SyncConfig         `json:"sync"`
	Push         PushConfig         `json:"push"`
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
	AgyBin     string
	NoProbe    bool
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
	SummaryDBFile         string
	ConversationsDir      string
	PrivacyGuardFile      string
	VAPIDKeyFile          string
	PushSubsFile          string
	SSHKeyPath            string
	SSHKeyExplicit        bool
	SSHPubPath            string
	SSHKnownHostsPath     string
	SSHKnownHostsExplicit bool
	ServiceName           string
	MacOSLabel            string
	LinuxServiceName      string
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
		Push: PushConfig{
			Enabled:             true,
			MinDurationSecs:     0.0,
			CooldownSecs:        15.0,
			NotifyOnComplete:    true,
			NotifyOnWaiting:     true,
			NotifyOnError:       true,
			SuppressWhenVisible: false,
			Subject:             "",
		},
		SSH: SSHConfig{
			Enabled:           false,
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

// KnownHostsTarget returns the normalized host[:port] token used in OpenSSH known_hosts.
func (s *SSHConfig) KnownHostsTarget() string {
	cleanHost := strings.Trim(strings.TrimSpace(s.Host), "[]")
	if s.Port != 22 {
		return fmt.Sprintf("[%s]:%d", cleanHost, s.Port)
	}
	return cleanHost
}

// KnownHostsEntry formats the single-line OpenSSH known_hosts entry.
func (s *SSHConfig) KnownHostsEntry() string {
	return fmt.Sprintf("%s %s", s.KnownHostsTarget(), strings.TrimSpace(s.HostKey))
}

type lenientEnvMap map[string]*string

func (m *lenientEnvMap) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		*m = nil
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var raw map[string]any
	if err := dec.Decode(&raw); err != nil {
		return fmt.Errorf("hub.env must be a JSON object: %w", err)
	}
	// Merge onto existing defaults so setting a single custom hub.env key
	// does not silently wipe default safety entries (e.g. AI_HOOK_NO_GUI=1).
	// Users can still remove any default key explicitly via null.
	out := make(map[string]*string, len(*m)+len(raw))
	for k, v := range *m {
		if v == nil {
			out[k] = nil
		} else {
			cp := *v
			out[k] = &cp
		}
	}
	for k, v := range raw {
		// On Windows, environment variable names are case-insensitive; remove any case-variant
		// default key before writing k so BuildEnv does not hit non-deterministic map iteration.
		if runtime.GOOS == "windows" {
			for existingKey := range out {
				if existingKey != k && strings.EqualFold(existingKey, k) {
					delete(out, existingKey)
				}
			}
		}
		switch val := v.(type) {
		case nil:
			out[k] = nil
		case string:
			s := val
			out[k] = &s
		case bool:
			if val {
				out[k] = strPtr("1")
			} else {
				out[k] = strPtr("0")
			}
		case json.Number:
			f, err := val.Float64()
			if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
				return fmt.Errorf("hub.env[%q] contains invalid number %q", k, val.String())
			}
			s := val.String()
			out[k] = &s
		default:
			return fmt.Errorf("hub.env[%q] must be string, number, boolean, or null", k)
		}
	}
	*m = out
	return nil
}

type hubDecode struct {
	Mode           string        `json:"mode"`
	PermissionMode string        `json:"permission_mode"`
	Sandbox        bool          `json:"sandbox"`
	ServerMode     string        `json:"server_mode"`
	RemoteControl  bool          `json:"remote_control"`
	Model          string        `json:"model"`
	Effort         string        `json:"effort"`
	Cwd            string        `json:"cwd"`
	AddDirs        []string      `json:"add_dirs"`
	Settings       string        `json:"settings"`
	ExtraArgs      []string      `json:"extra_args"`
	Env            lenientEnvMap `json:"env"`
}

type syncDecode struct {
	Enabled           *bool    `json:"enabled"`
	IntervalSecs      *float64 `json:"interval_secs"`
	LookbackDays      *int     `json:"lookback_days"`
	IncludeDefaultCLI *bool    `json:"include_default_cli"`
	DBPath            *string  `json:"db_path"`
	ConversationsDir  *string  `json:"conversations_dir"`
}

type pushDecode struct {
	Enabled             *bool    `json:"enabled"`
	MinDurationSecs     *float64 `json:"min_duration_secs"`
	CooldownSecs        *float64 `json:"cooldown_secs"`
	NotifyOnComplete    *bool    `json:"notify_on_complete"`
	NotifyOnWaiting     *bool    `json:"notify_on_waiting"`
	NotifyOnError       *bool    `json:"notify_on_error"`
	SuppressWhenVisible *bool    `json:"suppress_when_visible"`
	Subject             *string  `json:"subject"`
}

type sshDecode struct {
	Enabled           *bool  `json:"enabled"`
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

type configDecode struct {
	LaunchMode   string             `json:"launch_mode"`
	PublicURL    string             `json:"public_url"`
	AgyBin       string             `json:"agy_bin"`
	HubHost      string             `json:"hub_host"`
	HubPort      int                `json:"hub_port"`
	ProxyHost    string             `json:"proxy_host"`
	ProxyPort    int                `json:"proxy_port"`
	Paths        PathsConfig        `json:"paths"`
	Logging      LoggingConfig      `json:"logging"`
	Hub          hubDecode          `json:"hub"`
	NetworkProbe NetworkProbeConfig `json:"network_probe"`
	Sync         *syncDecode        `json:"sync"`
	Push         *pushDecode        `json:"push"`
	SSH          sshDecode          `json:"ssh"`

	// Legacy top-level flat sync fields supported for read-only backward compatibility.
	LegacySyncIntervalSecs      *float64 `json:"sync_interval_secs"`
	LegacySyncLookbackDays      *int     `json:"sync_lookback_days"`
	LegacySyncIncludeDefaultCLI *bool    `json:"sync_include_default_cli"`
}

// Load reads config from disk (or creates defaults if absent), applies env & CLI overrides, resolves all paths, and validates.
func Load(ov Overrides, validate bool) (*Config, *ResolvedPaths, error) {
	return LoadStrict(ov.ConfigFile, false, ov, validate)
}

// LoadStrict reads config from disk with explicit missing-file handling, applies env & CLI overrides, resolves all paths, and validates.
func LoadStrict(configPath string, explicitConfig bool, ov Overrides, validate bool) (*Config, *ResolvedPaths, error) {
	cfg, homeDir, cfgFile, explicitSSHEnabled, launchModeOverridden, err := loadRawConfig(configPath, explicitConfig, ov)
	if err != nil {
		return nil, nil, asValidationErr(err)
	}
	if validate {
		if err := checkRawControlChars(cfg); err != nil {
			return nil, nil, asValidationErr(err)
		}
	}
	normalizeConfig(cfg)
	// When ssh.enabled is omitted from config.json (or CLI/env explicitly overrides launch_mode),
	// derive it cleanly from launch_mode so enabling tunnel mode via CLI or AGY_HUB_LAUNCH_MODE
	// does not silently stall on a stale false toggle in config.json.
	if !explicitSSHEnabled || launchModeOverridden {
		cfg.SSH.Enabled = cfg.LaunchMode == "tunnel"
	}

	paths := ResolvePaths(cfg, homeDir, cfgFile, ov)

	if validate {
		if err := cfg.Validate(paths); err != nil {
			return nil, nil, asValidationErr(err)
		}
	}
	return cfg, paths, nil
}

// LoadForValidate loads config from disk, validates raw control characters before normalization,
// resolves paths, and collects every validation error across all sections.
func LoadForValidate(cfgFile string, explicitConfig bool, ov Overrides) (*Config, *ResolvedPaths, []error) {
	cfg, homeDir, resolvedCfgFile, explicitSSHEnabled, launchModeOverridden, err := loadRawConfig(cfgFile, explicitConfig, ov)
	if err != nil {
		return nil, nil, []error{asValidationErr(err)}
	}
	var errs []error
	errs = append(errs, checkRawControlCharsAll(cfg)...)
	normalizeConfig(cfg)
	if !explicitSSHEnabled || launchModeOverridden {
		cfg.SSH.Enabled = cfg.LaunchMode == "tunnel"
	}

	paths := ResolvePaths(cfg, homeDir, resolvedCfgFile, ov)
	errs = append(errs, cfg.validateAll(paths, false)...)
	if len(errs) == 0 {
		return cfg, paths, nil
	}
	for i, e := range errs {
		errs[i] = asValidationErr(e)
	}
	return cfg, paths, errs
}

func loadRawConfig(configPath string, explicitConfig bool, ov Overrides) (*Config, string, string, bool, bool, error) {
	homeDir := DefaultHomeDir()
	if ov.HomeDir != "" {
		homeDir = ExpandPath(ov.HomeDir, "")
	}
	cfgFile := filepath.Join(homeDir, "config.json")
	// CLI --home takes precedence over AGY_HUB_CONFIG env var unless explicit --config is also given.
	if ov.HomeDir == "" {
		if v := strings.TrimSpace(os.Getenv("AGY_HUB_CONFIG")); v != "" {
			cfgFile = ExpandPath(v, "")
		}
	}
	if ov.ConfigFile != "" {
		cfgFile = ExpandPath(ov.ConfigFile, "")
	}
	if configPath != "" {
		cfgFile = ExpandPath(configPath, "")
	}

	cfg := Default()
	explicitSSHEnabled := false
	if data, err := os.ReadFile(cfgFile); err == nil {
		// Strip optional UTF-8 BOM (common when edited with Windows Notepad or PowerShell 5.1).
		data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
		if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
			return nil, "", "", false, false, asValidationErr(fmt.Errorf("config root in %s must be a JSON object", cfgFile))
		}
		decCfg := configDecode{
			LaunchMode: cfg.LaunchMode,
			PublicURL:  cfg.PublicURL,
			AgyBin:     cfg.AgyBin,
			HubHost:    cfg.HubHost,
			HubPort:    cfg.HubPort,
			ProxyHost:  cfg.ProxyHost,
			ProxyPort:  cfg.ProxyPort,
			Paths:      cfg.Paths,
			Logging:    cfg.Logging,
			Hub: hubDecode{
				Mode:           cfg.Hub.Mode,
				PermissionMode: cfg.Hub.PermissionMode,
				Sandbox:        cfg.Hub.Sandbox,
				ServerMode:     cfg.Hub.ServerMode,
				RemoteControl:  cfg.Hub.RemoteControl,
				Model:          cfg.Hub.Model,
				Effort:         cfg.Hub.Effort,
				Cwd:            cfg.Hub.Cwd,
				AddDirs:        cfg.Hub.AddDirs,
				Settings:       cfg.Hub.Settings,
				ExtraArgs:      cfg.Hub.ExtraArgs,
				Env:            lenientEnvMap(cfg.Hub.Env),
			},
			NetworkProbe: cfg.NetworkProbe,
			SSH: sshDecode{
				Host:              cfg.SSH.Host,
				Port:              cfg.SSH.Port,
				User:              cfg.SSH.User,
				KeyPath:           cfg.SSH.KeyPath,
				KnownHostsPath:    cfg.SSH.KnownHostsPath,
				HostKey:           cfg.SSH.HostKey,
				RemotePort:        cfg.SSH.RemotePort,
				KeepaliveInterval: cfg.SSH.KeepaliveInterval,
				KeepaliveCountMax: cfg.SSH.KeepaliveCountMax,
				ConnectTimeout:    cfg.SSH.ConnectTimeout,
				Ciphers:           cfg.SSH.Ciphers,
			},
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&decCfg); err != nil {
			return nil, "", "", false, false, asValidationErr(fmt.Errorf("failed to parse config %s: %w", cfgFile, err))
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return nil, "", "", false, false, asValidationErr(fmt.Errorf("unexpected trailing JSON content in %s", cfgFile))
		}
		var rawAny any
		rawDec := json.NewDecoder(bytes.NewReader(data))
		rawDec.UseNumber()
		if err := rawDec.Decode(&rawAny); err != nil {
			return nil, "", "", false, false, asValidationErr(fmt.Errorf("failed to inspect config %s: %w", cfgFile, err))
		}
		if err := rejectUnexpectedNulls(rawAny, "", false); err != nil {
			return nil, "", "", false, false, asValidationErr(err)
		}

		cfg.LaunchMode = decCfg.LaunchMode
		cfg.PublicURL = decCfg.PublicURL
		cfg.AgyBin = decCfg.AgyBin
		cfg.HubHost = decCfg.HubHost
		cfg.HubPort = decCfg.HubPort
		cfg.ProxyHost = decCfg.ProxyHost
		cfg.ProxyPort = decCfg.ProxyPort
		cfg.Paths = decCfg.Paths
		cfg.Logging = decCfg.Logging
		cfg.Hub = HubConfig{
			Mode:           decCfg.Hub.Mode,
			PermissionMode: decCfg.Hub.PermissionMode,
			Sandbox:        decCfg.Hub.Sandbox,
			ServerMode:     decCfg.Hub.ServerMode,
			RemoteControl:  decCfg.Hub.RemoteControl,
			Model:          decCfg.Hub.Model,
			Effort:         decCfg.Hub.Effort,
			Cwd:            decCfg.Hub.Cwd,
			AddDirs:        decCfg.Hub.AddDirs,
			Settings:       decCfg.Hub.Settings,
			ExtraArgs:      decCfg.Hub.ExtraArgs,
			Env:            map[string]*string(decCfg.Hub.Env),
		}
		cfg.NetworkProbe = decCfg.NetworkProbe
		cfg.SSH = SSHConfig{
			Host:              decCfg.SSH.Host,
			Port:              decCfg.SSH.Port,
			User:              decCfg.SSH.User,
			KeyPath:           decCfg.SSH.KeyPath,
			KnownHostsPath:    decCfg.SSH.KnownHostsPath,
			HostKey:           decCfg.SSH.HostKey,
			RemotePort:        decCfg.SSH.RemotePort,
			KeepaliveInterval: decCfg.SSH.KeepaliveInterval,
			KeepaliveCountMax: decCfg.SSH.KeepaliveCountMax,
			ConnectTimeout:    decCfg.SSH.ConnectTimeout,
			Ciphers:           decCfg.SSH.Ciphers,
		}
		if decCfg.SSH.Enabled != nil {
			cfg.SSH.Enabled = *decCfg.SSH.Enabled
			explicitSSHEnabled = true
		}

		if decCfg.LegacySyncIntervalSecs != nil {
			cfg.Sync.IntervalSecs = *decCfg.LegacySyncIntervalSecs
		}
		if decCfg.LegacySyncLookbackDays != nil {
			cfg.Sync.LookbackDays = *decCfg.LegacySyncLookbackDays
		}
		if decCfg.LegacySyncIncludeDefaultCLI != nil {
			cfg.Sync.IncludeDefaultCLI = *decCfg.LegacySyncIncludeDefaultCLI
		}
		explicitSyncEnabled := false
		if decCfg.Sync != nil {
			if decCfg.Sync.IntervalSecs != nil {
				cfg.Sync.IntervalSecs = *decCfg.Sync.IntervalSecs
			}
			if decCfg.Sync.LookbackDays != nil {
				cfg.Sync.LookbackDays = *decCfg.Sync.LookbackDays
			}
			if decCfg.Sync.IncludeDefaultCLI != nil {
				cfg.Sync.IncludeDefaultCLI = *decCfg.Sync.IncludeDefaultCLI
			}
			if decCfg.Sync.DBPath != nil {
				cfg.Sync.DBPath = *decCfg.Sync.DBPath
			}
			if decCfg.Sync.ConversationsDir != nil {
				cfg.Sync.ConversationsDir = *decCfg.Sync.ConversationsDir
			}
			if decCfg.Sync.Enabled != nil {
				cfg.Sync.Enabled = *decCfg.Sync.Enabled
				explicitSyncEnabled = true
			}
		}
		if !explicitSyncEnabled && cfg.Sync.IntervalSecs == 0 {
			cfg.Sync.Enabled = false
		}
		if decCfg.Push != nil {
			if decCfg.Push.Enabled != nil {
				cfg.Push.Enabled = *decCfg.Push.Enabled
			}
			if decCfg.Push.MinDurationSecs != nil {
				cfg.Push.MinDurationSecs = *decCfg.Push.MinDurationSecs
			}
			if decCfg.Push.CooldownSecs != nil {
				cfg.Push.CooldownSecs = *decCfg.Push.CooldownSecs
			}
			if decCfg.Push.NotifyOnComplete != nil {
				cfg.Push.NotifyOnComplete = *decCfg.Push.NotifyOnComplete
			}
			if decCfg.Push.NotifyOnWaiting != nil {
				cfg.Push.NotifyOnWaiting = *decCfg.Push.NotifyOnWaiting
			}
			if decCfg.Push.NotifyOnError != nil {
				cfg.Push.NotifyOnError = *decCfg.Push.NotifyOnError
			}
			if decCfg.Push.SuppressWhenVisible != nil {
				cfg.Push.SuppressWhenVisible = *decCfg.Push.SuppressWhenVisible
			}
			if decCfg.Push.Subject != nil {
				cfg.Push.Subject = *decCfg.Push.Subject
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, "", "", false, false, asValidationErr(fmt.Errorf("failed to read config %s: %w", cfgFile, err))
	} else if explicitConfig {
		return nil, "", "", false, false, asValidationErr(fmt.Errorf("config file not found: %s", cfgFile))
	}

	launchModeOverridden := strings.TrimSpace(os.Getenv("AGY_HUB_LAUNCH_MODE")) != "" || strings.TrimSpace(ov.LaunchMode) != ""
	if err := applyEnvOverrides(cfg, &ov); err != nil {
		return nil, "", "", false, false, err
	}
	if err := applyCLIOverrides(cfg, ov); err != nil {
		return nil, "", "", false, false, err
	}
	return cfg, homeDir, cfgFile, explicitSSHEnabled, launchModeOverridden, nil
}

func rejectUnexpectedNulls(v any, path string, inHubEnv bool) error {
	if v == nil {
		if inHubEnv {
			return nil
		}
		if path == "" {
			path = "<root>"
		}
		return fmt.Errorf("%s cannot be null", path)
	}
	switch typed := v.(type) {
	case map[string]any:
		for k, child := range typed {
			childPath := k
			if path != "" {
				childPath = path + "." + k
			}
			// Allow null only for direct map values inside hub.env (unset inherited env var).
			if err := rejectUnexpectedNulls(child, childPath, strings.EqualFold(path, "hub.env")); err != nil {
				return err
			}
		}
	case []any:
		for i, elem := range typed {
			elemPath := fmt.Sprintf("%s[%d]", path, i)
			if err := rejectUnexpectedNulls(elem, elemPath, false); err != nil {
				return err
			}
		}
	}
	return nil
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

func applyEnvOverrides(cfg *Config, ov *Overrides) error {
	if v := strings.TrimSpace(os.Getenv("AGY_HUB_LAUNCH_MODE")); v != "" && strings.TrimSpace(ov.LaunchMode) == "" {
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
	if v := strings.TrimSpace(os.Getenv("AGY_HUB_PORT")); v != "" && ov.HubPort == 0 {
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 || p > 65535 {
			return asValidationErr(fmt.Errorf("AGY_HUB_PORT must be an integer between 1 and 65535: %q", v))
		}
		cfg.HubPort = p
	}
	if v := strings.TrimSpace(os.Getenv("AGY_HUB_PROXY_PORT")); v != "" && ov.ProxyPort == 0 {
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 || p > 65535 {
			return asValidationErr(fmt.Errorf("AGY_HUB_PROXY_PORT must be an integer between 1 and 65535: %q", v))
		}
		cfg.ProxyPort = p
	}
	if v := strings.TrimSpace(os.Getenv("AGY_HUB_PROXY_HOST")); v != "" && ov.ProxyHost == "" {
		cfg.ProxyHost = v
	}
	return nil
}

func applyCLIOverrides(cfg *Config, ov Overrides) error {
	if v := strings.TrimSpace(ov.LaunchMode); v != "" {
		cfg.LaunchMode = v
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
	if ov.HubPort < 0 || ov.HubPort > 65535 {
		return asValidationErr(fmt.Errorf("--hub-port must be an integer between 1 and 65535: %d", ov.HubPort))
	}
	if ov.HubPort > 0 {
		cfg.HubPort = ov.HubPort
	}
	if ov.ProxyPort < 0 || ov.ProxyPort > 65535 {
		return asValidationErr(fmt.Errorf("--proxy-port must be an integer between 1 and 65535: %d", ov.ProxyPort))
	}
	if ov.ProxyPort > 0 {
		cfg.ProxyPort = ov.ProxyPort
	}
	if ov.ProxyHost != "" {
		cfg.ProxyHost = ov.ProxyHost
	}
	if ov.NoProbe {
		cfg.NetworkProbe.Enabled = false
	}
	return nil
}

func normalizeConfig(cfg *Config) {
	cfg.LaunchMode = strings.ToLower(strings.TrimSpace(cfg.LaunchMode))
	cfg.PublicURL = strings.TrimSpace(cfg.PublicURL)
	cfg.AgyBin = strings.TrimSpace(cfg.AgyBin)
	cfg.HubHost = strings.TrimSpace(cfg.HubHost)
	cfg.ProxyHost = strings.TrimSpace(cfg.ProxyHost)
	cfg.Logging.Level = strings.ToLower(strings.TrimSpace(cfg.Logging.Level))
	cfg.Hub.Mode = strings.TrimSpace(cfg.Hub.Mode)
	cfg.Hub.PermissionMode = strings.ToLower(strings.TrimSpace(cfg.Hub.PermissionMode))
	cfg.Hub.ServerMode = strings.ToLower(strings.TrimSpace(cfg.Hub.ServerMode))
	cfg.Hub.Effort = strings.ToLower(strings.TrimSpace(cfg.Hub.Effort))
	cfg.NetworkProbe.Method = strings.ToUpper(strings.TrimSpace(cfg.NetworkProbe.Method))
	cfg.NetworkProbe.Proxy = strings.TrimSpace(cfg.NetworkProbe.Proxy)
	if strings.EqualFold(cfg.NetworkProbe.Proxy, "direct") {
		cfg.NetworkProbe.Proxy = "direct"
	}
	cfg.NetworkProbe.OnTimeout = strings.ToLower(strings.TrimSpace(cfg.NetworkProbe.OnTimeout))
	cfg.SSH.Host = strings.TrimSpace(cfg.SSH.Host)
	cfg.SSH.User = strings.TrimSpace(cfg.SSH.User)
	cfg.SSH.HostKey = strings.TrimSpace(cfg.SSH.HostKey)
	cfg.SSH.Ciphers = strings.TrimSpace(cfg.SSH.Ciphers)
	cfg.Push.Subject = strings.TrimSpace(cfg.Push.Subject)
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

	// Separate mutable runtime state/logs/caches (~/.cache/agy/hub) from the pure config
	// directory (~/.config/agy/hub) when using the standard default home. When the user
	// explicitly pins a custom --home / AGY_HUB_HOME (portable mode or isolated tests),
	// keep everything self-contained under that home directory while still giving it a
	// distinct profileID so OS autostart service names never collide with the default profile.
	stateBase := absHome
	defaultRootAbs, _ := filepath.Abs(defaultConfigRoot())
	isDefaultHome := defaultRootAbs != "" && samePath(absHome, defaultRootAbs)
	if isDefaultHome {
		if absState, err := filepath.Abs(DefaultStateDir()); err == nil && absState != "" {
			stateBase = absState
		} else {
			stateBase = DefaultStateDir()
		}
	}

	isDefaultCfgInHome := samePath(absCfg, defaultCfg)
	profileID := "default"
	if !isDefaultHome || !isDefaultCfgInHome {
		norm := absCfg
		if runtime.GOOS == "windows" {
			norm = strings.ToLower(norm)
		}
		sum := sha256.Sum256([]byte(norm))
		profileID = hex.EncodeToString(sum[:4])
	}

	profileRoot := stateBase
	if !isDefaultCfgInHome {
		profileRoot = filepath.Join(stateBase, "profiles", profileID)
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
	sshKeyExplicit := false
	if cfg.SSH.KeyPath != "" {
		sshKey = ExpandPath(cfg.SSH.KeyPath, cfgDir)
		sshKeyExplicit = true
	}
	sshPub := sshKey + ".pub"
	if strings.HasSuffix(strings.ToLower(sshKey), ".key") {
		sshPub = sshKey[:len(sshKey)-4] + ".pub"
	}
	// known_hosts is derived automatically from ssh.host_key, so place it under runDir
	// instead of polluting the config directory unless the user explicitly overrides it.
	sshKnownHosts := filepath.Join(runDir, "known_hosts")
	sshKnownHostsExplicit := false
	if cfg.SSH.KnownHostsPath != "" {
		sshKnownHosts = ExpandPath(cfg.SSH.KnownHostsPath, cfgDir)
		sshKnownHostsExplicit = true
	}

	svcName := "AgyHub"
	macLabel := "io.agy-hub.daemon"
	linuxSvc := "agy-hub.service"
	if profileID != "default" {
		svcName = "AgyHub-" + profileID
		macLabel = "io.agy-hub.daemon." + profileID
		linuxSvc = "agy-hub-" + profileID + ".service"
	}

	vapidKey := filepath.Join(cfgDir, "vapid.json")
	if !isDefaultCfgInHome {
		vapidKey = filepath.Join(runDir, "vapid.json")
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
		SummaryDBFile:         summaryDB,
		ConversationsDir:      convsDir,
		PrivacyGuardFile:      privacyGuardFile,
		VAPIDKeyFile:          vapidKey,
		PushSubsFile:          filepath.Join(runDir, "push_subscriptions.json"),
		SSHKeyPath:            sshKey,
		SSHKeyExplicit:        sshKeyExplicit,
		SSHPubPath:            sshPub,
		SSHKnownHostsPath:     sshKnownHosts,
		SSHKnownHostsExplicit: sshKnownHostsExplicit,
		ServiceName:           svcName,
		MacOSLabel:            macLabel,
		LinuxServiceName:      linuxSvc,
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

func checkRawControlChars(c *Config) error {
	return errors.Join(checkRawControlCharsAll(c)...)
}

func checkRawControlCharsAll(c *Config) []error {
	var errs []error
	for _, item := range []struct {
		name string
		val  string
	}{
		{"launch_mode", c.LaunchMode},
		{"public_url", c.PublicURL},
		{"agy_bin", c.AgyBin},
		{"hub_host", c.HubHost},
		{"proxy_host", c.ProxyHost},
		{"logging.level", c.Logging.Level},
		{"hub.mode", c.Hub.Mode},
		{"hub.permission_mode", c.Hub.PermissionMode},
		{"hub.server_mode", c.Hub.ServerMode},
		{"hub.model", c.Hub.Model},
		{"hub.effort", c.Hub.Effort},
		{"hub.cwd", c.Hub.Cwd},
		{"network_probe.url", c.NetworkProbe.URL},
		{"network_probe.method", c.NetworkProbe.Method},
		{"network_probe.proxy", c.NetworkProbe.Proxy},
		{"network_probe.on_timeout", c.NetworkProbe.OnTimeout},
		{"sync.db_path", c.Sync.DBPath},
		{"sync.conversations_dir", c.Sync.ConversationsDir},
		{"paths.run_dir", c.Paths.RunDir},
		{"paths.cache_dir", c.Paths.CacheDir},
		{"paths.log_file", c.Paths.LogFile},
		{"paths.err_log_file", c.Paths.ErrLogFile},
		{"paths.takeover_events_dir", c.Paths.TakeoverEventsDir},
		{"paths.presence_dir", c.Paths.PresenceDir},
		{"paths.projects_dir", c.Paths.ProjectsDir},
		{"paths.privacy_guard_file", c.Paths.PrivacyGuardFile},
		{"ssh.host", c.SSH.Host},
		{"ssh.user", c.SSH.User},
		{"ssh.host_key", c.SSH.HostKey},
		{"ssh.ciphers", c.SSH.Ciphers},
		{"ssh.key_path", c.SSH.KeyPath},
		{"ssh.known_hosts_path", c.SSH.KnownHostsPath},
		{"push.subject", c.Push.Subject},
	} {
		if hasBadCtrl(item.val) {
			safeVal := RedactSecrets(item.val)
			if item.name == "ssh.host" || item.name == "ssh.user" {
				safeVal = redactSSHEndpointField(item.val)
			} else if item.name == "network_probe.proxy" {
				safeVal = RedactProxyURL(item.val)
			}
			errs = append(errs, fmt.Errorf("%s contains control characters: %q", item.name, safeVal))
		}
	}
	for _, qitem := range []struct {
		name string
		val  string
	}{
		{"ssh.key_path", c.SSH.KeyPath},
		{"ssh.known_hosts_path", c.SSH.KnownHostsPath},
		{"push.subject", c.Push.Subject},
	} {
		if strings.ContainsRune(qitem.val, '"') {
			errs = append(errs, fmt.Errorf("%s contains unsafe double-quote character: %q", qitem.name, RedactSecrets(qitem.val)))
		}
	}
	for i, d := range c.Hub.AddDirs {
		if hasBadCtrl(d) {
			errs = append(errs, fmt.Errorf("hub.add_dirs[%d] contains control characters: %q", i, RedactSecrets(d)))
		}
	}
	if strings.ContainsRune(c.Hub.Settings, 0) {
		errs = append(errs, errors.New("hub.settings contains NUL byte"))
	}
	return errs
}

// Validate checks every config section strictly.
func (c *Config) Validate(paths *ResolvedPaths) error {
	errs := c.ValidateAll(paths)
	if len(errs) == 0 {
		return nil
	}
	if len(errs) == 1 {
		return asValidationErr(errs[0])
	}
	return asValidationErr(errors.Join(errs...))
}

// ValidateAll checks every config section strictly and returns all collected validation errors.
func (c *Config) ValidateAll(paths *ResolvedPaths) []error {
	return c.validateAll(paths, true)
}

func (c *Config) validateAll(paths *ResolvedPaths, checkRaw bool) []error {
	var errs []error
	if checkRaw {
		errs = append(errs, checkRawControlCharsAll(c)...)
	}
	if !ValidLaunchModes[c.LaunchMode] {
		errs = append(errs, fmt.Errorf("invalid launch_mode %q (allowed: local, tunnel, direct)", c.LaunchMode))
	}
	if err := validateBindHost(c.HubHost, "hub_host", false); err != nil {
		errs = append(errs, err)
	}
	if err := validateBindHost(c.ProxyHost, "proxy_host", true); err != nil {
		errs = append(errs, err)
	}
	if c.PublicURL != "" {
		u, err := url.Parse(c.PublicURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			errs = append(errs, fmt.Errorf("public_url must be a valid http/https URL: %q", RedactSecrets(c.PublicURL)))
		}
	} else if c.TunnelEnabled() {
		errs = append(errs, errors.New("public_url is required when tunnel mode is enabled"))
	}
	if c.HubPort < 1 || c.HubPort > 65535 {
		errs = append(errs, fmt.Errorf("hub_port out of range (1-65535): %d", c.HubPort))
	}
	if c.ProxyPort < 1 || c.ProxyPort > 65535 {
		errs = append(errs, fmt.Errorf("proxy_port out of range (1-65535): %d", c.ProxyPort))
	}
	if c.ProxyEnabled() && c.HubPort == c.ProxyPort && hostsCollide(c.HubHost, c.ProxyHost) {
		errs = append(errs, fmt.Errorf("hub_port and proxy_port collide on %s:%d vs %s:%d", c.HubHost, c.HubPort, c.ProxyHost, c.ProxyPort))
	}
	if !ValidLogLevels[c.Logging.Level] {
		errs = append(errs, fmt.Errorf("invalid logging.level %q (allowed: debug, info, warn, error)", c.Logging.Level))
	}
	if c.Logging.MaxSizeMB <= 0 {
		errs = append(errs, fmt.Errorf("logging.max_size_mb must be > 0: %d", c.Logging.MaxSizeMB))
	}
	if c.Logging.MaxBackups < 0 {
		errs = append(errs, fmt.Errorf("logging.max_backups must be >= 0: %d", c.Logging.MaxBackups))
	}
	errs = append(errs, c.validateHub(paths)...)
	errs = append(errs, validateProbeConfigAll(c.NetworkProbe, false)...)
	errs = append(errs, c.validateSync()...)
	errs = append(errs, c.validatePush()...)
	errs = append(errs, c.validateSSH(paths)...)
	for i, e := range errs {
		errs[i] = asValidationErr(e)
	}
	return errs
}

func (c *Config) validateHub(paths *ResolvedPaths) []error {
	var errs []error
	h := &c.Hub
	if !ValidHubModes[h.Mode] {
		errs = append(errs, fmt.Errorf("invalid hub.mode %q", h.Mode))
	}
	if !ValidPermissionModes[h.PermissionMode] {
		errs = append(errs, fmt.Errorf("invalid hub.permission_mode %q", h.PermissionMode))
	}
	if !ValidServerModes[h.ServerMode] {
		errs = append(errs, fmt.Errorf("invalid hub.server_mode %q", h.ServerMode))
	}
	if !ValidEfforts[h.Effort] {
		errs = append(errs, fmt.Errorf("invalid hub.effort %q", h.Effort))
	}
	if h.Cwd != "" {
		base := ""
		if paths != nil {
			base = paths.ConfigDir
		}
		dir := ExpandPath(h.Cwd, base)
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			errs = append(errs, fmt.Errorf("hub.cwd directory does not exist: %s", dir))
		}
	}
	for _, a := range h.ExtraArgs {
		low := strings.ToLower(strings.TrimSpace(a))
		if low == "--hub-port" || low == "-hub-port" || strings.HasPrefix(low, "--hub-port=") || strings.HasPrefix(low, "-hub-port=") {
			errs = append(errs, errors.New("hub.extra_args must not override --hub-port; set top-level hub_port instead"))
			continue
		}
		if hasBadCtrl(a) {
			errs = append(errs, fmt.Errorf("hub.extra_args contains control characters: %q", RedactSecrets(a)))
		}
	}
	for k, vp := range h.Env {
		if strings.TrimSpace(k) == "" || strings.Contains(k, "=") || hasWhitespaceOrCtrl(k) {
			errs = append(errs, fmt.Errorf("invalid hub.env key %q", k))
		}
		if vp != nil && strings.ContainsRune(*vp, 0) {
			errs = append(errs, fmt.Errorf("hub.env[%q] contains NUL byte", k))
		}
	}
	return errs
}

// ValidateProbeConfig strictly validates NetworkProbeConfig.
// When checkURLWhenDisabled is true, URL validity is enforced even if Enabled is false.
func ValidateProbeConfig(p NetworkProbeConfig, checkURLWhenDisabled bool) error {
	errs := validateProbeConfigAll(p, checkURLWhenDisabled)
	if len(errs) == 0 {
		return nil
	}
	if len(errs) == 1 {
		return asValidationErr(errs[0])
	}
	return asValidationErr(errors.Join(errs...))
}

func validateProbeConfigAll(p NetworkProbeConfig, checkURLWhenDisabled bool) []error {
	var errs []error
	if hasBadCtrl(p.URL) {
		errs = append(errs, fmt.Errorf("network_probe.url contains control characters: %q", RedactSecrets(p.URL)))
	}
	if p.Enabled || checkURLWhenDisabled || p.URL != "" {
		u, err := url.Parse(p.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			if p.Enabled || checkURLWhenDisabled {
				errs = append(errs, fmt.Errorf("network_probe.url must be a valid http/https URL: %q", RedactSecrets(p.URL)))
			}
		}
	}
	if !ValidProbeMethods[p.Method] {
		errs = append(errs, fmt.Errorf("invalid network_probe.method %q (allowed: HEAD, GET)", p.Method))
	}
	if err := validateProbeProxy(p.Proxy); err != nil {
		errs = append(errs, err)
	}
	if math.IsNaN(p.TimeoutSecs) || math.IsInf(p.TimeoutSecs, 0) || p.TimeoutSecs <= 0 {
		errs = append(errs, errors.New("network_probe.timeout_secs must be > 0"))
	}
	if p.ConsecutiveSuccesses < 1 {
		errs = append(errs, errors.New("network_probe.consecutive_successes must be >= 1"))
	}
	if math.IsNaN(p.SuccessIntervalSecs) || math.IsInf(p.SuccessIntervalSecs, 0) || p.SuccessIntervalSecs < 0 {
		errs = append(errs, errors.New("network_probe.success_interval_secs must be >= 0"))
	}
	if math.IsNaN(p.FailIntervalSecs) || math.IsInf(p.FailIntervalSecs, 0) || p.FailIntervalSecs < 0 {
		errs = append(errs, errors.New("network_probe.fail_interval_secs must be >= 0"))
	}
	if math.IsNaN(p.MaxWaitSecs) || math.IsInf(p.MaxWaitSecs, 0) || p.MaxWaitSecs < 0 {
		errs = append(errs, errors.New("network_probe.max_wait_secs must be >= 0"))
	}
	if !ValidProbeOnTimeout[p.OnTimeout] {
		errs = append(errs, fmt.Errorf("invalid network_probe.on_timeout %q (allowed: proceed, abort)", p.OnTimeout))
	}
	return errs
}

func (c *Config) validateSync() []error {
	var errs []error
	if math.IsNaN(c.Sync.IntervalSecs) || math.IsInf(c.Sync.IntervalSecs, 0) || c.Sync.IntervalSecs < 0 {
		errs = append(errs, errors.New("sync.interval_secs must be >= 0"))
	}
	if c.Sync.LookbackDays < 0 {
		errs = append(errs, errors.New("sync.lookback_days must be >= 0"))
	}
	return errs
}

func (c *Config) validatePush() []error {
	var errs []error
	if math.IsNaN(c.Push.MinDurationSecs) || math.IsInf(c.Push.MinDurationSecs, 0) || c.Push.MinDurationSecs < 0 {
		errs = append(errs, errors.New("push.min_duration_secs must be >= 0"))
	}
	if math.IsNaN(c.Push.CooldownSecs) || math.IsInf(c.Push.CooldownSecs, 0) || c.Push.CooldownSecs < 0 {
		errs = append(errs, errors.New("push.cooldown_secs must be >= 0"))
	}
	if sub := strings.TrimSpace(c.Push.Subject); sub != "" {
		if err := ValidateVAPIDSubject(sub); err != nil {
			errs = append(errs, fmt.Errorf("push.subject: %w", err))
		}
	}
	return errs
}

// ValidateVAPIDSubject checks RFC 8292 VAPID subject validity (strict APNs compatibility: rejects .local/localhost).
func ValidateVAPIDSubject(sub string) error {
	s := strings.TrimSpace(sub)
	if hasWhitespaceOrCtrl(s) {
		return errors.New("must not contain whitespace or control characters")
	}
	low := strings.ToLower(s)
	switch {
	case strings.HasPrefix(low, "mailto:"):
		addr := s[len("mailto:"):]
		at := strings.IndexByte(addr, '@')
		if at <= 0 || at >= len(addr)-1 || strings.Contains(addr[at+1:], "@") {
			return errors.New("mailto: subject must contain a valid email address")
		}
		dom := strings.ToLower(strings.TrimSuffix(addr[at+1:], "."))
		if !strings.Contains(dom, ".") || dom == "localhost" || strings.HasSuffix(dom, ".localhost") || strings.HasSuffix(dom, ".local") || strings.HasSuffix(dom, ".internal") {
			return errors.New("mailto: domain must be a public non-local domain (APNs rejects .local/localhost)")
		}
		return nil
	case strings.HasPrefix(low, "https://"):
		u, err := url.Parse(s)
		if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil {
			return errors.New("https:// subject must be a valid HTTPS URL")
		}
		h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if !strings.Contains(h, ".") || h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") {
			return errors.New("https:// host must be a public non-local domain (APNs rejects .local/localhost)")
		}
		return nil
	default:
		return errors.New("must start with mailto: or https://")
	}
}

func (c *Config) validateSSH(paths *ResolvedPaths) []error {
	var errs []error
	s := &c.SSH
	if s.Port < 1 || s.Port > 65535 {
		errs = append(errs, fmt.Errorf("ssh.port out of range (1-65535): %d", s.Port))
	}
	if s.RemotePort < 1 || s.RemotePort > 65535 {
		errs = append(errs, fmt.Errorf("ssh.remote_port out of range (1-65535): %d", s.RemotePort))
	}
	if s.KeepaliveInterval < 1 || s.KeepaliveCountMax < 1 {
		errs = append(errs, errors.New("ssh.keepalive_interval and ssh.keepalive_count_max must be >= 1"))
	}
	if s.ConnectTimeout < 1 {
		errs = append(errs, errors.New("ssh.connect_timeout must be >= 1"))
	}
	if c.TunnelEnabled() {
		if s.Host == "" || s.User == "" {
			errs = append(errs, errors.New("ssh.host and ssh.user are required when tunnel mode is enabled"))
		}
		if s.HostKey == "" {
			errs = append(errs, errors.New("ssh.host_key is required when tunnel mode is enabled (for strict host key verification)"))
		}
	}
	for _, item := range []struct {
		name string
		val  string
	}{
		{"ssh.host", s.Host},
		{"ssh.user", s.User},
	} {
		if item.val == "" {
			continue
		}
		if strings.HasPrefix(item.val, "-") || strings.ContainsAny(item.val, "@\"'/\\%,*?!") || hasWhitespaceOrCtrl(item.val) {
			errs = append(errs, fmt.Errorf("%s contains forbidden characters or starts with '-': %q", item.name, redactSSHEndpointField(item.val)))
		}
	}
	if paths != nil {
		for _, item := range []struct {
			name string
			pval string
		}{
			{"ssh.key_path", paths.SSHKeyPath},
			{"ssh.known_hosts_path", paths.SSHKnownHostsPath},
		} {
			if strings.ContainsAny(item.pval, "\r\n\x00\"") || strings.HasPrefix(strings.TrimSpace(item.pval), "-") {
				errs = append(errs, fmt.Errorf("%s contains unsafe characters: %q", item.name, RedactSecrets(item.pval)))
			}
		}
	}
	if s.KnownHostsPath != "" {
		norm := strings.TrimLeft(strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s.KnownHostsPath), "\\", "/")), "./")
		if norm == "none" || norm == "dev/null" || norm == "nul" || norm == "nul:" || norm == "?/nul" {
			errs = append(errs, fmt.Errorf("ssh.known_hosts_path cannot disable verification: %q", s.KnownHostsPath))
		}
	}
	if s.HostKey != "" {
		if strings.ContainsAny(s.HostKey, "\r\n\x00\x7f\x1b") {
			errs = append(errs, errors.New("ssh.host_key must be a single line without control characters"))
		} else {
			parts := strings.Fields(s.HostKey)
			if len(parts) < 2 || !sshKeyTypeRe.MatchString(parts[0]) || !sshKeyB64Re.MatchString(parts[1]) {
				errs = append(errs, fmt.Errorf("invalid ssh.host_key format: %q", s.HostKey))
			} else if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s.HostKey)); err != nil {
				errs = append(errs, fmt.Errorf("invalid ssh.host_key public key: %w", err))
			}
		}
	}
	if s.Ciphers != "" {
		if strings.HasPrefix(s.Ciphers, "-") || strings.ContainsAny(s.Ciphers, "\"'") || hasWhitespaceOrCtrl(s.Ciphers) {
			errs = append(errs, fmt.Errorf("ssh.ciphers contains invalid characters: %q", s.Ciphers))
		}
	}
	return errs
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

// RedactEnvMap returns a redacted copy of an environment variable override map.
// Nil pointer values are preserved as JSON null markers.
func RedactEnvMap(m map[string]*string) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, vp := range m {
		if vp == nil {
			out[k] = nil
			continue
		}
		if IsSensitiveEnvKey(k) {
			if *vp != "" {
				out[k] = "[REDACTED]"
			} else {
				out[k] = ""
			}
		} else {
			out[k] = RedactSecrets(*vp)
		}
	}
	return out
}

// RedactProxyURL structurally strips credentials from proxy URLs while preserving "direct" or empty values.
func RedactProxyURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "direct") {
		return trimmed
	}
	if u, err := url.Parse(trimmed); err == nil && u.Scheme != "" && u.Host != "" {
		if u.User != nil {
			u.User = url.User("[REDACTED]")
			return strings.Replace(u.String(), "%5BREDACTED%5D", "[REDACTED]", 1)
		}
		if !strings.Contains(trimmed, "@") {
			return RedactSecrets(trimmed)
		}
	}
	if strings.Contains(trimmed, "@") {
		return "[REDACTED]"
	}
	return RedactSecrets(trimmed)
}

func validateProbeProxy(raw string) error {
	if hasBadCtrl(raw) {
		return fmt.Errorf("network_probe.proxy contains control characters: %q", RedactProxyURL(raw))
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "direct") {
		return nil
	}
	if hasWhitespaceOrCtrl(trimmed) {
		return fmt.Errorf("network_probe.proxy contains whitespace or control characters: %q", RedactProxyURL(trimmed))
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("network_probe.proxy must be \"direct\" or a valid proxy URL: %q", RedactProxyURL(trimmed))
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks", "socks4", "socks4a", "socks5", "socks5h":
	default:
		return fmt.Errorf("network_probe.proxy has unsupported scheme %q (allowed: direct, http, https, socks, socks4, socks4a, socks5, socks5h)", u.Scheme)
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return fmt.Errorf("network_probe.proxy missing host: %q", RedactProxyURL(trimmed))
	}
	if p := u.Port(); p != "" {
		pn, perr := strconv.Atoi(p)
		if perr != nil || pn < 1 || pn > 65535 {
			return fmt.Errorf("network_probe.proxy port out of range (1-65535): %q", RedactProxyURL(trimmed))
		}
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("network_probe.proxy must not include path, query, or fragment: %q", RedactProxyURL(trimmed))
	}
	return nil
}

func redactSSHEndpointField(v string) string {
	safe := RedactSecrets(v)
	if strings.Contains(safe, "@") {
		// Avoid echoing raw credentials when user mistakenly enters user:pass@host into ssh.host/ssh.user.
		return "[REDACTED]"
	}
	return safe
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
	if cp.NetworkProbe.Proxy != "" {
		cp.NetworkProbe.Proxy = RedactProxyURL(cp.NetworkProbe.Proxy)
	}
	if cp.SSH.Host != "" {
		cp.SSH.Host = redactSSHEndpointField(cp.SSH.Host)
	}
	if cp.SSH.User != "" {
		cp.SSH.User = redactSSHEndpointField(cp.SSH.User)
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
	if cp.Push.Subject != "" {
		cp.Push.Subject = RedactSecrets(cp.Push.Subject)
	}
	return &cp
}

func writeJSONAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return fsguard.AtomicWriteFile(path, data, 0o600)
}

// Save atomically writes config JSON to path with restricted permissions.
func (c *Config) Save(path string) error {
	return writeJSONAtomic(path, c)
}

type starterSSHConfig struct {
	Host              string `json:"host,omitempty"`
	Port              int    `json:"port"`
	User              string `json:"user,omitempty"`
	KeyPath           string `json:"key_path,omitempty"`
	KnownHostsPath    string `json:"known_hosts_path,omitempty"`
	HostKey           string `json:"host_key,omitempty"`
	RemotePort        int    `json:"remote_port,omitempty"`
	KeepaliveInterval int    `json:"keepalive_interval"`
	KeepaliveCountMax int    `json:"keepalive_count_max"`
	ConnectTimeout    int    `json:"connect_timeout"`
	Ciphers           string `json:"ciphers,omitempty"`
}

type starterConfig struct {
	LaunchMode   string             `json:"launch_mode"`
	PublicURL    string             `json:"public_url,omitempty"`
	AgyBin       string             `json:"agy_bin,omitempty"`
	HubHost      string             `json:"hub_host"`
	HubPort      int                `json:"hub_port"`
	ProxyHost    string             `json:"proxy_host"`
	ProxyPort    int                `json:"proxy_port"`
	Paths        PathsConfig        `json:"paths,omitzero"`
	Logging      LoggingConfig      `json:"logging"`
	Hub          HubConfig          `json:"hub"`
	NetworkProbe NetworkProbeConfig `json:"network_probe"`
	Sync         SyncConfig         `json:"sync"`
	SSH          starterSSHConfig   `json:"ssh"`
}

// SaveStarter atomically writes a clean, well-structured default config.json:
// omits empty placeholder fields (such as empty paths.* and blank optional strings)
// and omits ssh.enabled so switching launch_mode to "tunnel" automatically enables SSH.
func SaveStarter(path string) error {
	cfg := Default()
	starter := starterConfig{
		LaunchMode:   cfg.LaunchMode,
		PublicURL:    cfg.PublicURL,
		AgyBin:       cfg.AgyBin,
		HubHost:      cfg.HubHost,
		HubPort:      cfg.HubPort,
		ProxyHost:    cfg.ProxyHost,
		ProxyPort:    cfg.ProxyPort,
		Paths:        cfg.Paths,
		Logging:      cfg.Logging,
		Hub:          cfg.Hub,
		NetworkProbe: cfg.NetworkProbe,
		Sync:         cfg.Sync,
		SSH: starterSSHConfig{
			Host:              cfg.SSH.Host,
			Port:              cfg.SSH.Port,
			User:              cfg.SSH.User,
			KeyPath:           "tunnel.key",
			KnownHostsPath:    cfg.SSH.KnownHostsPath,
			HostKey:           cfg.SSH.HostKey,
			RemotePort:        cfg.SSH.RemotePort,
			KeepaliveInterval: cfg.SSH.KeepaliveInterval,
			KeepaliveCountMax: cfg.SSH.KeepaliveCountMax,
			ConnectTimeout:    cfg.SSH.ConnectTimeout,
			Ciphers:           cfg.SSH.Ciphers,
		},
	}
	return writeJSONAtomic(path, starter)
}

// EnsureFile ensures a config file exists at path (writes a clean starter config if absent)
// and validates the resulting configuration.
func EnsureFile(path string) (*Config, bool, error) {
	if _, err := os.Stat(path); err == nil {
		cfg, _, err := Load(Overrides{ConfigFile: path}, true)
		return cfg, false, err
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, false, asValidationErr(err)
	}
	if err := SaveStarter(path); err != nil {
		return nil, false, err
	}
	cfg, _, err := Load(Overrides{ConfigFile: path}, true)
	return cfg, true, err
}
