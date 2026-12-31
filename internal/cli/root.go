package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/keys"
	"github.com/hughcube/agy-hub/internal/probe"
	"github.com/hughcube/agy-hub/internal/procutil"
	"github.com/hughcube/agy-hub/internal/ptyproc"
	"github.com/hughcube/agy-hub/internal/service"
	"github.com/hughcube/agy-hub/internal/updater"
)

func init() {
	// Disable Cobra's Windows Explorer mousetrap so non-interactive autostart
	// entries launched by explorer.exe (e.g. HKCU\...\Run) never block with a
	// console prompt and exit code 1.
	cobra.MousetrapHelpText = ""
}

// ExitCodeError carries an explicit process exit code (e.g. 2 for config errors, 130 for Ctrl+C).
type ExitCodeError struct {
	Code    int
	Message string
}

func (e *ExitCodeError) Error() string {
	return e.Message
}

// BuildInfo is populated at build time via -ldflags.
type BuildInfo struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Date    string `json:"date"`
}

func isExplicitConfig(ov config.Overrides) bool {
	if strings.TrimSpace(ov.ConfigFile) != "" {
		return true
	}
	if strings.TrimSpace(ov.HomeDir) != "" {
		return false
	}
	return strings.TrimSpace(os.Getenv("AGY_HUB_CONFIG")) != ""
}

func NewRootCmd(bi BuildInfo) *cobra.Command {
	var ov config.Overrides
	var debugFlag bool

	loadCfgEx := func(validate, allowMissingExplicit bool) (*config.Config, *config.ResolvedPaths, error) {
		curOv := ov
		if debugFlag && curOv.LogLevel == "" {
			curOv.LogLevel = "debug"
		}
		explicit := !allowMissingExplicit && isExplicitConfig(curOv)
		return config.LoadStrict(curOv.ConfigFile, explicit, curOv, validate)
	}
	loadCfg := func(validate bool) (*config.Config, *config.ResolvedPaths, error) {
		return loadCfgEx(validate, false)
	}

	loadCfgOrFallback := func() (*config.Config, *config.ResolvedPaths, string) {
		cfg, paths, cfgErr := loadCfgEx(false, true)
		if cfgErr == nil {
			return cfg, paths, ""
		}
		// Degrade gracefully when config.json is malformed so stop/status/log/unregister still work.
		fallbackCfg := config.Default()
		homeDir := config.DefaultHomeDir()
		if v := strings.TrimSpace(os.Getenv("AGY_HUB_HOME")); v != "" {
			homeDir = config.ExpandPath(v, "")
		}
		if ov.HomeDir != "" {
			homeDir = config.ExpandPath(ov.HomeDir, "")
		}
		cfgFile := filepath.Join(homeDir, "config.json")
		if ov.HomeDir == "" {
			if v := strings.TrimSpace(os.Getenv("AGY_HUB_CONFIG")); v != "" {
				cfgFile = config.ExpandPath(v, "")
			}
		}
		if ov.ConfigFile != "" {
			cfgFile = config.ExpandPath(ov.ConfigFile, "")
		}
		if v := strings.TrimSpace(os.Getenv("AGY_HUB_RUN_DIR")); v != "" {
			fallbackCfg.Paths.RunDir = config.ExpandPath(v, "")
		}
		if v := strings.TrimSpace(os.Getenv("AGY_HUB_CACHE_DIR")); v != "" {
			fallbackCfg.Paths.CacheDir = config.ExpandPath(v, "")
		}
		if v := strings.TrimSpace(os.Getenv("AGY_HUB_LOG_FILE")); v != "" {
			fallbackCfg.Paths.LogFile = config.ExpandPath(v, "")
		}
		if ov.RunDir != "" {
			fallbackCfg.Paths.RunDir = config.ExpandPath(ov.RunDir, "")
		}
		if ov.CacheDir != "" {
			fallbackCfg.Paths.CacheDir = config.ExpandPath(ov.CacheDir, "")
		}
		if ov.LogFile != "" {
			fallbackCfg.Paths.LogFile = config.ExpandPath(ov.LogFile, "")
		}
		return fallbackCfg, config.ResolvePaths(fallbackCfg, homeDir, cfgFile, ov), cfgErr.Error()
	}

	buildRunArgs := func(paths *config.ResolvedPaths, launchMode string, noProbe bool, hubPort, proxyPort int, proxyHost string) []string {
		return buildDaemonRunArgs(ov, debugFlag, paths, launchMode, noProbe, hubPort, proxyPort, proxyHost)
	}

	root := &cobra.Command{
		Use:           "agy-hub",
		Short:         "Zero-leak transparent reverse proxy, session syncer & SSH tunnel daemon for Antigravity Hub",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			switch cmd.Name() {
			case "start", "run", "restart", "upgrade":
				// Best-effort cleanup of any leftover .old executable from a prior Windows self-upgrade.
				updater.CleanupOldBinary()
			}
		},
	}

	pf := root.PersistentFlags()
	pf.StringVarP(&ov.ConfigFile, "config", "c", "", "Path to config.json (default: ~/.config/agy/hub/config.json, env: AGY_HUB_CONFIG)")
	pf.StringVar(&ov.HomeDir, "home", "", "Base home directory for config/logs/run/cache (default: ~/.config/agy/hub, env: AGY_HUB_HOME)")
	pf.StringVar(&ov.LogFile, "log-file", "", "Override log file path (env: AGY_HUB_LOG_FILE)")
	pf.StringVar(&ov.LogLevel, "log-level", "", "Override log level: debug|info|warn|error (env: AGY_HUB_LOG_LEVEL)")
	pf.StringVar(&ov.RunDir, "run-dir", "", "Override runtime PID/lock/state directory (env: AGY_HUB_RUN_DIR)")
	pf.StringVar(&ov.CacheDir, "cache-dir", "", "Override asset cache directory (env: AGY_HUB_CACHE_DIR)")
	pf.StringVar(&ov.AgyBin, "agy-bin", "", "Override path to agy executable (env: AGY_HUB_BIN)")
	pf.BoolVar(&debugFlag, "debug", false, "Enable debug logging")

	// ---- init ----
	var initForce bool
	cmdInit := &cobra.Command{
		Use:   "init",
		Short: "Initialize config.json, dedicated ED25519 tunnel keypair, and known_hosts",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, paths, err := loadCfgEx(false, true)
			if err != nil {
				return err
			}
			_, created, err := config.EnsureFile(paths.ConfigFile)
			if err != nil {
				return err
			}
			if created {
				fmt.Printf("Created starter config: %s\n", paths.ConfigFile)
			} else {
				fmt.Printf("Using existing config:  %s\n", paths.ConfigFile)
			}
			pub, generated, err := keys.InitKeys(cfg, paths, initForce)
			if err != nil {
				return err
			}
			if generated {
				fmt.Printf("Generated ED25519 key:  %s\n", paths.SSHKeyPath)
			} else {
				fmt.Printf("Reused ED25519 key:     %s\n", paths.SSHKeyPath)
			}
			fmt.Printf("Runtime/cache dir:      %s\n", filepath.Dir(paths.RunDir))
			fmt.Printf("Public key (%s):\n%s\n", paths.SSHPubPath, pub)
			return nil
		},
	}
	cmdInit.Flags().BoolVar(&initForce, "force", false, "Overwrite existing ED25519 keypair")

	// ---- pubkey ----
	cmdPubkey := &cobra.Command{
		Use:   "pubkey",
		Short: "Print the dedicated SSH tunnel ED25519 public key",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, paths, err := loadCfg(false)
			if err != nil {
				return err
			}
			pub, err := keys.ReadPublicKey(paths)
			if err != nil {
				return err
			}
			fmt.Println(pub)
			return nil
		},
	}

	// ---- config ----
	var showSecrets bool
	var cfgMode string
	cmdConfig := &cobra.Command{
		Use:   "config",
		Short: "Display effective configuration and resolved paths",
		RunE: func(cmd *cobra.Command, args []string) error {
			ov.LaunchMode = cfgMode
			cfg, paths, err := loadCfg(false)
			if err != nil {
				return err
			}
			shown := cfg
			if !showSecrets {
				shown = cfg.RedactedClone()
			}
			out := map[string]any{
				"config":         shown,
				"resolved_paths": paths,
			}
			b, _ := json.MarshalIndent(out, "", "  ")
			fmt.Println(string(b))
			return nil
		},
	}
	cmdConfig.Flags().BoolVar(&showSecrets, "show-secrets", false, "Show unredacted sensitive fields")
	cmdConfig.Flags().StringVar(&cfgMode, "launch-mode", "", "Override launch_mode: local|tunnel|direct")

	// ---- validate ----
	var valMode string
	cmdValidate := &cobra.Command{
		Use:   "validate",
		Short: "Validate configuration file, executables, SSH key, and resolved paths",
		RunE: func(cmd *cobra.Command, args []string) error {
			curOv := ov
			curOv.LaunchMode = valMode
			if debugFlag && curOv.LogLevel == "" {
				curOv.LogLevel = "debug"
			}
			explicit := isExplicitConfig(curOv)
			cfg, paths, errs := config.LoadForValidate(curOv.ConfigFile, explicit, curOv)
			hasCfgErr := len(errs) > 0
			var exe string
			if cfg != nil && paths != nil {
				var exeErr error
				exe, exeErr = ptyproc.ResolveAgyExecutable(cfg.AgyBin, paths.ConfigDir)
				if exeErr != nil {
					errs = append(errs, exeErr)
				}
				if cfg.TunnelEnabled() {
					if kErr := keys.CheckPrivateKeySafe(paths.SSHKeyPath); kErr != nil {
						errs = append(errs, fmt.Errorf("SSH private key check failed (%s): %w (run `agy-hub init` first)", paths.SSHKeyPath, kErr))
					}
				}
			}
			if len(errs) > 0 {
				var msgs []string
				for _, e := range errs {
					msgs = append(msgs, config.RedactSecrets(e.Error()))
				}
				combined := errors.New(strings.Join(msgs, "; "))
				if hasCfgErr {
					return &config.ValidationError{Err: combined}
				}
				return combined
			}

			cliArgs := cfg.Hub.BuildCLIArgs(exe, cfg.HubPort, paths.ConfigDir)
			envDiff := config.RedactEnvMap(cfg.Hub.Env)
			envDiffBytes, _ := json.Marshal(envDiff)

			if st, err := os.Stat(paths.ConfigFile); err == nil && !st.IsDir() {
				fmt.Printf("Config valid:  %s\n", paths.ConfigFile)
			} else {
				fmt.Printf("Config valid:  %s (using defaults; file not created yet)\n", paths.ConfigFile)
			}
			fmt.Printf("Profile:       %s (mode=%s, proxy=%v, tunnel=%v, log=%s)\n", paths.ProfileID, cfg.LaunchMode, cfg.ProxyEnabled(), cfg.TunnelEnabled(), paths.LogFile)
			fmt.Printf("Hub Command:   %s\n", strings.Join(config.RedactCLIArgs(cliArgs), " "))
			fmt.Printf("Hub Env Diff:  %s\n", string(envDiffBytes))
			probeProxyStr := ""
			if cfg.NetworkProbe.Proxy != "" {
				probeProxyStr = ", proxy=" + config.RedactProxyURL(cfg.NetworkProbe.Proxy)
			}
			fmt.Printf("Net Probe:     enabled=%v, url=%s, method=%s, required=%d, timeout=%.1fs%s\n",
				cfg.NetworkProbe.Enabled,
				config.RedactSecrets(cfg.NetworkProbe.URL),
				cfg.NetworkProbe.Method,
				cfg.NetworkProbe.ConsecutiveSuccesses,
				cfg.NetworkProbe.TimeoutSecs,
				probeProxyStr,
			)
			if cfg.TunnelEnabled() {
				keyOrigin := "default"
				if paths.SSHKeyExplicit {
					keyOrigin = "explicit"
				}
				khOrigin := "auto"
				if paths.SSHKnownHostsExplicit {
					khOrigin = "explicit"
				}
				fmt.Printf("SSH:           gossh -> %s@%s:%d (R %d->%d)\n",
					cfg.SSH.User, cfg.SSH.Host, cfg.SSH.Port, cfg.SSH.RemotePort, cfg.ProxyPort)
				fmt.Printf("SSH Key:       %s (%s)\n", paths.SSHKeyPath, keyOrigin)
				fmt.Printf("Known Hosts:   %s (%s)\n", paths.SSHKnownHostsPath, khOrigin)
			}
			return nil
		},
	}
	cmdValidate.Flags().StringVar(&valMode, "launch-mode", "", "Override launch_mode: local|tunnel|direct")

	// ---- probe ----
	var probeOnce bool
	cmdProbe := &cobra.Command{
		Use:   "probe",
		Short: "Run network stability pre-flight probe",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, _, err := loadCfg(false)
			if err != nil {
				return err
			}
			if err := config.ValidateProbeConfig(cfg.NetworkProbe, true); err != nil {
				return err
			}
			probeCfg := cfg.NetworkProbe
			probeCfg.Enabled = true
			envMap := config.EnvSliceToMap(cfg.Hub.BuildEnv(nil))

			ctx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stopSig()

			if probeOnce {
				probeEnv := probe.WithProbeProxyEnv(envMap, probeCfg.Proxy)
				ok, code, lat, errMsg := probe.Once(ctx, probeCfg.URL, probeCfg.Method, time.Duration(probeCfg.TimeoutSecs*float64(time.Second)), probeEnv)
				if ctx.Err() != nil {
					return &ExitCodeError{Code: 130, Message: "probe interrupted"}
				}
				if ok {
					fmt.Printf("OK (HTTP %d, %.0fms) -> %s\n", code, lat, config.RedactSecrets(probeCfg.URL))
					return nil
				}
				return fmt.Errorf("probe failed (status=%d, latency_ms=%.0f): %s", code, lat, errMsg)
			}
			p := probe.NewProber(probeCfg)
			ok := p.WaitUntilStable(ctx, envMap, func(st probe.Status) {
				if st.Attempts > 0 {
					statusStr := "none"
					if st.LastStatus != nil {
						statusStr = fmt.Sprintf("%d", *st.LastStatus)
					}
					fmt.Printf("probe attempt=%d streak=%d/%d status=%s err=%s\n", st.Attempts, st.Streak, st.Required, statusStr, config.RedactSecrets(st.LastError))
				}
			})
			if ctx.Err() != nil {
				return &ExitCodeError{Code: 130, Message: "probe interrupted"}
			}
			snap := p.Snapshot()
			b, _ := json.MarshalIndent(snap, "", "  ")
			fmt.Println(string(b))
			if !ok {
				return fmt.Errorf("network probe did not reach stable state")
			}
			return nil
		},
	}
	cmdProbe.Flags().BoolVar(&probeOnce, "once", false, "Run a single probe attempt")

	// ---- run ----
	var runDaemon, runNoProbe, runAutostart bool
	var runMode, runProxyHost string
	var runHubPort, runProxyPort int
	cmdRun := &cobra.Command{
		Use:   "run",
		Short: "Run the supervisor loop in foreground (or --daemon)",
		RunE: func(cmd *cobra.Command, args []string) error {
			ov.LaunchMode = runMode
			ov.NoProbe = runNoProbe
			ov.HubPort = runHubPort
			ov.ProxyPort = runProxyPort
			ov.ProxyHost = runProxyHost
			cfg, paths, err := loadCfg(true)
			if err != nil {
				if runDaemon && runAutostart {
					_, fbPaths, _ := loadCfgOrFallback()
					service.AppendErrLogLine(fbPaths.ErrLogFile, fmt.Sprintf("[%s] autostart config error: %v", time.Now().Format(time.RFC3339), err))
				}
				return err
			}
			rc := RunDaemon(cfg, paths, runDaemon, runNoProbe, runAutostart, buildRunArgs(paths, runMode, runNoProbe, runHubPort, runProxyPort, runProxyHost))
			if rc != 0 {
				return &ExitCodeError{Code: rc}
			}
			return nil
		},
	}
	cmdRun.Flags().BoolVar(&runDaemon, "daemon", false, "Run in quiet background daemon mode")
	cmdRun.Flags().BoolVar(&runAutostart, "autostart", false, "Mark launch as OS boot/login autostart (enforces strict network stability probe and early console detach on Windows)")
	cmdRun.Flags().StringVar(&runMode, "launch-mode", "", "Override launch_mode: local|tunnel|direct")
	cmdRun.Flags().BoolVar(&runNoProbe, "no-probe", false, "Skip network stability probe")
	cmdRun.Flags().IntVar(&runHubPort, "hub-port", 0, "Override hub_port")
	cmdRun.Flags().IntVar(&runProxyPort, "proxy-port", 0, "Override proxy_port")
	cmdRun.Flags().StringVar(&runProxyHost, "proxy-host", "", "Override proxy_host")

	// ---- start ----
	var startMode, startProxyHost string
	var startHubPort, startProxyPort int
	var startNoProbe, startQuiet, startJSON bool
	cmdStart := &cobra.Command{
		Use:   "start",
		Short: "Start the detached background daemon and wait until Hub is ready",
		RunE: func(cmd *cobra.Command, args []string) error {
			ov.LaunchMode = startMode
			ov.NoProbe = startNoProbe
			ov.HubPort = startHubPort
			ov.ProxyPort = startProxyPort
			ov.ProxyHost = startProxyHost
			rep := NewReporter(startQuiet, startJSON)
			cfg, paths, err := loadCfg(true)
			if err != nil {
				if startJSON {
					emitActionJSONError("start", err)
					var valErr *config.ValidationError
					if errors.As(err, &valErr) {
						return &ExitCodeError{Code: 2}
					}
					return &ExitCodeError{Code: 1}
				}
				return err
			}
			if startNoProbe {
				cfg.NetworkProbe.Enabled = false
			}
			rArgs := buildRunArgs(paths, startMode, startNoProbe, startHubPort, startProxyPort, startProxyHost)
			res := service.StartDaemon(cfg, paths, rArgs, true, rep.OnProgress)
			rep.RenderStartSummary(cfg, paths, res)
			if !res.OK {
				return &ExitCodeError{Code: 1}
			}
			return nil
		},
	}
	cmdStart.Flags().StringVar(&startMode, "launch-mode", "", "Override launch_mode: local|tunnel|direct")
	cmdStart.Flags().BoolVar(&startNoProbe, "no-probe", false, "Skip network stability probe")
	cmdStart.Flags().IntVar(&startHubPort, "hub-port", 0, "Override hub_port")
	cmdStart.Flags().IntVar(&startProxyPort, "proxy-port", 0, "Override proxy_port")
	cmdStart.Flags().StringVar(&startProxyHost, "proxy-host", "", "Override proxy_host")
	cmdStart.Flags().BoolVarP(&startQuiet, "quiet", "q", false, "Compact single-line output")
	cmdStart.Flags().BoolVar(&startJSON, "json", false, "JSON output")

	// ---- stop ----
	var stopQuiet, stopJSON bool
	cmdStop := &cobra.Command{
		Use:   "stop",
		Short: "Gracefully stop the background daemon and its child tree",
		RunE: func(cmd *cobra.Command, args []string) error {
			rep := NewReporter(stopQuiet, stopJSON)
			_, paths, _ := loadCfgOrFallback()
			res := service.StopDaemon(paths, 20*time.Second, rep.OnProgress)
			rep.RenderStopSummary(res)
			if !res.OK {
				if !stopQuiet && !stopJSON {
					rep.PrintDiagnosticLogs(paths)
				}
				return &ExitCodeError{Code: 1}
			}
			return nil
		},
	}
	cmdStop.Flags().BoolVarP(&stopQuiet, "quiet", "q", false, "Compact single-line output")
	cmdStop.Flags().BoolVar(&stopJSON, "json", false, "JSON output")

	// ---- restart ----
	var rsMode, rsProxyHost string
	var rsHubPort, rsProxyPort int
	var rsNoProbe, rsQuiet, rsJSON bool
	cmdRestart := &cobra.Command{
		Use:   "restart",
		Short: "Restart the background daemon (safe self-handoff when invoked inside Hub subtree)",
		RunE: func(cmd *cobra.Command, args []string) error {
			ov.LaunchMode = rsMode
			ov.NoProbe = rsNoProbe
			ov.HubPort = rsHubPort
			ov.ProxyPort = rsProxyPort
			ov.ProxyHost = rsProxyHost
			rep := NewReporter(rsQuiet, rsJSON)
			cfg, paths, err := loadCfg(true)
			if err != nil {
				if rsJSON {
					emitActionJSONError("restart", err)
					var valErr *config.ValidationError
					if errors.As(err, &valErr) {
						return &ExitCodeError{Code: 2}
					}
					return &ExitCodeError{Code: 1}
				}
				return err
			}
			if rsNoProbe {
				cfg.NetworkProbe.Enabled = false
			}
			if service.IsInsideDaemonTree(paths) {
				req := service.RestartRequest{
					LaunchMode: rsMode,
					HubPort:    rsHubPort,
					ProxyPort:  rsProxyPort,
					ProxyHost:  rsProxyHost,
				}
				if cmd.Flags().Changed("no-probe") {
					v := rsNoProbe
					req.NoProbe = &v
				}
				if err := service.RequestSelfRestart(paths, req); err != nil {
					rep.RenderFailure("failed to queue in-tree self-restart: "+err.Error(), paths)
					return &ExitCodeError{Code: 1}
				}
				pid, _ := service.GetRunningPID(paths)
				st := service.ReadState(paths)
				detail := map[string]any{
					"daemon_pid": pid,
					"log_file":   paths.LogFile,
					"overrides":  req,
				}
				if st != nil {
					detail["hub_pid"] = st.AgyPID
				}
				rep.OnProgress(service.ProgressEvent{Stage: "self_restart_queued", Data: detail})
				if rsJSON {
					b, _ := json.MarshalIndent(map[string]any{
						"action": "restart",
						"mode":   "self_handoff",
						"ok":     true,
						"detail": detail,
					}, "", "  ")
					fmt.Println(string(b))
				} else if rsQuiet {
					fmt.Println("agy-hub self-restart queued")
				}
				return nil
			}
			stopRes := service.StopDaemon(paths, 20*time.Second, rep.OnProgress)
			if !stopRes.OK {
				rep.RenderRestartSummary(cfg, paths, stopRes, nil)
				return &ExitCodeError{Code: 1}
			}
			if !rsJSON {
				rep.RenderStopSummary(stopRes)
			}
			// Give OS sockets and file locks a brief cooldown before spawning the replacement daemon.
			time.Sleep(500 * time.Millisecond)
			rArgs := buildRunArgs(paths, rsMode, rsNoProbe, rsHubPort, rsProxyPort, rsProxyHost)
			startRes := service.StartDaemon(cfg, paths, rArgs, true, rep.OnProgress)
			rep.RenderRestartSummary(cfg, paths, stopRes, startRes)
			if !startRes.OK {
				return &ExitCodeError{Code: 1}
			}
			return nil
		},
	}
	cmdRestart.Flags().StringVar(&rsMode, "launch-mode", "", "Override launch_mode: local|tunnel|direct")
	cmdRestart.Flags().BoolVar(&rsNoProbe, "no-probe", false, "Skip network stability probe")
	cmdRestart.Flags().IntVar(&rsHubPort, "hub-port", 0, "Override hub_port")
	cmdRestart.Flags().IntVar(&rsProxyPort, "proxy-port", 0, "Override proxy_port")
	cmdRestart.Flags().StringVar(&rsProxyHost, "proxy-host", "", "Override proxy_host")
	cmdRestart.Flags().BoolVarP(&rsQuiet, "quiet", "q", false, "Compact single-line output")
	cmdRestart.Flags().BoolVar(&rsJSON, "json", false, "JSON output")

	// ---- status ----
	var statusJSON bool
	cmdStatus := &cobra.Command{
		Use:   "status",
		Short: "Show live status of daemon, Hub, proxy, SSH tunnel, syncer, and autostart",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, paths, configErrStr := loadCfgOrFallback()

			pid, _ := service.GetRunningPID(paths)
			lockHeld := service.IsLockHeld(paths.LockFile)
			running := pid > 0 && lockHeld
			st := service.ReadState(paths)
			stateStale := st != nil && (!running || st.DaemonPID != pid)

			agyPIDAlive := false
			if st != nil {
				if st.AgyPID > 0 {
					agyPIDAlive = procutil.PIDStillRunningForStop(st.AgyPID, st.AgyPIDCTime)
				}
			}

			_, cfgStatErr := os.Stat(paths.ConfigFile)
			configExists := cfgStatErr == nil
			keyReady := keys.CheckPrivateKeySafe(paths.SSHKeyPath) == nil
			autoEnabled, autoTarget := service.GetAutostartStatus(paths)

			liveState := running && st != nil && !stateStale
			effMode := cfg.LaunchMode
			effHubHost, effHubPort := cfg.HubHost, cfg.HubPort
			effProxyHost, effProxyPort := cfg.ProxyHost, cfg.ProxyPort
			effTunnelEnabled := cfg.TunnelEnabled()
			effProxyEnabled := cfg.ProxyEnabled()
			if liveState {
				if st.LaunchMode != "" {
					effMode = st.LaunchMode
					effProxyEnabled = effMode != "direct"
					effTunnelEnabled = effMode == "tunnel" && cfg.SSH.Enabled
				}
				if st.HubHost != "" {
					effHubHost = st.HubHost
				}
				if st.HubPort > 0 {
					effHubPort = st.HubPort
				}
				if st.ProxyHost != "" {
					effProxyHost = st.ProxyHost
				}
				if st.ProxyPort > 0 {
					effProxyPort = st.ProxyPort
				}
				if st.SSHEnabled {
					effTunnelEnabled = true
				}
			}

			hubPortUp := service.IsPortOpen(effHubHost, effHubPort)
			proxyPortUp := effProxyEnabled && service.IsPortOpen(effProxyHost, effProxyPort)
			recentLogs, recentErrLogs := service.ReadDiagnosticLogs(paths)

			if recentLogs == nil {
				recentLogs = []string{}
			}
			if recentErrLogs == nil {
				recentErrLogs = []string{}
			}
			info := map[string]any{
				"running":           running,
				"daemon_pid":        pid,
				"lock_held":         lockHeld,
				"platform":          runtime.GOOS + "/" + runtime.GOARCH,
				"profile":           paths.ProfileID,
				"launch_mode":       effMode,
				"hub_port_open":     hubPortUp,
				"proxy_port_open":   proxyPortUp,
				"autostart_enabled": autoEnabled,
				"autostart_target":  autoTarget,
				"config_file":       paths.ConfigFile,
				"config_exists":     configExists,
				"key_ready":         keyReady,
				"log_file":          paths.LogFile,
				"run_dir":           paths.RunDir,
				"state":             st,
				"state_stale":       stateStale,
				"agy_pid_alive":     agyPIDAlive,
				"recent_logs":       recentLogs,
				"recent_err_logs":   recentErrLogs,
			}
			if configErrStr != "" {
				info["config_error"] = config.RedactSecrets(configErrStr)
			}
			if statusJSON {
				b, _ := json.MarshalIndent(info, "", "  ")
				fmt.Println(string(b))
				return nil
			}
			if configErrStr != "" {
				fmt.Printf("Config Warn: %s\n", config.RedactSecrets(configErrStr))
			}
			stateLabel := "stopped"
			if running {
				stateLabel = fmt.Sprintf("running (PID %d)", pid)
			} else if lockHeld {
				stateLabel = "stopped (WARN: instance lock still held)"
			}
			fmt.Printf("Daemon:    %s\n", stateLabel)
			hubMode := cfg.Hub.Mode
			if hubMode == "" {
				hubMode = "default"
			}
			sandbox := cfg.Hub.Sandbox || cfg.Hub.PermissionMode == "sandbox"
			envKeys := make([]string, 0, len(cfg.Hub.Env))
			for k := range cfg.Hub.Env {
				envKeys = append(envKeys, k)
			}
			sort.Strings(envKeys)
			fmt.Printf("Mode:      %s (profile=%s, platform=%s/%s, hub_mode=%s, perm=%s, sandbox=%v, env_keys=%v)\n",
				effMode, paths.ProfileID, runtime.GOOS, runtime.GOARCH, hubMode, cfg.Hub.PermissionMode, sandbox, envKeys)
			fmt.Printf("Hub:       http://%s/ (port_open=%v", config.FormatHostPort(effHubHost, effHubPort), hubPortUp)
			if liveState {
				fmt.Printf(", pid=%d, state=%s, restarts=%d, bootstrap_ready=%v, session_ready=%v",
					st.AgyPID, st.AgyState, st.AgyRestarts, st.BootstrapReady, st.SessionReady)
				if st.AgyServerVersion != "" {
					fmt.Printf(", v%s", st.AgyServerVersion)
				}
			}
			fmt.Println(")")
			if liveState {
				probeMeta := ""
				if st.Probe.Mode != "" {
					probeMeta += fmt.Sprintf(", mode=%s", st.Probe.Mode)
				}
				if st.Probe.EffectiveProxy != "" {
					probeMeta += fmt.Sprintf(", proxy=%s", config.RedactProxyURL(st.Probe.EffectiveProxy))
				}
				if st.Probe.LastError != "" {
					probeMeta += fmt.Sprintf(", last_error=%q", config.RedactSecrets(st.Probe.LastError))
				}
				fmt.Printf("Net Probe: state=%s, streak=%d/%d, attempts=%d%s\n",
					st.Probe.State, st.Probe.Streak, st.Probe.Required, st.Probe.Attempts, probeMeta)
			} else {
				proxyNote := ""
				if cfg.NetworkProbe.Proxy != "" {
					proxyNote = fmt.Sprintf(", proxy=%s", config.RedactProxyURL(cfg.NetworkProbe.Proxy))
				}
				fmt.Printf("Net Probe: enabled=%v, required=%d%s\n", cfg.NetworkProbe.Enabled, cfg.NetworkProbe.ConsecutiveSuccesses, proxyNote)
			}
			if stateStale && agyPIDAlive {
				fmt.Printf("Orphan Warn: stale state detected with live child process: agy_pid=%d(alive=%v)\n",
					st.AgyPID, agyPIDAlive)
			}
			if effProxyEnabled {
				fmt.Printf("Proxy:     http://%s/ (port_open=%v)\n", config.FormatHostPort(effProxyHost, effProxyPort), proxyPortUp)
			}
			if effTunnelEnabled && cfg.PublicURL != "" {
				fmt.Printf("Public:    %s\n", config.RedactSecrets(cfg.PublicURL))
			}
			if effTunnelEnabled {
				keyOrigin := "default"
				if paths.SSHKeyExplicit {
					keyOrigin = "explicit"
				}
				safeCfg := cfg.RedactedClone()
				if liveState {
					errSuffix := ""
					if st.SSHLastError != "" {
						errSuffix = fmt.Sprintf(", last_error=%q", config.RedactSecrets(st.SSHLastError))
					}
					fmt.Printf("Tunnel:    gossh %s@%s:%d -> remote:%d (state=%s, reconnects=%d%s)\n",
						safeCfg.SSH.User, safeCfg.SSH.Host, safeCfg.SSH.Port, safeCfg.SSH.RemotePort, st.SSHState, st.SSHReconnects, errSuffix)
				} else {
					fmt.Printf("Tunnel:    gossh %s@%s:%d -> remote:%d (state=stopped, reconnects=0)\n",
						safeCfg.SSH.User, safeCfg.SSH.Host, safeCfg.SSH.Port, safeCfg.SSH.RemotePort)
				}
				fmt.Printf("SSH Key:   %s (%s, ready=%v)\n", paths.SSHKeyPath, keyOrigin, keyReady)
			}
			syncEnabled := cfg.Sync.Enabled && cfg.Sync.IntervalSecs > 0
			if liveState {
				fmt.Printf("Sync:      enabled=%v, interval=%.1fs, lookback=%dd, default_cli=%v, loaded=%d, stale=%d, err=%q\n",
					syncEnabled, cfg.Sync.IntervalSecs, cfg.Sync.LookbackDays, cfg.Sync.IncludeDefaultCLI, st.SyncLoaded, st.SyncStaleCount, config.RedactSecrets(st.SyncLastError))
			} else {
				fmt.Printf("Sync:      enabled=%v, interval=%.1fs, lookback=%dd, default_cli=%v\n",
					syncEnabled, cfg.Sync.IntervalSecs, cfg.Sync.LookbackDays, cfg.Sync.IncludeDefaultCLI)
			}
			fmt.Printf("Autostart: %v", autoEnabled)
			if autoTarget != "" {
				fmt.Printf(" (%s)", autoTarget)
			}
			fmt.Println()
			fmt.Printf("Config:    %s (exists=%v, key_ready=%v)\n", paths.ConfigFile, configExists, keyReady)
			fmt.Printf("Log:       %s\n", paths.LogFile)
			if len(recentLogs) > 0 {
				fmt.Println("Recent Log:")
				for _, ln := range recentLogs {
					fmt.Printf("  %s\n", ln)
				}
			}
			if len(recentErrLogs) > 0 {
				fmt.Println("Recent Err:")
				for _, ln := range recentErrLogs {
					fmt.Printf("  %s\n", ln)
				}
			}
			return nil
		},
	}
	cmdStatus.Flags().BoolVar(&statusJSON, "json", false, "JSON output")

	// ---- log ----
	var logLines int
	var logFollow bool
	cmdLog := &cobra.Command{
		Use:   "log",
		Short: "View or follow the agy-hub log file",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, paths, _ := loadCfgOrFallback()
			return tailLogFile(paths.LogFile, logLines, logFollow)
		},
	}
	cmdLog.Flags().IntVarP(&logLines, "lines", "n", 50, "Number of trailing lines to show")
	cmdLog.Flags().BoolVarP(&logFollow, "follow", "f", false, "Follow log output in real time")

	// ---- register / unregister ----
	var regMode string
	var regNoProbe bool
	cmdRegister := &cobra.Command{
		Use:   "register",
		Short: "Register OS autostart (Windows HKCU Run / macOS LaunchAgent / Linux systemd user)",
		RunE: func(cmd *cobra.Command, args []string) error {
			ov.LaunchMode = regMode
			ov.NoProbe = regNoProbe
			_, paths, err := loadCfg(true)
			if err != nil {
				return err
			}
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			rArgs := buildRunArgs(paths, regMode, regNoProbe, 0, 0, "")
			rArgs = append(rArgs, "--autostart")
			target, err := service.RegisterAutostart(paths, exe, rArgs)
			if err != nil {
				return err
			}
			fmt.Printf("Autostart registered: %s\n", target)
			return nil
		},
	}
	cmdRegister.Flags().StringVar(&regMode, "launch-mode", "", "Override launch_mode: local|tunnel|direct")
	cmdRegister.Flags().BoolVar(&regNoProbe, "no-probe", false, "Skip network stability probe")

	cmdUnregister := &cobra.Command{
		Use:   "unregister",
		Short: "Remove OS autostart registration",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, paths, _ := loadCfgOrFallback()
			removed, err := service.UnregisterAutostart(paths)
			if err != nil {
				return err
			}
			if removed {
				fmt.Println("Autostart removed.")
			} else {
				fmt.Println("Autostart was not registered.")
			}
			return nil
		},
	}

	// ---- upgrade ----
	var upCheck, upForce, upNoRestart, upJSON bool
	var upVersion, upRepo string
	cmdUpgrade := &cobra.Command{
		Use:     "upgrade",
		Aliases: []string{"update", "self-update"},
		Short:   "Check for and install the latest agy-hub release from GitHub (with SHA-256 verification)",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, paths, err := loadCfg(false)
			if err != nil {
				if upJSON {
					emitActionJSONError("upgrade", err)
					var valErr *config.ValidationError
					if errors.As(err, &valErr) {
						return &ExitCodeError{Code: 2}
					}
					return &ExitCodeError{Code: 1}
				}
				return err
			}
			sigCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stopSig()
			envMap := config.EnvSliceToMap(cfg.Hub.BuildEnv(nil))
			res, err := updater.Run(sigCtx, updater.Options{
				CurrentVersion: bi.Version,
				TargetVersion:  upVersion,
				Repo:           upRepo,
				CheckOnly:      upCheck,
				Force:          upForce,
				Env:            envMap,
			})
			if err != nil {
				code := 1
				if errors.Is(err, context.Canceled) {
					code = 130
				}
				if upJSON {
					emitActionJSONError("upgrade", err)
					return &ExitCodeError{Code: code}
				}
				if code == 130 {
					return &ExitCodeError{Code: 130, Message: err.Error()}
				}
				return err
			}

			restarted := false
			restartQueued := false
			restartErr := ""
			if res.Upgraded && !upNoRestart {
				pid, _ := service.GetRunningPID(paths)
				if service.IsLockHeld(paths.LockFile) || pid > 0 {
					validCfg, validPaths, verr := loadCfg(true)
					if verr != nil {
						restartErr = fmt.Sprintf("binary upgraded, but skipped daemon restart because config validation failed: %v", verr)
					} else if service.IsInsideDaemonTree(validPaths) {
						if rerr := service.RequestSelfRestart(validPaths, service.RestartRequest{}); rerr != nil {
							restartErr = fmt.Sprintf("failed to queue in-tree self-restart: %v", rerr)
						} else {
							restartQueued = true
						}
					} else {
						rep := NewReporter(upJSON, upJSON)
						stopRes := service.StopDaemon(validPaths, 20*time.Second, rep.OnProgress)
						if !stopRes.OK {
							restartErr = fmt.Sprintf("binary upgraded, but stopping previous daemon failed (%s); restart manually via `agy-hub restart`", stopRes.Error)
						} else {
							time.Sleep(300 * time.Millisecond)
							rArgs := buildRunArgs(validPaths, "", false, 0, 0, "")
							sres := service.StartDaemon(validCfg, validPaths, rArgs, true, rep.OnProgress)
							if sres.OK && !sres.Already {
								restarted = true
							} else if sres.Already {
								restartErr = "binary upgraded, but previous daemon is still holding the instance lock; restart manually via `agy-hub restart`"
							} else {
								restartErr = fmt.Sprintf("binary upgraded, but restarting daemon failed (%s); run `agy-hub start` manually", sres.Error)
							}
						}
					}
				}
			}

			if upJSON {
				out := map[string]any{
					"action":           "upgrade",
					"ok":               res.OK && restartErr == "",
					"current_version":  res.CurrentVersion,
					"latest_version":   res.LatestVersion,
					"update_available": res.UpdateAvail,
					"upgraded":         res.Upgraded,
					"restarted":        restarted,
					"restart_queued":   restartQueued,
					"asset_name":       res.AssetName,
					"sha256":           res.SHA256,
					"installed_path":   res.InstalledPath,
					"release_url":      res.ReleaseURL,
					"message":          res.Message,
				}
				if restartErr != "" {
					redactedRestartErr := config.RedactSecrets(restartErr)
					out["restart_error"] = redactedRestartErr
					out["error"] = redactedRestartErr
				}
				var jsBuf bytes.Buffer
				enc := json.NewEncoder(&jsBuf)
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				_ = enc.Encode(out)
				fmt.Print(jsBuf.String())
				if restartErr != "" {
					return &ExitCodeError{Code: 1}
				}
				return nil
			}
			fmt.Println(res.Message)
			if res.Upgraded {
				fmt.Printf("SHA-256: %s\n", res.SHA256)
				if restarted {
					fmt.Println("Running agy-hub daemon restarted with the new version.")
				} else if restartQueued {
					fmt.Println("In-tree self-restart queued; running daemon will hand off to the new version shortly.")
				}
				if restartErr != "" {
					return fmt.Errorf("%s", config.RedactSecrets(restartErr))
				}
			} else if res.UpdateAvail && upCheck {
				fmt.Println("Run `agy-hub upgrade` to install.")
			}
			return nil
		},
	}
	cmdUpgrade.Flags().BoolVar(&upCheck, "check", false, "Check for updates without installing")
	cmdUpgrade.Flags().StringVar(&upVersion, "version", "", "Install a specific release tag (e.g. v1.2.0)")
	cmdUpgrade.Flags().BoolVar(&upForce, "force", false, "Reinstall even if already on the target version")
	cmdUpgrade.Flags().StringVar(&upRepo, "repo", "", "Override GitHub repository (default: hughcube/agy-hub, env: AGY_HUB_REPO)")
	cmdUpgrade.Flags().BoolVar(&upNoRestart, "no-restart", false, "Do not restart running daemon after upgrade")
	cmdUpgrade.Flags().BoolVar(&upJSON, "json", false, "JSON output")

	// ---- version ----
	var verJSON bool
	cmdVersion := &cobra.Command{
		Use:   "version",
		Short: "Print version and build metadata",
		RunE: func(cmd *cobra.Command, args []string) error {
			if verJSON {
				b, _ := json.MarshalIndent(map[string]any{
					"version": bi.Version,
					"commit":  bi.Commit,
					"date":    bi.Date,
					"go":      runtime.Version(),
					"os":      runtime.GOOS,
					"arch":    runtime.GOARCH,
				}, "", "  ")
				fmt.Println(string(b))
				return nil
			}
			fmt.Printf("agy-hub %s (commit %s, built %s, %s %s/%s)\n", bi.Version, bi.Commit, bi.Date, runtime.Version(), runtime.GOOS, runtime.GOARCH)
			return nil
		},
	}
	cmdVersion.Flags().BoolVar(&verJSON, "json", false, "JSON output")

	root.AddCommand(
		cmdInit, cmdPubkey, cmdConfig, cmdValidate, cmdProbe,
		cmdRun, cmdStart, cmdStop, cmdRestart, cmdStatus,
		cmdLog, cmdRegister, cmdUnregister, cmdUpgrade, cmdVersion,
	)
	return root
}

func buildDaemonRunArgs(ov config.Overrides, debugFlag bool, paths *config.ResolvedPaths, launchMode string, noProbe bool, hubPort, proxyPort int, proxyHost string) []string {
	args := []string{"run", "--daemon"}
	// Only pass --config when explicitly requested or the config file already exists on disk;
	// otherwise starting/registering before `agy-hub init` would trigger strict missing-explicit-config failure.
	explicitCfg := isExplicitConfig(ov)
	if explicitCfg {
		args = append(args, "--config", paths.ConfigFile)
	} else if st, err := os.Stat(paths.ConfigFile); err == nil && !st.IsDir() {
		args = append(args, "--config", paths.ConfigFile)
	}
	if strings.TrimSpace(ov.HomeDir) != "" || strings.TrimSpace(os.Getenv("AGY_HUB_HOME")) != "" {
		args = append(args, "--home", paths.HomeDir)
	}
	if strings.TrimSpace(ov.LogFile) != "" || strings.TrimSpace(os.Getenv("AGY_HUB_LOG_FILE")) != "" {
		args = append(args, "--log-file", paths.LogFile)
	}
	if effLogLevel := strings.TrimSpace(ov.LogLevel); effLogLevel != "" {
		args = append(args, "--log-level", effLogLevel)
	} else if debugFlag {
		args = append(args, "--debug")
	} else if envLogLevel := strings.TrimSpace(os.Getenv("AGY_HUB_LOG_LEVEL")); envLogLevel != "" {
		args = append(args, "--log-level", envLogLevel)
	}
	if strings.TrimSpace(ov.RunDir) != "" || strings.TrimSpace(os.Getenv("AGY_HUB_RUN_DIR")) != "" {
		args = append(args, "--run-dir", paths.RunDir)
	}
	if strings.TrimSpace(ov.CacheDir) != "" || strings.TrimSpace(os.Getenv("AGY_HUB_CACHE_DIR")) != "" {
		args = append(args, "--cache-dir", paths.CacheDir)
	}
	effAgyBin := strings.TrimSpace(ov.AgyBin)
	if effAgyBin == "" {
		effAgyBin = strings.TrimSpace(os.Getenv("AGY_HUB_BIN"))
	}
	if effAgyBin != "" {
		p := config.ExpandPath(effAgyBin, "")
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		args = append(args, "--agy-bin", p)
	}
	if launchMode != "" {
		args = append(args, "--launch-mode", launchMode)
	}
	if noProbe {
		args = append(args, "--no-probe")
	}
	if hubPort > 0 {
		args = append(args, "--hub-port", fmt.Sprintf("%d", hubPort))
	}
	if proxyPort > 0 {
		args = append(args, "--proxy-port", fmt.Sprintf("%d", proxyPort))
	}
	if proxyHost != "" {
		args = append(args, "--proxy-host", proxyHost)
	}
	return args
}

func tailLogFile(path string, lines int, follow bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return tailLogFileTo(ctx, path, lines, follow, os.Stdout)
}

func tailLogFileTo(ctx context.Context, path string, lines int, follow bool, out io.Writer) error {
	if lines <= 0 {
		lines = 50
	}
	lfi, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("log file not found: %s", path)
	}
	if service.IsUnsafeLink(path) || !lfi.Mode().IsRegular() {
		return fmt.Errorf("refusing to follow symlink or non-regular log file: %s", path)
	}
	tail := service.ReadTailLines(path, lines, 256*1024)
	for _, ln := range tail {
		fmt.Fprintln(out, ln)
	}
	if !follow {
		return nil
	}
	f, err := service.OpenReadOnlyShareDelete(path)
	if err != nil {
		return err
	}
	defer func() {
		if f != nil {
			_ = f.Close()
		}
	}()
	curFI, _ := f.Stat()
	offset, _ := f.Seek(0, io.SeekEnd)
	reader := bufio.NewReader(f)
	var partial strings.Builder
	const maxPartialBytes = 64 * 1024
	flushPartial := func() {
		if partial.Len() > 0 {
			fmt.Fprint(out, config.RedactSecrets(partial.String()))
			partial.Reset()
		}
	}
	for {
		line, rerr := reader.ReadString('\n')
		if len(line) > 0 {
			offset += int64(len(line))
			partial.WriteString(line)
			if strings.HasSuffix(line, "\n") || partial.Len() >= maxPartialBytes {
				flushPartial()
				continue
			}
		}
		if rerr != nil && rerr != io.EOF {
			return rerr
		}
		select {
		case <-ctx.Done():
			flushPartial()
			return nil
		default:
		}
		// Detect rotation via os.SameFile (rename-based rotation like lumberjack) OR truncation (size < offset).
		if st, serr := os.Lstat(path); serr == nil && !service.IsUnsafeLink(path) && st.Mode().IsRegular() {
			rotated := (curFI != nil && !os.SameFile(curFI, st)) || st.Size() < offset
			if rotated {
				if nf, oerr := service.OpenReadOnlyShareDelete(path); oerr == nil {
					// Drain any final lines appended to the rotated old file before switching handles.
					for {
						tailLine, terr := reader.ReadString('\n')
						if len(tailLine) > 0 {
							partial.WriteString(tailLine)
							if strings.HasSuffix(tailLine, "\n") || partial.Len() >= maxPartialBytes {
								flushPartial()
							}
						}
						if terr != nil {
							break
						}
					}
					flushPartial()
					_ = f.Close()
					f = nf
					curFI, _ = f.Stat()
					offset = 0
					reader = bufio.NewReader(f)
					continue
				}
			}
		}
		select {
		case <-ctx.Done():
			flushPartial()
			return nil
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func emitActionJSONError(action string, err error) {
	b, _ := json.MarshalIndent(map[string]any{
		"action": action,
		"ok":     false,
		"error":  config.RedactSecrets(err.Error()),
	}, "", "  ")
	fmt.Println(string(b))
}

// Keep strings imported cleanly if needed
var _ = strings.TrimSpace
