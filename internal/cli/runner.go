package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/probe"
	"github.com/hughcube/agy-hub/internal/proxy"
	"github.com/hughcube/agy-hub/internal/ptyproc"
	"github.com/hughcube/agy-hub/internal/push"
	"github.com/hughcube/agy-hub/internal/service"
	"github.com/hughcube/agy-hub/internal/syncer"
	"github.com/hughcube/agy-hub/internal/takeover"
	"github.com/hughcube/agy-hub/internal/tunnel"
)

// RunDaemon executes the main supervisor loop (foreground or --daemon) with 2-phase shutdown and self-handoff restart.
func RunDaemon(cfg *config.Config, paths *config.ResolvedPaths, daemonMode, noProbe, autostart bool, rawRunArgs []string) (exitCode int) {
	defer func() {
		if r := recover(); r != nil {
			msg := fmt.Sprintf("[%s] agy-hub daemon panic: %v\n%s\n", time.Now().Format(time.RFC3339), r, string(debug.Stack()))
			service.AppendErrLogLine(paths.ErrLogFile, config.RedactSecrets(msg))
			exitCode = 1
		}
	}()
	if noProbe {
		cfg.NetworkProbe.Enabled = false
	}

	if err := os.MkdirAll(paths.RunDir, 0o700); err != nil {
		msg := fmt.Sprintf("failed to create run_dir %s: %v", paths.RunDir, err)
		fmt.Fprintf(os.Stderr, "%s\n", msg)
		if daemonMode && autostart {
			service.AppendErrLogLine(paths.ErrLogFile, fmt.Sprintf("[%s] autostart error: %s", time.Now().Format(time.RFC3339), msg))
		}
		return 1
	}

	// Acquire single-instance lock with brief retry (immune to transient status probes).
	var lock *service.InstanceLock
	for i := 0; i < 16; i++ {
		lk, err := service.AcquireInstanceLock(paths.LockFile)
		if err == nil {
			lock = lk
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if lock == nil {
		var msg string
		if rpid, _ := service.GetRunningPID(paths); rpid > 0 {
			msg = fmt.Sprintf("another agy-hub instance is already running for profile %s (PID %d)", paths.ProfileID, rpid)
		} else {
			msg = fmt.Sprintf("another agy-hub instance is already running for profile %s", paths.ProfileID)
		}
		fmt.Fprintf(os.Stderr, "%s\n", msg)
		if daemonMode && autostart {
			service.AppendErrLogLine(paths.ErrLogFile, fmt.Sprintf("[%s] autostart skipped: %s", time.Now().Format(time.RFC3339), msg))
		}
		return 1
	}
	// Detach console only after acquiring the instance lock so duplicate manual runs still print errors to stderr.
	if daemonMode {
		service.DetachConsoleForDaemon()
	}

	closeLogs := service.SetupLogger(cfg, paths, !daemonMode)
	startedAt := float64(time.Now().UnixNano()) / 1e9
	_ = service.WritePIDFile(paths, os.Getpid())
	consumedRestartID := strings.TrimSpace(os.Getenv("AGY_HUB_CONSUMED_RESTART_ID"))
	if consumedRestartID != "" {
		_ = os.Unsetenv("AGY_HUB_CONSUMED_RESTART_ID")
	}
	// Only remove stale stop.flag / restart.flag. During self-handoff (consumedRestartID != ""),
	// preserve stop.flag up to 30s so a concurrent `agy-hub stop` issued while the replacement
	// daemon is starting up is never dropped; for ordinary `agy-hub run`, keep the 1s stale window.
	if st, err := os.Lstat(paths.StopFlag); err == nil && !service.IsUnsafeLink(paths.StopFlag) && st.Mode().IsRegular() {
		staleAge := time.Second
		if consumedRestartID != "" {
			staleAge = 30 * time.Second
		}
		if time.Since(st.ModTime()) > staleAge {
			_ = os.Remove(paths.StopFlag)
		}
	}
	if st, err := os.Lstat(paths.RestartFlag); err == nil && !service.IsUnsafeLink(paths.RestartFlag) && st.Mode().IsRegular() {
		if time.Since(st.ModTime()) > time.Second {
			_ = service.RemoveFileWithRetry(paths.RestartFlag)
		} else if consumedRestartID != "" {
			if req := service.ReadRestartFlag(paths); req != nil && req.RequestID == consumedRestartID {
				_ = service.RemoveFileWithRetry(paths.RestartFlag)
			}
		}
	}

	slog.Info("agy-hub daemon starting",
		"pid", os.Getpid(),
		"profile", paths.ProfileID,
		"mode", cfg.LaunchMode,
		"autostart", autostart,
		"hub", config.FormatHostPort(cfg.HubHost, cfg.HubPort),
		"proxy_enabled", cfg.ProxyEnabled(),
		"tunnel_enabled", cfg.TunnelEnabled(),
		"config", paths.ConfigFile,
		"log", paths.LogFile,
	)

	rootCtx, rootCancel := context.WithCancel(context.Background())
	defer rootCancel()
	hubCtx, hubCancel := context.WithCancel(context.Background())
	defer hubCancel()

	auth := proxy.NewAuthStore(cfg.HubHost, cfg.HubPort)
	prober := probe.NewProber(cfg.NetworkProbe)

	var (
		stateMu   sync.Mutex
		hubSup    *ptyproc.Supervisor
		tunSup    *tunnel.Supervisor
		syncSup   *syncer.Supervisor
		takeCoord *takeover.Coordinator
		pushMgr   *push.Manager
		proxySrv  *proxy.Server
	)
	syncEnabled := cfg.Sync.Enabled && cfg.Sync.IntervalSecs > 0

	writeState := func() {
		stateMu.Lock()
		defer stateMu.Unlock()
		bootReady, sessReady, authUpd := auth.Snapshot()
		hubMode := cfg.Hub.Mode
		if hubMode == "" {
			hubMode = "default"
		}
		st := &service.DaemonState{
			DaemonPID:      os.Getpid(),
			StartedAt:      startedAt,
			LaunchMode:     cfg.LaunchMode,
			HubHost:        cfg.HubHost,
			HubPort:        cfg.HubPort,
			ProxyHost:      cfg.ProxyHost,
			ProxyPort:      cfg.ProxyPort,
			HubMode:        hubMode,
			PermissionMode: cfg.Hub.PermissionMode,
			Sandbox:        cfg.Hub.Sandbox || cfg.Hub.PermissionMode == "sandbox",
			BootstrapReady: bootReady,
			SessionReady:   sessReady,
			AuthUpdatedAt:  authUpd,
			Probe:          prober.Snapshot(),
			SSHEnabled:     cfg.TunnelEnabled(),
		}
		if hubSup != nil {
			st.AgyPID = hubSup.PID()
			st.AgyPIDCTime = hubSup.PIDCreateTime()
			st.AgyState = hubSup.State()
			st.AgyRestarts = hubSup.Restarts()
			st.AgyServerVersion = hubSup.ServerVersion()
		}
		if tunSup != nil {
			st.SSHState = tunSup.State()
			st.SSHReconnects = tunSup.Reconnects()
			st.SSHLastError = tunSup.LastError()
		} else {
			st.SSHState = "disabled"
		}
		if syncEnabled && syncSup != nil {
			ss := syncSup.StatusSnapshot()
			st.SyncLoaded = ss.SyncLoaded
			st.SyncLastAt = ss.SyncLastAt
			st.SyncLastError = ss.SyncLastError
			st.SyncStaleCount = ss.SyncStaleCount
		} else {
			st.SyncLastError = "disabled"
		}
		service.WriteState(paths, st)
	}

	if cfg.TunnelEnabled() {
		tunSup = tunnel.NewSupervisor(cfg, paths, writeState)
	}

	if cfg.Push.Enabled {
		pushMgr = push.NewManager(cfg.Push, cfg.PublicURL, paths.VAPIDKeyFile, paths.PushSubsFile)
		pushMgr.SetBaseContext(rootCtx)
	}

	if syncEnabled {
		syncSup = syncer.NewSupervisor(cfg, paths, auth, writeState, func(cids []string) {
			if takeCoord != nil {
				takeCoord.TriggerL1BackgroundRefresh(cids)
			}
		})
		if pushMgr != nil {
			syncSup.SetSummariesObserver(pushMgr.ObserveSummaries, pushMgr.HasSubscriptions)
		}
	} else if pushMgr != nil {
		// When sync is disabled, run a lightweight observer-only supervisor so Web Push transitions still fire.
		obsCfg := *cfg
		obsCfg.Sync.Enabled = true
		obsCfg.Sync.IntervalSecs = 3.0
		obsPaths := *paths
		obsPaths.SummaryDBFile = ""
		obsPaths.ConversationsDir = ""
		syncSup = syncer.NewSupervisor(&obsCfg, &obsPaths, auth, nil, nil)
		syncSup.SetSummariesObserver(pushMgr.ObserveSummaries, pushMgr.HasSubscriptions)
	}

	onNetReady := func() {
		if proxySrv != nil {
			proxySrv.TriggerPrefetch()
		}
	}

	hubSup = ptyproc.NewSupervisor(
		cfg, paths, auth, prober,
		writeState,
		onNetReady,
		func() {
			if syncSup != nil {
				syncSup.TriggerNow(true)
			}
		},
	)
	hubSup.SetAutostart(autostart)

	requestHubRestartWithInvalidation := func() (bool, string, float64) {
		ok, reason, cd := hubSup.RequestRestart()
		if ok && takeCoord != nil {
			takeCoord.InvalidateL1Cache()
		}
		return ok, reason, cd
	}

	takeCoord = takeover.NewCoordinator(paths, takeover.Callbacks{
		GetHubPID:         func() int { return hubSup.PID() },
		HubState:          hubSup.State,
		RestartStatus:     func() (bool, float64) { return hubSup.RestartStatus() },
		RequestHubRestart: requestHubRestartWithInvalidation,
		SyncStatusSnapshot: func(cid string) syncer.SyncStatusResponse {
			if syncSup == nil {
				return syncer.SyncStatusResponse{StaleCIDs: map[string]int{}}
			}
			return syncSup.SyncStatusSnapshot(cid)
		},
		IsCIDLoaded: func(cid string) bool {
			return syncSup != nil && syncSup.IsCIDLoaded(cid)
		},
		HubStepForCID: func(cid string) *int {
			if syncSup == nil {
				return nil
			}
			return syncSup.HubStepForCID(cid)
		},
		PrewarmCID: func(ctx context.Context, cid string) bool {
			return syncSup != nil && syncSup.PrewarmCID(ctx, cid)
		},
		RefreshAndInspect: func(ctx context.Context) map[string]any {
			if !syncEnabled || syncSup == nil {
				return map[string]any{"ok": true, "synced": 0, "stale_count": 0, "hub_busy_count": 0}
			}
			return syncSup.RefreshAndInspect(ctx)
		},
		TriggerSync: func(bypass bool) {
			if syncSup != nil {
				syncSup.TriggerNow(bypass)
			}
		},
	})

	if cfg.ProxyEnabled() {
		hooks := proxy.Hooks{
			ReadinessProvider: func() (string, probe.Status) {
				return hubSup.ReadinessStatus()
			},
			SkipNetworkProbe: hubSup.SkipNetworkProbe,
			HubVersionProvider: func() string {
				if v := strings.TrimSpace(hubSup.ServerVersion()); v != "" {
					return v
				}
				return readHubDaemonDiscoveryVersion(paths, cfg.HubPort, hubSup.PID())
			},
			ExternalEnvFn: func() map[string]string {
				return config.EnvSliceToMap(cfg.Hub.BuildEnv(nil))
			},
			SyncStatusProvider: func(cid string) map[string]any {
				reloading, cooldown := hubSup.RestartStatus()
				out := map[string]any{
					"stale_count":             0,
					"current_stale_steps":     0,
					"other_stale_count":       0,
					"hub_busy_count":          0,
					"stale_cids":              map[string]int{},
					"locked_cids":             []string{},
					"current_locked":          false,
					"reloading":               reloading,
					"cooldown_remaining_secs": cooldown,
				}
				var tracked []string
				if syncSup != nil {
					ss := syncSup.SyncStatusSnapshot(cid)
					out["stale_count"] = ss.StaleCount
					out["current_stale_steps"] = ss.CurrentStaleSteps
					out["other_stale_count"] = ss.OtherStaleCount
					out["hub_busy_count"] = ss.HubBusyCount
					out["stale_cids"] = ss.StaleCIDs
					tracked = syncSup.TrackedCIDsSnapshot(takeover.MaxL1LockScan)
				}
				locked, curLocked := takeCoord.L1LockSnapshot(tracked, cid, true)
				if locked == nil {
					locked = []string{}
				}
				out["locked_cids"] = locked
				out["current_locked"] = curLocked
				return out
			},
			HubRefreshHandler: func(ctx context.Context, force, reloadAnyway, confirmRestart bool) (int, map[string]any) {
				var refreshFn func(context.Context) map[string]any
				if syncEnabled && syncSup != nil {
					refreshFn = syncSup.RefreshAndInspect
				}
				return executeHubRefresh(ctx, hubSup.State, hubSup.RestartStatus, refreshFn, requestHubRestartWithInvalidation, force, reloadAnyway, confirmRestart)
			},
			TakeoverInspect: func(ctx context.Context, cid string) (int, map[string]any) {
				return takeCoord.Inspect(ctx, cid)
			},
			TakeoverExecute: func(ctx context.Context, cid, confirmToken string, allowCancel, forceRestart bool) (int, map[string]any) {
				return takeCoord.Execute(ctx, cid, confirmToken, allowCancel, forceRestart)
			},
			PushStatus: func(endpoint string) (int, map[string]any) {
				if pushMgr == nil {
					return 200, map[string]any{"enabled": false, "subscription_count": 0, "subscribed": false, "suppress_when_visible": false}
				}
				st := pushMgr.Status(endpoint)
				return 200, map[string]any{
					"enabled":               st.Enabled,
					"vapid_public_key":      st.VAPIDPublicKey,
					"subscription_count":    st.SubscriptionCount,
					"subscribed":            st.Subscribed,
					"suppress_when_visible": st.SuppressWhenVisible,
				}
			},
			PushSubscribe: func(endpoint, p256dh, authKey, ua string) (int, map[string]any) {
				if pushMgr == nil || !pushMgr.Enabled() {
					return 503, map[string]any{"ok": false, "error": "web push disabled"}
				}
				sub, err := pushMgr.Subscribe(endpoint, p256dh, authKey, ua)
				if err != nil {
					slog.Warn("web push subscribe rejected", "error", config.RedactSecrets(err.Error()))
					return 400, map[string]any{"ok": false, "error": "invalid_subscription"}
				}
				st := pushMgr.Status(endpoint)
				return 200, map[string]any{
					"ok":                 true,
					"id":                 sub.ID,
					"subscription_count": st.SubscriptionCount,
				}
			},
			PushUnsubscribe: func(endpoint string) (int, map[string]any) {
				if pushMgr == nil {
					return 200, map[string]any{"ok": true, "removed": false, "subscription_count": 0}
				}
				removed, err := pushMgr.Unsubscribe(endpoint)
				if err != nil {
					slog.Warn("web push unsubscribe failed", "error", config.RedactSecrets(err.Error()))
					return 500, map[string]any{"ok": false, "error": "unsubscribe_failed"}
				}
				st := pushMgr.Status("")
				return 200, map[string]any{
					"ok":                 true,
					"removed":            removed,
					"subscription_count": st.SubscriptionCount,
				}
			},
			PushTest: func(ctx context.Context) (int, map[string]any) {
				if pushMgr == nil || !pushMgr.Enabled() {
					return 503, map[string]any{"ok": false, "error": "web push disabled"}
				}
				res := pushMgr.SendTest(ctx)
				code := 200
				if !res.OK {
					code = 502
					if len(res.Errors) == 1 && res.Errors[0] == "no active subscriptions" {
						code = 400
					}
				}
				return code, map[string]any{
					"ok":      res.OK,
					"sent":    res.Sent,
					"failed":  res.Failed,
					"removed": res.Removed,
					"errors":  res.Errors,
				}
			},
			PushPresence: func(cid string, visible bool) {
				if pushMgr != nil {
					pushMgr.RecordPresence(cid, visible)
				}
			},
			OnHTMLRequest: func() {
				if syncSup != nil {
					syncSup.TriggerNow(false)
				}
			},
		}
		proxySrv = proxy.NewServer(cfg, paths, auth, hooks)
		if err := proxySrv.Start(); err != nil {
			slog.Error("failed to start reverse proxy", "error", err)
			sctx, scancel := context.WithTimeout(context.Background(), time.Second)
			proxySrv.Stop(sctx)
			scancel()
			slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
			closeLogs()
			if !service.IsUnsafeLink(paths.PIDFile) {
				_ = service.RemoveFileWithRetry(paths.PIDFile)
			}
			lock.Release()
			return 1
		}
	}

	writeState()
	hubSup.Start(hubCtx)
	if syncSup != nil {
		syncSup.Start(rootCtx)
	}
	// Always start SSH tunnel immediately in parallel with Hub/network probe so tunnel connectivity is never blocked by Google API probing or timeout-proceed.
	if tunSup != nil {
		tunSup.Start(rootCtx)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	var restartReq *service.RestartRequest
	var restartFlagBytes []byte
	pollTicker := time.NewTicker(150 * time.Millisecond)
	defer pollTicker.Stop()
	stateTicker := time.NewTicker(5 * time.Second)
	defer stateTicker.Stop()

waitLoop:
	for {
		select {
		case sig := <-sigCh:
			slog.Info("received OS signal; shutting down", "signal", sig.String())
			break waitLoop
		case <-stateTicker.C:
			writeState()
		case <-pollTicker.C:
			if st, err := os.Lstat(paths.StopFlag); err == nil && !service.IsUnsafeLink(paths.StopFlag) && st.Mode().IsRegular() {
				slog.Info("stop.flag detected; shutting down cleanly")
				break waitLoop
			}
			if req, rawBytes := service.ReadRestartFlagWithBytes(paths); req != nil {
				if consumedRestartID != "" && req.RequestID == consumedRestartID {
					_ = service.RemoveFileWithRetry(paths.RestartFlag)
					continue
				}
				restartFlagBytes = rawBytes
				slog.Info("restart.flag detected; initiating safe self-handoff")
				restartReq = req
				break waitLoop
			}
		}
	}

	// Phase 1: concurrently stop tunnel, syncer, and proxy (bounded 5s).
	rootCancel()
	var wg sync.WaitGroup
	if tunSup != nil {
		wg.Add(1)
		go func() { defer wg.Done(); tunSup.Stop() }()
	}
	if syncSup != nil || pushMgr != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Stop syncer before draining pushMgr so ObserveSummaries cannot spawn new broadcasts after Wait().
			if syncSup != nil {
				syncSup.Stop()
			}
			if pushMgr != nil {
				pctx, pcancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer pcancel()
				pushMgr.Stop(pctx)
			}
		}()
	}
	if proxySrv != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sctx, scancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer scancel()
			proxySrv.Stop(sctx)
		}()
	}
	p1Done := make(chan struct{})
	go func() { wg.Wait(); close(p1Done) }()
	select {
	case <-p1Done:
	case <-time.After(5 * time.Second):
	}

	// Phase 2: stop `agy --hub` cleanly.
	hubCancel()
	hubSup.Stop()
	writeState()

	// Check if a concurrent stop.flag arrived during shutdown (stop overrides restart).
	if st, err := os.Lstat(paths.StopFlag); err == nil && !service.IsUnsafeLink(paths.StopFlag) && st.Mode().IsRegular() {
		restartReq = nil
	}

	cleanupConsumedRestartFlag := func() {
		if service.IsUnsafeLink(paths.RestartFlag) {
			return
		}
		if len(restartFlagBytes) == 0 {
			_ = service.RemoveFileWithRetry(paths.RestartFlag)
		} else if cur, err := os.ReadFile(paths.RestartFlag); err == nil && string(cur) == string(restartFlagBytes) {
			_ = service.RemoveFileWithRetry(paths.RestartFlag)
		}
	}

	if !service.IsUnsafeLink(paths.PIDFile) {
		_ = service.RemoveFileWithRetry(paths.PIDFile)
	}
	// Only remove stop.flag and restart.flag before lock release when actually stopping.
	// During self-handoff, keep restart.flag intact across lock.Release() so a concurrent `agy-hub stop`
	// sees the in-progress transition and drops stop.flag; StartDaemonForHandoff removes the consumed
	// restart.flag under .start.lock.
	if restartReq == nil {
		if !service.IsUnsafeLink(paths.StopFlag) {
			_ = service.RemoveFileWithRetry(paths.StopFlag)
		}
		cleanupConsumedRestartFlag()
	}
	lock.Release()

	slog.Info("agy-hub daemon stopped cleanly")
	// Redirect default slog to discard BEFORE closing lumberjack so lingering background goroutines
	// cannot re-open the rotated log file handle on Windows and block the new daemon.
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	closeLogs()

	// Safe self-handoff restart after releasing lock and log file handles (avoids Windows file-lock conflicts).
	if restartReq != nil {
		if restartReq.RequestID != "" {
			_ = os.Setenv("AGY_HUB_CONSUMED_RESTART_ID", restartReq.RequestID)
		}
		handoffArgs := buildHandoffRunArgs(rawRunArgs, paths, restartReq)
		var lastErr string
		for attempt := 0; attempt < 3; attempt++ {
			// Honor a concurrent stop.flag dropped during the handoff retry window.
			if st, err := os.Lstat(paths.StopFlag); err == nil && !service.IsUnsafeLink(paths.StopFlag) && st.Mode().IsRegular() {
				_ = service.RemoveFileWithRetry(paths.StopFlag)
				cleanupConsumedRestartFlag()
				return 0
			}
			res := service.StartDaemonForHandoff(cfg, paths, handoffArgs, restartFlagBytes)
			if res.OK {
				return 0
			}
			lastErr = res.Error
			time.Sleep(500 * time.Millisecond)
			if st, err := os.Lstat(paths.StopFlag); err == nil && !service.IsUnsafeLink(paths.StopFlag) && st.Mode().IsRegular() {
				_ = service.RemoveFileWithRetry(paths.StopFlag)
				cleanupConsumedRestartFlag()
				return 0
			}
		}
		cleanupConsumedRestartFlag()
		service.AppendErrLogLine(paths.ErrLogFile, fmt.Sprintf("[%s] self-handoff restart failed after 3 attempts: %s\n", time.Now().Format(time.RFC3339), config.RedactSecrets(lastErr)))
		return 1
	}
	return 0
}

// readHubDaemonDiscoveryVersion reads lsVersion from <antigravity-cli>/daemon/hub_<port>.json
// ONLY when the file is non-link, its parent directories are safe, and its recorded PID matches
// the currently supervised Hub PID (preventing stale discovery files from poisoning disk caches).
func readHubDaemonDiscoveryVersion(paths *config.ResolvedPaths, hubPort, expectedPID int) string {
	if hubPort <= 0 || expectedPID <= 0 {
		return ""
	}
	var daemonDir string
	if paths != nil && strings.TrimSpace(paths.PresenceDir) != "" {
		daemonDir = filepath.Join(filepath.Dir(paths.PresenceDir), "daemon")
	} else {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return ""
		}
		daemonDir = filepath.Join(home, ".gemini", "antigravity-cli", "daemon")
	}
	baseDir := filepath.Dir(daemonDir)
	if service.IsUnsafeLink(baseDir) || service.IsUnsafeLink(daemonDir) {
		return ""
	}
	p := filepath.Join(daemonDir, fmt.Sprintf("hub_%d.json", hubPort))
	fi, err := os.Lstat(p)
	if err != nil || service.IsUnsafeLink(p) || !fi.Mode().IsRegular() || fi.Size() > 64*1024 {
		return ""
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	var parsed struct {
		PID       int    `json:"pid"`
		LSVersion string `json:"lsVersion"`
	}
	if json.Unmarshal(raw, &parsed) != nil || parsed.PID != expectedPID {
		return ""
	}
	return strings.TrimSpace(parsed.LSVersion)
}

func executeHubRefresh(
	ctx context.Context,
	hubState func() string,
	restartStatus func() (bool, float64),
	refreshAndInspect func(context.Context) map[string]any,
	requestRestart func() (bool, string, float64),
	force, reloadAnyway, confirmRestart bool,
) (int, map[string]any) {
	reloading, cd := restartStatus()
	if reloading {
		return 409, map[string]any{"ok": false, "action": "restarting", "reason": "restarting", "reloading": true}
	}
	if hubState != nil {
		st := strings.TrimSpace(hubState())
		if st == "soft_restarting" || st == "starting" || st == "restarting" {
			return 409, map[string]any{"ok": false, "action": "restarting", "reason": "restarting", "reloading": true}
		}
		if st != "" && st != "running" {
			return 503, map[string]any{"ok": false, "reason": "hub_not_ready"}
		}
	}
	var syncedCnt, staleCnt, busyCnt int
	if refreshAndInspect == nil {
		if !confirmRestart && !force {
			return 409, map[string]any{
				"ok":               false,
				"action":           "confirm_required",
				"requires_restart": true,
				"reason":           "restart_confirm_required",
				"synced":           0,
				"stale_count":      0,
				"hub_busy_count":   0,
			}
		}
	} else {
		inspect := refreshAndInspect(ctx)
		if okVal, _ := inspect["ok"].(bool); !okVal && !force {
			return 503, inspect
		}
		staleCnt, _ = inspect["stale_count"].(int)
		busyCnt, _ = inspect["hub_busy_count"].(int)
		syncedCnt, _ = inspect["synced"].(int)
		if staleCnt == 0 && !reloadAnyway && !force {
			action := "noop"
			if syncedCnt > 0 {
				action = "synced"
			}
			return 200, map[string]any{"ok": true, "action": action, "synced": syncedCnt, "stale_count": 0, "hub_busy_count": busyCnt}
		}
		if busyCnt > 0 && !force {
			return 409, map[string]any{"ok": false, "action": "confirm_required", "requires_restart": true, "reason": "hub_busy", "synced": syncedCnt, "stale_count": staleCnt, "hub_busy_count": busyCnt}
		}
		if !confirmRestart && !force {
			return 409, map[string]any{"ok": false, "action": "confirm_required", "requires_restart": true, "reason": "restart_confirm_required", "synced": syncedCnt, "stale_count": staleCnt, "hub_busy_count": busyCnt}
		}
	}
	if cd > 0 {
		return 429, map[string]any{"ok": false, "reason": "cooldown", "cooldown_remaining_secs": cd}
	}
	ok, reason, cooldown := requestRestart()
	if !ok {
		if reason == "cooldown" {
			return 429, map[string]any{"ok": false, "reason": "cooldown", "cooldown_remaining_secs": cooldown}
		}
		if reason == "restarting" {
			return 409, map[string]any{"ok": false, "action": "restarting", "reason": "restarting", "reloading": true}
		}
		return 503, map[string]any{"ok": false, "reason": reason}
	}
	return 202, map[string]any{"ok": true, "action": "restarting", "synced": syncedCnt, "stale_count": staleCnt}
}

func buildHandoffRunArgs(baseArgs []string, paths *config.ResolvedPaths, req *service.RestartRequest) []string {
	// Preserve every runtime flag from baseArgs (--home, --log-file, --log-level, --debug, --run-dir,
	// --cache-dir, --agy-bin, --hub-port, --proxy-port, --proxy-host, etc.) and only override fields in req.
	overrideVal := map[string]string{}
	if req != nil {
		if req.LaunchMode != "" {
			overrideVal["--launch-mode"] = req.LaunchMode
		}
		if req.HubPort > 0 {
			overrideVal["--hub-port"] = fmt.Sprintf("%d", req.HubPort)
		}
		if req.ProxyPort > 0 {
			overrideVal["--proxy-port"] = fmt.Sprintf("%d", req.ProxyPort)
		}
		if req.ProxyHost != "" {
			overrideVal["--proxy-host"] = req.ProxyHost
		}
	}

	valFlags := map[string]bool{
		"--config": true, "-c": true, "--home": true, "--log-file": true,
		"--log-level": true, "--run-dir": true, "--cache-dir": true, "--agy-bin": true,
		"--launch-mode": true, "--hub-port": true,
		"--proxy-port": true, "--proxy-host": true,
	}

	if len(baseArgs) == 0 {
		baseArgs = []string{"run", "--daemon"}
		if st, err := os.Stat(paths.ConfigFile); err == nil && !st.IsDir() {
			baseArgs = append(baseArgs, "--config", paths.ConfigFile)
		}
	}

	out := make([]string, 0, len(baseArgs)+7)
	seen := map[string]bool{}
	hasNoProbe := false
	hasDaemon := false
	for i := 0; i < len(baseArgs); i++ {
		tok := baseArgs[i]
		// Self-handoff (`restart` / `upgrade`) is an active warm restart, never an OS boot autostart.
		if tok == "--autostart" || strings.HasPrefix(tok, "--autostart=") {
			continue
		}
		if tok == "--daemon" {
			hasDaemon = true
		} else if strings.HasPrefix(tok, "--daemon=") {
			// Self-handoff always spawns a detached daemon; normalize --daemon=false to --daemon.
			v := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(tok, "--daemon=")))
			if v == "false" || v == "0" {
				continue
			}
			hasDaemon = true
		}
		if tok == "--no-probe" || strings.HasPrefix(tok, "--no-probe=") {
			curVal := true
			if strings.HasPrefix(tok, "--no-probe=") {
				v := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(tok, "--no-probe=")))
				curVal = v != "false" && v != "0"
			}
			if req != nil && req.NoProbe != nil {
				if *req.NoProbe {
					out = append(out, "--no-probe")
					hasNoProbe = true
				}
				continue
			}
			if curVal {
				out = append(out, "--no-probe")
				hasNoProbe = true
			}
			continue
		}
		if eqIdx := strings.IndexByte(tok, '='); eqIdx > 0 {
			flagName := tok[:eqIdx]
			if valFlags[flagName] {
				if rep, ok := overrideVal[flagName]; ok {
					out = append(out, flagName, rep)
					seen[flagName] = true
				} else {
					out = append(out, flagName, tok[eqIdx+1:])
				}
				continue
			}
		}
		if valFlags[tok] && i+1 < len(baseArgs) {
			if rep, ok := overrideVal[tok]; ok {
				out = append(out, tok, rep)
				seen[tok] = true
			} else {
				out = append(out, tok, baseArgs[i+1])
			}
			i++
			continue
		}
		out = append(out, tok)
	}
	for _, k := range []string{"--launch-mode", "--hub-port", "--proxy-port", "--proxy-host"} {
		if rep, ok := overrideVal[k]; ok && !seen[k] {
			out = append(out, k, rep)
		}
	}
	if !hasDaemon {
		out = append(out, "--daemon")
	}
	if req != nil && req.NoProbe != nil && *req.NoProbe && !hasNoProbe {
		out = append(out, "--no-probe")
	}
	return out
}
