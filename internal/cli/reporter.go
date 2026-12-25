package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/mattn/go-isatty"

	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/service"
)

// Reporter renders structured lifecycle progress, summary cards, and diagnostic tail logs.
type Reporter struct {
	out   io.Writer
	errW  io.Writer
	quiet bool
	asJS  bool
	color bool
	start time.Time
}

func NewReporter(quiet, asJSON bool) *Reporter {
	isTTY := isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd())
	useColor := isTTY && !asJSON && os.Getenv("NO_COLOR") == ""
	if useColor && !service.EnableVTMode() {
		useColor = false
	}
	return &Reporter{
		out:   os.Stdout,
		errW:  os.Stderr,
		quiet: quiet,
		asJS:  asJSON,
		color: useColor,
		start: time.Now(),
	}
}

func (r *Reporter) c(code, text string) string {
	if !r.color {
		return text
	}
	return "\033[" + code + "m" + text + "\033[0m"
}

func (r *Reporter) elapsed() string {
	return fmt.Sprintf("%4.1fs", time.Since(r.start).Seconds())
}

func (r *Reporter) OnProgress(ev service.ProgressEvent) {
	if r.quiet || r.asJS {
		return
	}
	d := ev.Data
	ts := r.c("2", "["+r.elapsed()+"]")
	switch ev.Stage {
	case "stop_not_running":
		fmt.Fprintf(r.out, "%s %s agy-hub is not running\n", ts, r.c("33", "•"))
	case "stop_signal_sent":
		extra := ""
		if hp, ok := d["hub_pid"].(int); ok && hp > 0 {
			extra += fmt.Sprintf(", hub=%d", hp)
		}
		if sp, ok := d["ssh_pid"].(int); ok && sp > 0 {
			extra += fmt.Sprintf(", ssh=%d", sp)
		}
		fmt.Fprintf(r.out, "%s %s stopping agy-hub (PID %v%s)...\n", ts, r.c("36", "→"), d["pid"], extra)
	case "stop_force_kill":
		fmt.Fprintf(r.out, "%s %s graceful stop timed out; force-killing PID %v...\n", ts, r.c("33", "!"), d["pid"])
	case "stop_done":
		if fk, _ := d["force_killed"].(bool); fk {
			fmt.Fprintf(r.out, "%s %s stopped PID %v (forced)\n", ts, r.c("33", "✓"), d["pid"])
		} else {
			fmt.Fprintf(r.out, "%s %s stopped PID %v cleanly\n", ts, r.c("32", "✓"), d["pid"])
		}
	case "self_restart_queued":
		logPath, _ := d["log_file"].(string)
		if logPath != "" {
			fmt.Fprintf(r.out, "%s %s in-tree restart queued; daemon will self-handoff shortly (log: %s)\n", ts, r.c("36", "↻"), logPath)
		} else {
			fmt.Fprintf(r.out, "%s %s in-tree restart queued; daemon will self-handoff shortly\n", ts, r.c("36", "↻"))
		}
	case "config_validated":
		fmt.Fprintf(r.out, "%s %s config validated (mode=%v)\n", ts, r.c("32", "✓"), d["mode"])
	case "daemon_spawned":
		fmt.Fprintf(r.out, "%s %s daemon spawned (PID %v)\n", ts, r.c("32", "✓"), d["pid"])
	case "probe_skipped":
		fmt.Fprintf(r.out, "%s %s network probe skipped\n", ts, r.c("2", "•"))
	case "probe_progress":
		errStr, _ := d["last_error"].(string)
		if errStr != "" {
			fmt.Fprintf(r.out, "%s %s network probe %v/%v (retrying: %s)\n", ts, r.c("33", "…"), d["streak"], d["required"], errStr)
		} else {
			fmt.Fprintf(r.out, "%s %s network probe %v/%v\n", ts, r.c("36", "…"), d["streak"], d["required"])
		}
	case "probe_passed":
		if pt, _ := d["proceed_on_timeout"].(bool); pt {
			fmt.Fprintf(r.out, "%s %s network probe timed out; proceeding per on_timeout=proceed (%v/%v)\n", ts, r.c("33", "!"), d["streak"], d["required"])
		} else {
			fmt.Fprintf(r.out, "%s %s network stable (%v/%v)\n", ts, r.c("32", "✓"), d["streak"], d["required"])
		}
	case "hub_starting":
		fmt.Fprintf(r.out, "%s %s starting agy --hub (PID %v)...\n", ts, r.c("36", "→"), d["agy_pid"])
	case "hub_ready":
		ver, _ := d["version"].(string)
		if ver != "" {
			fmt.Fprintf(r.out, "%s %s agy --hub ready (PID %v, port %v, v%s)\n", ts, r.c("32", "✓"), d["agy_pid"], d["port"], ver)
		} else {
			fmt.Fprintf(r.out, "%s %s agy --hub ready (PID %v, port %v)\n", ts, r.c("32", "✓"), d["agy_pid"], d["port"])
		}
	case "proxy_ready":
		fmt.Fprintf(r.out, "%s %s reverse proxy ready (http://%v:%v/)\n", ts, r.c("32", "✓"), d["host"], d["port"])
	case "tunnel_ready":
		fmt.Fprintf(r.out, "%s %s SSH tunnel connected (%v -> %v:%v)\n", ts, r.c("32", "✓"), d["backend"], d["host"], d["remote_port"])
	case "tunnel_pending":
		fmt.Fprintf(r.out, "%s %s SSH tunnel still connecting (%v, state=%v)\n", ts, r.c("33", "…"), d["backend"], d["state"])
	}
}

func (r *Reporter) buildStartPayload(cfg *config.Config, paths *config.ResolvedPaths, res *service.StartResult) map[string]any {
	payload := map[string]any{
		"action":          "start",
		"ok":              res.OK,
		"already_running": res.Already,
		"daemon_pid":      res.DaemonPID,
		"elapsed_secs":    round1(res.Elapsed),
		"launch_mode":     cfg.LaunchMode,
		"hub_url":         fmt.Sprintf("http://%s/", config.FormatHostPort(cfg.HubHost, cfg.HubPort)),
		"log_file":        paths.LogFile,
		"config_file":     paths.ConfigFile,
	}
	if cfg.ProxyEnabled() {
		payload["proxy_url"] = fmt.Sprintf("http://%s/", config.FormatHostPort(cfg.ProxyHost, cfg.ProxyPort))
	}
	if cfg.PublicURL != "" {
		payload["public_url"] = config.RedactSecrets(cfg.PublicURL)
	}
	if res.State != nil {
		payload["state"] = res.State
	}
	if !res.OK {
		payload["error"] = res.Error
		logs, errLogs := service.ReadDiagnosticLogs(paths)
		payload["recent_logs"] = logs
		payload["recent_err_logs"] = errLogs
	}
	return payload
}

func (r *Reporter) RenderStartSummary(cfg *config.Config, paths *config.ResolvedPaths, res *service.StartResult) {
	if r.asJS {
		b, _ := json.MarshalIndent(r.buildStartPayload(cfg, paths, res), "", "  ")
		fmt.Fprintln(r.out, string(b))
		return
	}

	if !res.OK {
		r.RenderFailure("start failed: "+res.Error, paths)
		return
	}

	if r.quiet {
		hubPID := 0
		if res.State != nil {
			hubPID = res.State.AgyPID
		}
		if res.Already {
			fmt.Fprintf(r.out, "agy-hub already running (daemon PID: %d, hub PID: %d, log: %s)\n", res.DaemonPID, hubPID, paths.LogFile)
		} else {
			fmt.Fprintf(r.out, "agy-hub ready (daemon PID: %d, hub PID: %d, port: %d, log: %s)\n", res.DaemonPID, hubPID, cfg.HubPort, paths.LogFile)
		}
		return
	}

	header := fmt.Sprintf("agy-hub ready (%.1fs)", res.Elapsed)
	if res.Already {
		header = "agy-hub already running"
	}
	fmt.Fprintf(r.out, "\n%s %s\n", r.c("1;32", "●"), r.c("1", header))

	var urls []string
	if cfg.PublicURL != "" {
		urls = append(urls, config.RedactSecrets(cfg.PublicURL))
	}
	if cfg.ProxyEnabled() {
		urls = append(urls, fmt.Sprintf("http://%s/ (proxy)", config.FormatHostPort(cfg.ProxyHost, cfg.ProxyPort)))
	}
	urls = append(urls, fmt.Sprintf("http://%s/ (hub)", config.FormatHostPort(cfg.HubHost, cfg.HubPort)))
	fmt.Fprintf(r.out, "  %-10s %s\n", "Access:", strings.Join(urls, "  |  "))

	var procs []string
	procs = append(procs, fmt.Sprintf("daemon=%d", res.DaemonPID))
	if res.State != nil {
		if res.State.AgyPID > 0 {
			ver := ""
			if res.State.AgyServerVersion != "" {
				ver = " v" + res.State.AgyServerVersion
			}
			procs = append(procs, fmt.Sprintf("hub=%d%s", res.State.AgyPID, ver))
		}
		if cfg.TunnelEnabled() {
			if res.State.SSHPID > 0 {
				procs = append(procs, fmt.Sprintf("ssh=%d(%s/%s)", res.State.SSHPID, res.State.SSHBackend, res.State.SSHState))
			} else {
				procs = append(procs, fmt.Sprintf("ssh=%s(%s)", res.State.SSHBackend, res.State.SSHState))
			}
		}
	}
	fmt.Fprintf(r.out, "  %-10s %s\n", "Process:", strings.Join(procs, ", "))
	hubMode := cfg.Hub.Mode
	if hubMode == "" {
		hubMode = "default"
	}
	syncDesc := "off"
	if cfg.Sync.Enabled && cfg.Sync.IntervalSecs > 0 {
		syncDesc = fmt.Sprintf("%.1fs", cfg.Sync.IntervalSecs)
	}
	fmt.Fprintf(r.out, "  %-10s mode=%s, hub_mode=%s, perm=%s, sync=%s\n", "Runtime:", cfg.LaunchMode, hubMode, cfg.Hub.PermissionMode, syncDesc)
	fmt.Fprintf(r.out, "  %-10s %s\n", "Config:", paths.ConfigFile)
	fmt.Fprintf(r.out, "  %-10s %s\n", "Log:", paths.LogFile)
}

func (r *Reporter) RenderRestartSummary(cfg *config.Config, paths *config.ResolvedPaths, stopRes *service.StopResult, startRes *service.StartResult) {
	if r.asJS {
		payload := map[string]any{
			"action": "restart",
			"ok":     stopRes.OK && (startRes != nil && startRes.OK),
			"stop":   stopRes,
		}
		if startRes != nil {
			payload["summary"] = r.buildStartPayload(cfg, paths, startRes)
			if !startRes.OK && startRes.Error != "" {
				payload["error"] = startRes.Error
			}
		} else if !stopRes.OK && stopRes.Error != "" {
			payload["error"] = stopRes.Error
		}
		b, _ := json.MarshalIndent(payload, "", "  ")
		fmt.Fprintln(r.out, string(b))
		return
	}
	if !stopRes.OK {
		r.RenderFailure("restart aborted; stop failed: "+stopRes.Error, paths)
		return
	}
	if startRes != nil {
		r.RenderStartSummary(cfg, paths, startRes)
	}
}

func (r *Reporter) RenderStopSummary(res *service.StopResult) {
	if r.asJS {
		b, _ := json.MarshalIndent(map[string]any{
			"action":       "stop",
			"ok":           res.OK,
			"was_running":  res.WasRunning,
			"pid":          res.PID,
			"force_killed": res.ForceKilled,
			"elapsed_secs": round1(res.Elapsed),
			"error":        res.Error,
		}, "", "  ")
		fmt.Fprintln(r.out, string(b))
		return
	}
	if !res.OK {
		fmt.Fprintf(r.errW, "%s stop failed: %s\n", r.c("1;31", "✗"), res.Error)
		return
	}
	if !res.WasRunning {
		if r.quiet {
			fmt.Fprintln(r.out, "agy-hub not running")
		} else {
			fmt.Fprintf(r.out, "%s agy-hub was not running\n", r.c("33", "•"))
		}
		return
	}
	mode := "cleanly"
	if res.ForceKilled {
		mode = "forced"
	}
	if r.quiet {
		fmt.Fprintf(r.out, "agy-hub stopped %s (PID: %d)\n", mode, res.PID)
	} else {
		fmt.Fprintf(r.out, "\n%s agy-hub stopped %s (PID %d, %.1fs)\n", r.c("1;32", "●"), mode, res.PID, res.Elapsed)
	}
}

func (r *Reporter) RenderFailure(msg string, paths *config.ResolvedPaths) {
	if r.asJS {
		logs, errLogs := service.ReadDiagnosticLogs(paths)
		b, _ := json.MarshalIndent(map[string]any{
			"ok":              false,
			"error":           msg,
			"log_file":        paths.LogFile,
			"recent_logs":     logs,
			"recent_err_logs": errLogs,
		}, "", "  ")
		fmt.Fprintln(r.out, string(b))
		return
	}
	fmt.Fprintf(r.errW, "%s %s\n", r.c("1;31", "✗"), msg)
	logs, errLogs := service.ReadDiagnosticLogs(paths)
	if len(logs) > 0 {
		fmt.Fprintf(r.errW, "\nRecent log (%s):\n", paths.LogFile)
		for _, ln := range logs {
			fmt.Fprintf(r.errW, "  %s\n", ln)
		}
	}
	if len(errLogs) > 0 {
		fmt.Fprintf(r.errW, "\nRecent stderr (%s):\n", paths.ErrLogFile)
		for _, ln := range errLogs {
			fmt.Fprintf(r.errW, "  %s\n", ln)
		}
	}
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10.0
}
