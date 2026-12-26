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
		if pid, ok := d["pid"].(int); ok && pid > 0 {
			fmt.Fprintf(r.out, "%s %s stopping agy-hub (PID %d%s)...\n", ts, r.c("36", "→"), pid, extra)
		} else {
			fmt.Fprintf(r.out, "%s %s stopping agy-hub via stop.flag...\n", ts, r.c("36", "→"))
		}
	case "stop_force_kill":
		fmt.Fprintf(r.out, "%s %s graceful stop timed out; force-killing PID %v...\n", ts, r.c("33", "!"), d["pid"])
	case "stop_done":
		pid, hasPID := d["pid"].(int)
		if fk, _ := d["force_killed"].(bool); fk {
			fmt.Fprintf(r.out, "%s %s stopped PID %v (forced)\n", ts, r.c("33", "✓"), d["pid"])
		} else if hasPID && pid > 0 {
			fmt.Fprintf(r.out, "%s %s stopped PID %d cleanly\n", ts, r.c("32", "✓"), pid)
		} else {
			fmt.Fprintf(r.out, "%s %s stopped cleanly\n", ts, r.c("32", "✓"))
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
		errStr = config.RedactSecrets(errStr)
		meta := formatProbeMeta(d)
		if errStr != "" {
			fmt.Fprintf(r.out, "%s %s network probe %v/%v%s (retrying: %s)\n", ts, r.c("33", "…"), d["streak"], d["required"], meta, errStr)
		} else {
			fmt.Fprintf(r.out, "%s %s network probe %v/%v%s\n", ts, r.c("36", "…"), d["streak"], d["required"], meta)
		}
	case "probe_passed":
		meta := formatProbeMeta(d)
		if pt, _ := d["proceed_on_timeout"].(bool); pt {
			fmt.Fprintf(r.out, "%s %s network probe timed out; proceeding per on_timeout=proceed (%v/%v%s)\n", ts, r.c("33", "!"), d["streak"], d["required"], meta)
		} else {
			fmt.Fprintf(r.out, "%s %s network stable (%v/%v%s)\n", ts, r.c("32", "✓"), d["streak"], d["required"], meta)
		}
	case "hub_starting":
		if pid, ok := d["agy_pid"].(int); ok && pid > 0 {
			fmt.Fprintf(r.out, "%s %s starting agy --hub (PID %d)...\n", ts, r.c("36", "→"), pid)
		} else {
			fmt.Fprintf(r.out, "%s %s starting agy --hub...\n", ts, r.c("36", "→"))
		}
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
		fmt.Fprintf(r.out, "%s %s SSH tunnel ready (%v:%v)\n", ts, r.c("32", "✓"), d["host"], d["remote_port"])
	case "tunnel_pending":
		fmt.Fprintf(r.out, "%s %s SSH tunnel still connecting (state=%v)\n", ts, r.c("33", "…"), d["state"])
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
	if cfg.TunnelEnabled() && cfg.PublicURL != "" {
		payload["public_url"] = config.RedactSecrets(cfg.PublicURL)
	}
	if res.State != nil {
		payload["state"] = res.State
	}
	if !res.OK {
		payload["error"] = config.RedactSecrets(res.Error)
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
		r.RenderFailure("start failed: "+config.RedactSecrets(res.Error), paths)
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
	if cfg.TunnelEnabled() && cfg.PublicURL != "" {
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
			procs = append(procs, fmt.Sprintf("ssh=gossh(%s)", res.State.SSHState))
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
	if stopRes == nil {
		stopRes = &service.StopResult{OK: true}
	}
	if r.asJS {
		redactedStop := *stopRes
		redactedStop.Error = config.RedactSecrets(stopRes.Error)
		payload := map[string]any{
			"action": "restart",
			"ok":     stopRes.OK && (startRes != nil && startRes.OK),
			"stop":   &redactedStop,
		}
		if startRes != nil {
			payload["summary"] = r.buildStartPayload(cfg, paths, startRes)
			if !startRes.OK && startRes.Error != "" {
				payload["error"] = config.RedactSecrets(startRes.Error)
			}
		} else if !stopRes.OK && stopRes.Error != "" {
			payload["error"] = config.RedactSecrets(stopRes.Error)
		}
		b, _ := json.MarshalIndent(payload, "", "  ")
		fmt.Fprintln(r.out, string(b))
		return
	}
	if !stopRes.OK {
		r.RenderFailure("restart aborted; stop failed: "+config.RedactSecrets(stopRes.Error), paths)
		return
	}
	if startRes != nil {
		r.RenderStartSummary(cfg, paths, startRes)
	}
}

func (r *Reporter) RenderStopSummary(res *service.StopResult) {
	if res == nil {
		res = &service.StopResult{OK: true}
	}
	safeErr := config.RedactSecrets(res.Error)
	if r.asJS {
		b, _ := json.MarshalIndent(map[string]any{
			"action":       "stop",
			"ok":           res.OK,
			"was_running":  res.WasRunning,
			"pid":          res.PID,
			"force_killed": res.ForceKilled,
			"elapsed_secs": round1(res.Elapsed),
			"error":        safeErr,
		}, "", "  ")
		fmt.Fprintln(r.out, string(b))
		return
	}
	if !res.OK {
		fmt.Fprintf(r.errW, "%s stop failed: %s\n", r.c("1;31", "✗"), safeErr)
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
		if res.PID > 0 {
			fmt.Fprintf(r.out, "agy-hub stopped %s (PID: %d)\n", mode, res.PID)
		} else {
			fmt.Fprintf(r.out, "agy-hub stopped %s\n", mode)
		}
	} else {
		if res.PID > 0 {
			fmt.Fprintf(r.out, "\n%s agy-hub stopped %s (PID %d, %.1fs)\n", r.c("1;32", "●"), mode, res.PID, res.Elapsed)
		} else {
			fmt.Fprintf(r.out, "\n%s agy-hub stopped %s (%.1fs)\n", r.c("1;32", "●"), mode, res.Elapsed)
		}
	}
}

func (r *Reporter) PrintDiagnosticLogs(paths *config.ResolvedPaths) {
	if paths == nil {
		return
	}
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

func (r *Reporter) RenderFailure(msg string, paths *config.ResolvedPaths) {
	msg = config.RedactSecrets(msg)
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
	r.PrintDiagnosticLogs(paths)
}

func toIntMeta(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	default:
		return 0, false
	}
}

func toFloatMeta(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case *float64:
		if n == nil {
			return 0, false
		}
		return *n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	default:
		return 0, false
	}
}

func formatProbeMeta(d map[string]any) string {
	var parts []string
	if mode, ok := d["mode"].(string); ok && mode != "" {
		parts = append(parts, "mode="+mode)
	}
	if att, ok := toIntMeta(d["attempts"]); ok && att > 0 {
		parts = append(parts, fmt.Sprintf("attempts=%d", att))
	}
	if el, ok := toFloatMeta(d["elapsed_secs"]); ok && el > 0 {
		parts = append(parts, fmt.Sprintf("elapsed=%.1fs", el))
	} else if el, ok := toFloatMeta(d["elapsed"]); ok && el > 0 {
		parts = append(parts, fmt.Sprintf("elapsed=%.1fs", el))
	}
	if lat, ok := toFloatMeta(d["latency_ms"]); ok && lat > 0 {
		parts = append(parts, fmt.Sprintf("latency=%.0fms", lat))
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10.0
}
