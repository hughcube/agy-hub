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
	if useColor {
		service.EnableVTMode()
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
		fmt.Fprintf(r.out, "%s %s stopping agy-hub (PID %v)...\n", ts, r.c("36", "→"), d["pid"])
	case "stop_force_kill":
		fmt.Fprintf(r.out, "%s %s graceful stop timed out; force-killing PID %v...\n", ts, r.c("33", "!"), d["pid"])
	case "stop_done":
		if fk, _ := d["force_killed"].(bool); fk {
			fmt.Fprintf(r.out, "%s %s stopped PID %v (forced)\n", ts, r.c("33", "✓"), d["pid"])
		} else {
			fmt.Fprintf(r.out, "%s %s stopped PID %v cleanly\n", ts, r.c("32", "✓"), d["pid"])
		}
	case "self_restart_queued":
		fmt.Fprintf(r.out, "%s %s in-tree restart queued; daemon will self-handoff shortly\n", ts, r.c("36", "↻"))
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
		fmt.Fprintf(r.out, "%s %s network stable (%v/%v)\n", ts, r.c("32", "✓"), d["streak"], d["required"])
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

func (r *Reporter) RenderStartSummary(cfg *config.Config, paths *config.ResolvedPaths, res *service.StartResult) {
	if r.asJS {
		payload := map[string]any{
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
		b, _ := json.MarshalIndent(payload, "", "  ")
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
			procs = append(procs, fmt.Sprintf("ssh=%s(%s)", res.State.SSHBackend, res.State.SSHState))
		}
	}
	fmt.Fprintf(r.out, "  %-10s %s\n", "Process:", strings.Join(procs, ", "))
	fmt.Fprintf(r.out, "  %-10s mode=%s, perm=%s, sync=%v\n", "Runtime:", cfg.LaunchMode, cfg.Hub.PermissionMode, cfg.Sync.Enabled)
	fmt.Fprintf(r.out, "  %-10s %s\n", "Config:", paths.ConfigFile)
	fmt.Fprintf(r.out, "  %-10s %s\n", "Log:", paths.LogFile)
}

func (r *Reporter) RenderStopSummary(res *service.StopResult) {
	if r.asJS {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(r.out, string(b))
		return
	}
	if !res.WasRunning {
		if r.quiet {
			fmt.Fprintln(r.out, "agy-hub not running")
		}
		return
	}
	if r.quiet {
		mode := "cleanly"
		if res.ForceKilled {
			mode = "forced"
		}
		fmt.Fprintf(r.out, "agy-hub stopped %s (PID: %d)\n", mode, res.PID)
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
