//go:build !windows

package service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/hughcube/agy-hub/internal/config"
)

// InstanceLock holds a non-blocking exclusive flock on lockPath.
type InstanceLock struct {
	path string
	f    *os.File
}

func AcquireInstanceLock(lockPath string) (*InstanceLock, error) {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("instance lock already held: %w", err)
	}
	return &InstanceLock{path: lockPath, f: f}, nil
}

func (l *InstanceLock) Release() {
	if l == nil || l.f == nil {
		return
	}
	_ = unix.Flock(int(l.f.Fd()), unix.LOCK_UN)
	_ = l.f.Close()
	l.f = nil
}

func IsLockHeld(lockPath string) bool {
	lk, err := AcquireInstanceLock(lockPath)
	if err != nil {
		return true
	}
	lk.Release()
	return false
}

func startDetachedProcess(exe string, args []string, errLogFile string) (int, error) {
	errF, err := openAppendNoSymlink(errLogFile)
	if err != nil {
		return 0, err
	}
	defer errF.Close()

	cmd := exec.Command(exe, args...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = errF
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	return pid, nil
}

func macosPlistPath(paths *config.ResolvedPaths) string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "LaunchAgents", paths.MacOSLabel+".plist")
}

func linuxUnitPath(paths *config.ResolvedPaths) string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "systemd", "user", paths.LinuxServiceName)
}

func escapeXML(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}

func escapeSystemdArg(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	s = strings.ReplaceAll(s, `$`, `$$`)
	s = strings.ReplaceAll(s, `%`, `%%`)
	if strings.ContainsAny(s, " \t") {
		return `"` + s + `"`
	}
	return s
}

func RegisterAutostart(paths *config.ResolvedPaths, exe string, extraArgs []string) (string, error) {
	if runtime.GOOS == "darwin" {
		plistPath := macosPlistPath(paths)
		if err := os.MkdirAll(filepath.Dir(plistPath), 0o755); err != nil {
			return "", err
		}
		var progArgs strings.Builder
		progArgs.WriteString("    <string>" + escapeXML(exe) + "</string>\n")
		for _, a := range extraArgs {
			progArgs.WriteString("    <string>" + escapeXML(a) + "</string>\n")
		}
		plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
%s  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>StandardErrorPath</key>
  <string>%s</string>
</dict>
</plist>
`, escapeXML(paths.MacOSLabel), progArgs.String(), escapeXML(paths.ErrLogFile))
		if err := os.WriteFile(plistPath, []byte(plist), 0o644); err != nil {
			return "", err
		}
		_ = exec.Command("launchctl", "unload", plistPath).Run()
		if out, err := exec.Command("launchctl", "load", "-w", plistPath).CombinedOutput(); err != nil {
			return plistPath, fmt.Errorf("launchctl load failed: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return plistPath, nil
	}

	// Linux systemd --user
	unitPath := linuxUnitPath(paths)
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
		return "", err
	}
	parts := []string{escapeSystemdArg(exe)}
	for _, a := range extraArgs {
		parts = append(parts, escapeSystemdArg(a))
	}
	unit := fmt.Sprintf(`[Unit]
Description=Antigravity Hub Proxy & Tunnel Daemon (%s)
After=network-online.target

[Service]
Type=simple
ExecStart=%s
Restart=on-failure
RestartSec=5s
KillMode=process
StandardOutput=null
StandardError=journal

[Install]
WantedBy=default.target
`, paths.ProfileID, strings.Join(parts, " "))
	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
		return "", err
	}
	_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
	if out, err := exec.Command("systemctl", "--user", "enable", "--now", paths.LinuxServiceName).CombinedOutput(); err != nil {
		return unitPath, fmt.Errorf("systemctl enable failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return unitPath, nil
}

func UnregisterAutostart(paths *config.ResolvedPaths) (bool, error) {
	if runtime.GOOS == "darwin" {
		p := macosPlistPath(paths)
		if _, err := os.Stat(p); err != nil {
			return false, nil
		}
		_ = exec.Command("launchctl", "unload", "-w", p).Run()
		return true, os.Remove(p)
	}
	p := linuxUnitPath(paths)
	if _, err := os.Stat(p); err != nil {
		return false, nil
	}
	_ = exec.Command("systemctl", "--user", "disable", "--now", paths.LinuxServiceName).Run()
	err := os.Remove(p)
	_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
	return true, err
}

func GetAutostartStatus(paths *config.ResolvedPaths) (bool, string) {
	if runtime.GOOS == "darwin" {
		p := macosPlistPath(paths)
		if _, err := os.Stat(p); err == nil {
			return true, p
		}
		return false, ""
	}
	p := linuxUnitPath(paths)
	if _, err := os.Stat(p); err == nil {
		return true, p
	}
	return false, ""
}

func stopManagedAutostartService(paths *config.ResolvedPaths) {
	if runtime.GOOS == "darwin" {
		uid := fmt.Sprintf("%d", os.Getuid())
		_ = exec.Command("launchctl", "bootout", fmt.Sprintf("gui/%s/%s", uid, paths.MacOSLabel)).Run()
	} else if runtime.GOOS == "linux" {
		_ = exec.Command("systemctl", "--user", "stop", paths.LinuxServiceName).Run()
	}
}

func EnableVTMode() {}
