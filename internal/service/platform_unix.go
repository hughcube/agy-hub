//go:build !windows

package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode"

	"golang.org/x/sys/unix"

	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/fsguard"
)

// DetachConsoleForDaemon is a no-op on POSIX platforms.
func DetachConsoleForDaemon() {}

func isUnsafeLink(path string) bool {
	return fsguard.IsUnsafeLink(path, false)
}

// InstanceLock holds a non-blocking exclusive flock on lockPath.
type InstanceLock struct {
	path string
	f    *os.File
}

func AcquireInstanceLock(lockPath string) (*InstanceLock, error) {
	dir := filepath.Dir(lockPath)
	if isSymlink(dir) {
		return nil, fmt.Errorf("refusing to lock under symlink directory: %s", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if isUnsafeLink(lockPath) {
		return nil, fmt.Errorf("refusing to lock symlink: %s", lockPath)
	}
	fd, err := syscall.Open(lockPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || (st.Mode&syscall.S_IFMT) != syscall.S_IFREG {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("refusing to lock non-regular file: %s", lockPath)
	}
	f := os.NewFile(uintptr(fd), lockPath)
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
	fi, err := os.Lstat(lockPath)
	if err != nil || isUnsafeLink(lockPath) || !fi.Mode().IsRegular() {
		return false
	}
	fd, err := syscall.Open(lockPath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || (st.Mode&syscall.S_IFMT) != syscall.S_IFREG {
		return false
	}
	// Use a shared non-blocking lock probe so concurrent readers/status checks never contend with each other.
	if err := unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB); err != nil {
		return errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN)
	}
	_ = unix.Flock(fd, unix.LOCK_UN)
	return false
}

func openAppendNoFollow(path string) (*os.File, error) {
	if isUnsafeLink(path) {
		return nil, fmt.Errorf("refusing symlink or unsafe ancestor path: %s", path)
	}
	fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_WRONLY|syscall.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || (st.Mode&syscall.S_IFMT) != syscall.S_IFREG {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("refusing to append to non-regular file: %s", path)
	}
	return os.NewFile(uintptr(fd), path), nil
}

// OpenReadOnlyShareDelete opens a regular non-symlink file for reading without blocking rotation.
func OpenReadOnlyShareDelete(path string) (*os.File, error) {
	if isUnsafeLink(path) {
		return nil, fmt.Errorf("refusing symlink or unsafe ancestor path: %s", path)
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || (st.Mode&syscall.S_IFMT) != syscall.S_IFREG {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("refusing non-regular file: %s", path)
	}
	return os.NewFile(uintptr(fd), path), nil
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

func escapeSystemdArg(s string) (string, error) {
	if strings.ContainsAny(s, "\r\n\x00") {
		return "", fmt.Errorf("systemd ExecStart argument cannot contain newlines or NUL: %q", s)
	}
	needsQuote := s == "" || s == ";" || strings.ContainsAny(s, `"'$%`+"`")
	if !needsQuote {
		for _, r := range s {
			if unicode.IsSpace(r) {
				needsQuote = true
				break
			}
		}
	}
	esc := strings.ReplaceAll(s, `\`, `\\`)
	esc = strings.ReplaceAll(esc, `"`, `\"`)
	esc = strings.ReplaceAll(esc, `$`, `$$`)
	esc = strings.ReplaceAll(esc, `%`, `%%`)
	if needsQuote {
		return `"` + esc + `"`, nil
	}
	return esc, nil
}

func RegisterAutostart(paths *config.ResolvedPaths, exe string, extraArgs []string) (string, error) {
	// If a manual daemon is already running for this profile (and we are not inside its tree),
	// stop it cleanly before handing lifecycle ownership to launchd/systemd to prevent an infinite
	// lock-contention crash-restart loop.
	if IsLockHeld(paths.LockFile) {
		if IsInsideDaemonTree(paths) {
			return "", fmt.Errorf("cannot register autostart from inside the running agy-hub daemon tree; run `agy-hub register` from an external terminal")
		}
		res := StopDaemon(paths, 15*time.Second, nil)
		if !res.OK {
			return "", fmt.Errorf("cannot register autostart while existing daemon failed to stop: %s", res.Error)
		}
	}
	if runtime.GOOS == "darwin" {
		plistPath := macosPlistPath(paths)
		if err := os.MkdirAll(filepath.Dir(plistPath), 0o755); err != nil {
			return "", err
		}
		if paths.ErrLogFile != "" {
			_ = os.MkdirAll(filepath.Dir(paths.ErrLogFile), 0o700)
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
		if err := fsguard.AtomicWriteFile(plistPath, []byte(plist), 0o644); err != nil {
			return "", err
		}
		ctxUnload, cancelUnload := context.WithTimeout(context.Background(), 5*time.Second)
		_ = exec.CommandContext(ctxUnload, "launchctl", "unload", plistPath).Run()
		cancelUnload()
		ctxLoad, cancelLoad := context.WithTimeout(context.Background(), 5*time.Second)
		out, err := exec.CommandContext(ctxLoad, "launchctl", "load", "-w", plistPath).CombinedOutput()
		cancelLoad()
		if err != nil {
			return plistPath, fmt.Errorf("launchctl load failed: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return plistPath, nil
	}

	// Linux systemd --user
	if _, err := exec.LookPath("systemctl"); err != nil {
		return "", fmt.Errorf("systemctl not found in PATH: %w", err)
	}
	rawParts := append([]string{exe}, extraArgs...)
	parts := make([]string, 0, len(rawParts))
	for _, a := range rawParts {
		escaped, err := escapeSystemdArg(a)
		if err != nil {
			return "", err
		}
		parts = append(parts, escaped)
	}
	unitPath := linuxUnitPath(paths)
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
		return "", err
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
	if err := fsguard.AtomicWriteFile(unitPath, []byte(unit), 0o644); err != nil {
		return "", err
	}
	ctxReload, cancelReload := context.WithTimeout(context.Background(), 10*time.Second)
	_ = exec.CommandContext(ctxReload, "systemctl", "--user", "daemon-reload").Run()
	cancelReload()
	ctxEnable, cancelEnable := context.WithTimeout(context.Background(), 10*time.Second)
	out, err := exec.CommandContext(ctxEnable, "systemctl", "--user", "enable", "--now", paths.LinuxServiceName).CombinedOutput()
	cancelEnable()
	if err != nil {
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
		ctxUnload, cancelUnload := context.WithTimeout(context.Background(), 5*time.Second)
		_ = exec.CommandContext(ctxUnload, "launchctl", "unload", "-w", p).Run()
		cancelUnload()
		return true, os.Remove(p)
	}
	p := linuxUnitPath(paths)
	if _, err := os.Stat(p); err != nil {
		return false, nil
	}
	ctxDisable, cancelDisable := context.WithTimeout(context.Background(), 10*time.Second)
	_ = exec.CommandContext(ctxDisable, "systemctl", "--user", "disable", "--now", paths.LinuxServiceName).Run()
	cancelDisable()
	err := os.Remove(p)
	ctxReload, cancelReload := context.WithTimeout(context.Background(), 10*time.Second)
	_ = exec.CommandContext(ctxReload, "systemctl", "--user", "daemon-reload").Run()
	cancelReload()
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
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "systemctl", "--user", "is-enabled", paths.LinuxServiceName).Output()
		state := strings.TrimSpace(string(out))
		if err == nil && state != "" {
			return true, fmt.Sprintf("%s (%s)", p, state)
		}
		if state != "" {
			if state == "disabled" || state == "masked" {
				return false, fmt.Sprintf("%s (%s)", p, state)
			}
			return true, fmt.Sprintf("%s (%s)", p, state)
		}
		return true, p
	}
	return false, ""
}

func stopManagedAutostartService(paths *config.ResolvedPaths) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if runtime.GOOS == "darwin" {
		plist := macosPlistPath(paths)
		if fi, err := os.Stat(plist); err == nil && !fi.IsDir() {
			uid := fmt.Sprintf("%d", os.Getuid())
			if err := exec.CommandContext(ctx, "launchctl", "bootout", fmt.Sprintf("gui/%s/%s", uid, paths.MacOSLabel)).Run(); err != nil {
				_ = exec.CommandContext(ctx, "launchctl", "unload", plist).Run()
			}
		}
	} else if runtime.GOOS == "linux" {
		unit := linuxUnitPath(paths)
		if fi, err := os.Stat(unit); err == nil && !fi.IsDir() {
			_ = exec.CommandContext(ctx, "systemctl", "--user", "stop", paths.LinuxServiceName).Run()
		}
	}
}

func EnableVTMode() bool { return true }
