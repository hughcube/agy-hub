//go:build !windows

package procutil

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func runPS(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ps", args...)
	// Strip inherited LC_ALL/LC_CTYPE before setting UTF-8 so libc getenv() does not match an earlier non-UTF-8 entry.
	baseEnv := os.Environ()
	filtered := make([]string, 0, len(baseEnv)+2)
	for _, kv := range baseEnv {
		if strings.HasPrefix(kv, "LC_ALL=") || strings.HasPrefix(kv, "LC_CTYPE=") {
			continue
		}
		filtered = append(filtered, kv)
	}
	cmd.Env = append(filtered, "LC_ALL=en_US.UTF-8", "LC_CTYPE=UTF-8")
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// IsPIDAlive checks whether pid exists and is not a zombie on POSIX.
func IsPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := unix.Kill(pid, 0)
	if err != nil && err != unix.EPERM {
		return false
	}
	if runtime.GOOS == "linux" {
		if st := linuxProcState(pid); st == "Z" || st == "X" {
			return false
		}
	} else if runtime.GOOS == "darwin" {
		out, err := runPS("-o", "stat=", "-p", strconv.Itoa(pid))
		if err != nil {
			// Fall back to kill(pid, 0) on any ps error (e.g., timeout under load or missing ps)
			// so a transient ps failure never misreports a live process as exited.
			kerr := unix.Kill(pid, 0)
			return kerr == nil || kerr == unix.EPERM
		}
		st := strings.TrimSpace(out)
		if st == "" || strings.HasPrefix(st, "Z") {
			return false
		}
	}
	return true
}

func linuxProcStatFields(pid int) []string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return nil
	}
	s := string(b)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 >= len(s) {
		return nil
	}
	return strings.Fields(s[idx+2:])
}

func linuxProcState(pid int) string {
	fields := linuxProcStatFields(pid)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// GetPIDCreateTime returns a stable creation-time fingerprint on Linux/macOS.
func GetPIDCreateTime(pid int) string {
	if pid <= 0 {
		return ""
	}
	if runtime.GOOS == "linux" {
		fields := linuxProcStatFields(pid)
		// After ') ', field[0]=state, field[1]=ppid, ..., field[19]=starttime (22nd field overall).
		if len(fields) > 19 {
			return "linux:" + fields[19]
		}
		return ""
	}
	if runtime.GOOS == "darwin" {
		out, err := runPS("-ww", "-o", "lstart=", "-p", strconv.Itoa(pid))
		if err != nil {
			return ""
		}
		s := strings.TrimSpace(out)
		if s != "" {
			return "darwin:" + s
		}
	}
	return ""
}

// GetProcessIdentity queries executable path, command line, and creation time on Linux/macOS.
func GetProcessIdentity(pid int) *ProcessIdentity {
	if pid <= 0 || !IsPIDAlive(pid) {
		return nil
	}
	ctime := GetPIDCreateTime(pid)
	if runtime.GOOS == "linux" {
		exePath, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		exePath = strings.TrimSuffix(exePath, " (deleted)")
		rawCmd, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		parts := bytes.Split(rawCmd, []byte{0})
		args := make([]string, 0, len(parts))
		for _, p := range parts {
			if len(p) > 0 {
				args = append(args, string(p))
			}
		}
		if exePath == "" && len(args) > 0 {
			exePath = strings.TrimSuffix(args[0], " (deleted)")
		}
		return &ProcessIdentity{
			PID:        pid,
			ExePath:    exePath,
			ExeName:    normalizeExeName(exePath),
			Cmdline:    strings.Join(args, " "),
			Args:       args,
			CreateTime: ctime,
		}
	}
	// Pass -ww so BSD/Darwin ps does not truncate args=/comm= at 79 columns when stdout is not a TTY.
	commOut, err := runPS("-ww", "-p", strconv.Itoa(pid), "-o", "comm=")
	if err != nil {
		return nil
	}
	argsOut, err := runPS("-ww", "-p", strconv.Itoa(pid), "-o", "args=")
	if err != nil {
		return nil
	}
	exePath := strings.TrimSpace(commOut)
	cmdline := strings.TrimSpace(argsOut)
	if exePath == "" && cmdline != "" {
		if fields := strings.Fields(cmdline); len(fields) > 0 {
			exePath = fields[0]
		}
	}
	return &ProcessIdentity{
		PID:        pid,
		ExePath:    exePath,
		ExeName:    normalizeExeName(exePath),
		Cmdline:    cmdline,
		CreateTime: ctime,
	}
}

func parentPID(pid int) int {
	if pid <= 1 {
		return 0
	}
	if runtime.GOOS == "linux" {
		fields := linuxProcStatFields(pid)
		if len(fields) > 1 {
			if p, err := strconv.Atoi(fields[1]); err == nil {
				return p
			}
		}
		return 0
	}
	out, err := runPS("-p", strconv.Itoa(pid), "-o", "ppid=")
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil {
		return 0
	}
	return p
}

// IsInsideProcessTree reports whether current process is a descendant of any target PID.
func IsInsideProcessTree(targetPIDs ...int) bool {
	targets := make(map[int]bool, len(targetPIDs))
	for _, p := range targetPIDs {
		if p > 0 {
			targets[p] = true
		}
	}
	if len(targets) == 0 {
		return false
	}
	cur := os.Getpid()
	visited := map[int]bool{}
	for depth := 0; depth < 256 && cur > 1; depth++ {
		if targets[cur] {
			return true
		}
		if visited[cur] {
			break
		}
		visited[cur] = true
		ppid := parentPID(cur)
		if ppid <= 1 || ppid == cur {
			break
		}
		cur = ppid
	}
	return false
}

// KillProcessTree safely terminates pid (and its process group only when pid is an isolated group leader).
func KillProcessTree(pid int) {
	KillProcessTreeVerified(pid, "")
}

// KillProcessTreeVerified terminates pid (and its isolated process group) while guarding SIGKILL
// against PID/PGID reuse using expectedCTime when provided.
func KillProcessTreeVerified(pid int, expectedCTime string) {
	if pid <= 0 {
		return
	}
	if expectedCTime != "" && !PIDMatchesCreateTime(pid, expectedCTime) {
		return
	}
	pgid, err := unix.Getpgid(pid)
	if err != nil {
		return
	}
	selfPgid := unix.Getpgrp()
	if pgid == pid && pgid != selfPgid {
		_ = unix.Kill(-pid, unix.SIGTERM)
		deadline := time.Now().Add(1 * time.Second)
		for time.Now().Before(deadline) && IsPIDAlive(pid) {
			if expectedCTime != "" && !PIDMatchesCreateTime(pid, expectedCTime) {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		// Only escalate to SIGKILL on the process group if the original leader is still alive with the same identity,
		// preventing SIGKILL against a newly reused PGID after pid was reaped.
		if expectedCTime != "" {
			if !PIDMatchesCreateTime(pid, expectedCTime) {
				return
			}
		} else if !IsPIDAlive(pid) {
			return
		}
		_ = unix.Kill(-pid, unix.SIGKILL)
		return
	}
	_ = unix.Kill(pid, unix.SIGTERM)
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && IsPIDAlive(pid) {
		if expectedCTime != "" && !PIDMatchesCreateTime(pid, expectedCTime) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	if expectedCTime != "" {
		if !PIDMatchesCreateTime(pid, expectedCTime) {
			return
		}
	} else if !IsPIDAlive(pid) {
		return
	}
	_ = unix.Kill(pid, unix.SIGKILL)
}
