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
		st, err := linuxProcState(pid)
		if err != nil {
			if os.IsNotExist(err) {
				return false
			}
			// EACCES (e.g. hidepid=2) cannot be distinguished from live; keep kill(pid, 0) result.
			return true
		}
		if st == "Z" || st == "X" {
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

func linuxProcStatFields(pid int) ([]string, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return nil, err
	}
	s := string(b)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 >= len(s) {
		return nil, nil
	}
	return strings.Fields(s[idx+2:]), nil
}

func linuxProcState(pid int) (string, error) {
	fields, err := linuxProcStatFields(pid)
	if err != nil || len(fields) == 0 {
		return "", err
	}
	return fields[0], nil
}

func normalizeDarwinLstart(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// GetPIDCreateTime returns a stable creation-time fingerprint on Linux/macOS.
func GetPIDCreateTime(pid int) string {
	if pid <= 0 {
		return ""
	}
	if runtime.GOOS == "linux" {
		fields, err := linuxProcStatFields(pid)
		if err != nil {
			return ""
		}
		// After ') ', field[0]=state, field[1]=ppid, ..., field[19]=starttime (22nd field overall).
		if len(fields) > 19 {
			return "linux:" + fields[19]
		}
		return ""
	}
	if runtime.GOOS == "darwin" {
		out, err := runPS("-ww", "-p", strconv.Itoa(pid), "-o", "state=,lstart=")
		if err != nil {
			return ""
		}
		st, lstart, _, ok := parseDarwinStateLstartComm(out)
		if !ok || st == "" || strings.HasPrefix(st, "Z") || lstart == "" {
			return ""
		}
		return "darwin:" + lstart
	}
	return ""
}

// parseDarwinStateLstartComm parses a single line from `ps -ww -p <pid> -o state=,lstart=,comm=`.
// `state` is 1 whitespace-delimited token and `lstart` is 5 fixed tokens (e.g. "Sat Dec 26 17:00:00 2026");
// the remainder preserves spaces in the executable path.
func parseDarwinStateLstartComm(line string) (state, lstart, comm string, ok bool) {
	s := strings.TrimSpace(line)
	if s == "" {
		return "", "", "", false
	}
	tokens := make([]string, 0, 6)
	i := 0
	for len(tokens) < 6 && i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		for i < len(s) && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		tokens = append(tokens, s[start:i])
	}
	if len(tokens) < 6 {
		return "", "", "", false
	}
	state = tokens[0]
	lstart = strings.Join(tokens[1:6], " ")
	comm = strings.TrimSpace(s[i:])
	return state, lstart, comm, true
}

// splitQuotedArgs tokenizes command-line arguments while respecting single/double quotes and backslash escapes.
func splitQuotedArgs(s string) []string {
	var args []string
	var cur strings.Builder
	var quote byte
	inTok := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == '\\' && quote == '"' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				continue
			}
			if ch == quote {
				quote = 0
				continue
			}
			cur.WriteByte(ch)
			continue
		}
		switch ch {
		case ' ', '\t', '\r', '\n':
			if inTok {
				args = append(args, cur.String())
				cur.Reset()
				inTok = false
			}
		case '"', '\'':
			quote = ch
			inTok = true
		case '\\':
			if i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				inTok = true
			}
		default:
			cur.WriteByte(ch)
			inTok = true
		}
	}
	if inTok {
		args = append(args, cur.String())
	}
	if quote != 0 {
		// BSD/macOS `ps -o args=` outputs raw argv joined by spaces without shell escaping;
		// an unbalanced apostrophe/quote (e.g. `/Users/Bob's/repo server`) must not swallow trailing tokens.
		return strings.Fields(s)
	}
	return args
}

// buildDarwinArgs preserves an executable path containing spaces as argv[0] when ps args= starts with exePath.
func buildDarwinArgs(exePath, cmdline string) []string {
	if exePath != "" && strings.HasPrefix(cmdline, exePath) {
		rest := cmdline[len(exePath):]
		if rest == "" {
			return []string{exePath}
		}
		if rest[0] == ' ' || rest[0] == '\t' {
			return append([]string{exePath}, splitQuotedArgs(rest)...)
		}
	}
	return nil
}

// GetProcessIdentity queries executable path, command line, and creation time on Linux/macOS.
func GetProcessIdentity(pid int) *ProcessIdentity {
	if pid <= 0 {
		return nil
	}
	if runtime.GOOS == "linux" {
		if !IsPIDAlive(pid) {
			return nil
		}
		ctime := GetPIDCreateTime(pid)
		exePath, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		exePath = strings.TrimSuffix(exePath, " (deleted)")
		rawCmd, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		trimmedCmd := bytes.TrimSuffix(rawCmd, []byte{0})
		var args []string
		if len(trimmedCmd) > 0 {
			parts := bytes.Split(trimmedCmd, []byte{0})
			args = make([]string, 0, len(parts))
			for _, p := range parts {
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
	// On macOS/BSD, combine state + lstart + comm into a single ps call to reduce fork overhead
	// and narrow the cross-call TOCTOU window, then fetch args=.
	metaOut, err := runPS("-ww", "-p", strconv.Itoa(pid), "-o", "state=,lstart=,comm=")
	if err != nil {
		return nil
	}
	st, lstart, exePath, ok := parseDarwinStateLstartComm(metaOut)
	if !ok || st == "" || strings.HasPrefix(st, "Z") {
		return nil
	}
	ctime := ""
	if runtime.GOOS == "darwin" && lstart != "" {
		ctime = "darwin:" + lstart
	}
	argsOut, err := runPS("-ww", "-p", strconv.Itoa(pid), "-o", "args=")
	if err != nil {
		return nil
	}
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
		Args:       buildDarwinArgs(exePath, cmdline),
		CreateTime: ctime,
	}
}

func parentPID(pid int) int {
	if pid <= 1 {
		return 0
	}
	if runtime.GOOS == "linux" {
		fields, err := linuxProcStatFields(pid)
		if err == nil && len(fields) > 1 {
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
