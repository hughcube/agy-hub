//go:build !windows

package procutil

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// IsPIDAlive checks whether pid exists and is not a zombie on POSIX.
func IsPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	if err != nil && err != syscall.EPERM {
		return false
	}
	if runtime.GOOS == "linux" {
		if st := linuxProcState(pid); st == "Z" || st == "X" {
			return false
		}
	} else if runtime.GOOS == "darwin" {
		out, err := exec.Command("ps", "-o", "stat=", "-p", strconv.Itoa(pid)).Output()
		if err == nil && strings.HasPrefix(strings.TrimSpace(string(out)), "Z") {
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
		out, err := exec.Command("ps", "-o", "lstart=", "-p", strconv.Itoa(pid)).Output()
		if err != nil {
			return ""
		}
		s := strings.TrimSpace(string(out))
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
		return &ProcessIdentity{
			PID:        pid,
			ExePath:    exePath,
			ExeName:    strings.ToLower(filepath.Base(exePath)),
			Cmdline:    strings.Join(args, " "),
			CreateTime: ctime,
		}
	}
	commOut, _ := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "comm=").Output()
	argsOut, _ := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "args=").Output()
	exePath := strings.TrimSpace(string(commOut))
	return &ProcessIdentity{
		PID:        pid,
		ExePath:    exePath,
		ExeName:    strings.ToLower(filepath.Base(exePath)),
		Cmdline:    strings.TrimSpace(string(argsOut)),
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
	out, err := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "ppid=").Output()
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(strings.TrimSpace(string(out)))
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
	for depth := 0; depth < 32 && cur > 1; depth++ {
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

// KillProcessTree terminates pid (and its process group if leader) on POSIX.
func KillProcessTree(pid int) {
	if pid <= 0 {
		return
	}
	_ = syscall.Kill(-pid, syscall.SIGKILL)
	_ = syscall.Kill(pid, syscall.SIGKILL)
}
