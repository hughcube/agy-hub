package procutil

import (
	"path"
	"strings"
)

func normalizeExeName(exePath string) string {
	s := strings.TrimSpace(strings.Trim(exePath, `"`))
	s = strings.TrimSuffix(s, " (deleted)")
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, `\`, `/`)
	base := path.Base(s)
	if base == "." || base == "/" {
		return ""
	}
	return strings.ToLower(base)
}

// ProcessIdentity captures immutable identity attributes of an OS process for PID-reuse-safe checks.
type ProcessIdentity struct {
	PID        int
	ExePath    string
	ExeName    string
	Cmdline    string
	Args       []string
	CreateTime string
}

// PIDMatchesCreateTime returns true only when pid is alive and its creation time matches expected.
func PIDMatchesCreateTime(pid int, expected string) bool {
	if pid <= 0 || !IsPIDAlive(pid) {
		return false
	}
	if expected == "" {
		return true
	}
	actual := GetPIDCreateTime(pid)
	return actual != "" && actual == expected
}

// PIDStillRunningForStop treats a live process whose create time cannot be read as still running
// (fail-safe during stop waits so we never assume early exit), while recognizing clear PID reuse.
func PIDStillRunningForStop(pid int, expected string) bool {
	if pid <= 0 || !IsPIDAlive(pid) {
		return false
	}
	if expected == "" {
		return true
	}
	actual := GetPIDCreateTime(pid)
	if actual == "" {
		return true
	}
	return actual == expected
}
