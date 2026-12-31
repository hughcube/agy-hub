//go:build !windows

package takeover

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hughcube/agy-hub/internal/fsguard"
	"github.com/hughcube/agy-hub/internal/procutil"
)

// isUnsafeLinkPath delegates to fsguard for consistent fail-closed ancestor & leaf symlink checks.
func isUnsafeLinkPath(path string) bool {
	return fsguard.IsUnsafeLink(path, false)
}

// IsPresenceLockHeld probes a presence lock file with O_NOFOLLOW + flock(LOCK_SH|LOCK_NB) + F_GETLK.
func IsPresenceLockHeld(lockPath string) bool {
	fi, err := os.Lstat(lockPath)
	if err != nil || isUnsafeLinkPath(lockPath) || !fi.Mode().IsRegular() {
		return false
	}
	fd, err := unix.Open(lockPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || (st.Mode&unix.S_IFMT) != unix.S_IFREG {
		return false
	}

	// Probe 1: BSD flock
	if err := unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB); err != nil {
		return true
	}
	_ = unix.Flock(fd, unix.LOCK_UN)

	// Probe 2: POSIX fcntl record lock query
	fl := unix.Flock_t{
		Type:   unix.F_WRLCK,
		Whence: int16(os.SEEK_SET),
		Start:  0,
		Len:    1,
	}
	if err := unix.FcntlFlock(uintptr(fd), unix.F_GETLK, &fl); err == nil {
		if fl.Type != unix.F_UNLCK {
			return true
		}
	}
	return false
}

// FindOSLockOwners locates PIDs holding lockPath via /proc/locks (+ /proc/<pid>/fd fallback) on Linux,
// or targeted lsof on macOS.
func FindOSLockOwners(lockPath string, candidatePIDs []int) (bool, []int) {
	if isUnsafeLinkPath(lockPath) {
		return false, nil
	}
	realPath, err := filepath.EvalSymlinks(lockPath)
	if err != nil {
		realPath = lockPath
	}

	if runtime.GOOS == "linux" {
		return findLinuxLockOwners(realPath, "/proc/locks", candidatePIDs)
	}

	if runtime.GOOS == "darwin" {
		lsof, err := exec.LookPath("lsof")
		if err != nil {
			return false, nil
		}
		// Always query all processes holding realPath (never restrict to -p candidatePIDs)
		// so parallel IDE or cli-server holders are never hidden, and pass -n -P to avoid DNS stalls.
		args := []string{"-n", "-P", "-F", "pn", "--", realPath}
		lctx, lcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer lcancel()
		out, err := exec.CommandContext(lctx, lsof, args...).Output()
		return interpretLsofResult(lctx.Err(), err, out, realPath)
	}

	return false, nil
}

func findLinuxLockOwners(realPath, procLocksPath string, candidatePIDs []int) (bool, []int) {
	st, err := os.Stat(realPath)
	if err != nil {
		if os.IsNotExist(err) {
			return true, nil
		}
		return false, nil
	}
	sysSt, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return false, nil
	}
	maj := unix.Major(uint64(sysSt.Dev))
	min := unix.Minor(uint64(sysSt.Dev))
	targetKey := fmt.Sprintf("%02x:%02x:%d", maj, min, sysSt.Ino)

	seen := map[int]bool{}
	procLocksOK := false
	if raw, err := os.ReadFile(procLocksPath); err == nil {
		procLocksOK = true
		for _, line := range strings.Split(string(raw), "\n") {
			parts := strings.Fields(line)
			if len(parts) < 6 || parts[1] == "->" {
				continue
			}
			if strings.EqualFold(parts[5], targetKey) {
				pid, err := strconv.Atoi(parts[4])
				if err != nil || pid <= 0 {
					// Linux OFD locks (F_OFD_SETLK) report pid == -1 in /proc/locks; fail closed
					// so an unattributable concurrent holder is never silently ignored.
					return false, nil
				}
				seen[pid] = true
			}
		}
	}
	// Fail-Closed when /proc/locks cannot identify any holder (e.g. OverlayFS/Btrfs dev mismatch)
	// rather than falling back to a partial candidatePIDs-only fd scan that could hide parallel IDE holders.
	if !procLocksOK {
		return false, nil
	}
	if len(seen) == 0 && len(candidatePIDs) > 0 {
		// Check if any candidate actually has realPath open; if so, /proc/locks missed it due to
		// OverlayFS/Btrfs dev mismatch and we must report unsupported (fail-closed) rather than partial owners.
		for _, pid := range candidatePIDs {
			fdDir := fmt.Sprintf("/proc/%d/fd", pid)
			entries, err := os.ReadDir(fdDir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if target, err := os.Readlink(filepath.Join(fdDir, e.Name())); err == nil {
					if resolved, rerr := filepath.EvalSymlinks(target); rerr == nil {
						target = resolved
					}
					if target == realPath {
						return false, nil
					}
				}
			}
		}
	}
	pids := make([]int, 0, len(seen))
	for p := range seen {
		pids = append(pids, p)
	}
	sort.Ints(pids)
	return true, pids
}

func interpretLsofResult(ctxErr, err error, out []byte, realPath string) (bool, []int) {
	if ctxErr != nil {
		return false, nil
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			if len(bytes.TrimSpace(out)) == 0 {
				return true, nil
			}
			pids := parseLsofOwners(string(out), realPath, filepath.EvalSymlinks)
			return true, pids
		}
		return false, nil
	}
	pids := parseLsofOwners(string(out), realPath, filepath.EvalSymlinks)
	return true, pids
}

func configureNotifyCmd(_ *exec.Cmd) {}

func classifyKillError(err error) string {
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		return "permission_denied"
	}
	return "terminate_failed"
}

func terminatePIDVerified(pid int, expectedCTime string, preKillHook func() (bool, string, map[string]any)) (bool, string, map[string]any) {
	ident := procutil.GetProcessIdentity(pid)
	if ident == nil || expectedCTime == "" || ident.CreateTime != expectedCTime || (ident.ExeName != "agy" && ident.ExeName != "agy.exe") {
		return false, "process_identity_mismatch", map[string]any{"detail": "PID identity mismatch before termination"}
	}
	if preKillHook != nil {
		ok, reason, extra := preKillHook()
		if !ok {
			return false, reason, extra
		}
	}
	identPreTerm := procutil.GetProcessIdentity(pid)
	if identPreTerm == nil || identPreTerm.CreateTime != expectedCTime || (identPreTerm.ExeName != "agy" && identPreTerm.ExeName != "agy.exe") {
		return false, "process_identity_mismatch", map[string]any{"detail": "PID identity changed before SIGTERM"}
	}
	if err := unix.Kill(pid, unix.SIGTERM); err != nil {
		if errors.Is(err, unix.ESRCH) {
			return true, "", nil
		}
		return false, classifyKillError(err), map[string]any{"detail": err.Error()}
	}

	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if !procutil.PIDStillRunningForStop(pid, expectedCTime) {
			return true, "", nil
		}
		time.Sleep(50 * time.Millisecond)
	}

	if !procutil.PIDStillRunningForStop(pid, expectedCTime) {
		return true, "", nil
	}
	// Strictly re-verify PID creation time and executable name before escalating to SIGKILL
	// so transient ps/proc failures or fast PID reuse can never SIGKILL an unrelated process.
	ident2 := procutil.GetProcessIdentity(pid)
	if ident2 == nil {
		if !procutil.IsPIDAlive(pid) {
			return true, "", nil
		}
		return false, "process_identity_mismatch", map[string]any{"detail": "unable to verify PID identity before SIGKILL"}
	}
	if ident2.CreateTime != expectedCTime || (ident2.ExeName != "agy" && ident2.ExeName != "agy.exe") {
		return true, "", nil
	}
	if err := unix.Kill(pid, unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
		return false, classifyKillError(err), map[string]any{"detail": err.Error()}
	}
	deadline2 := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline2) {
		if !procutil.PIDStillRunningForStop(pid, expectedCTime) {
			return true, "", nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false, "terminate_timeout", map[string]any{"detail": "process did not exit after SIGKILL"}
}
