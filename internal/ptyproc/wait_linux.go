//go:build linux

package ptyproc

import "golang.org/x/sys/unix"

// waitBeforeReap blocks via waitid(WNOWAIT) until pid exits without reaping its zombie,
// keeping pid/pgid pinned in the kernel so callers can safely signal -pid before cmd.Wait().
func waitBeforeReap(pid int) bool {
	if pid <= 0 {
		return false
	}
	var info unix.Siginfo
	for {
		info = unix.Siginfo{}
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return false
		}
		return info.Signo != 0
	}
}
