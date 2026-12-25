//go:build darwin

package ptyproc

import "golang.org/x/sys/unix"

// waitBeforeReap blocks via kqueue EVFILT_PROC/NOTE_EXIT until pid exits without reaping
// its zombie, keeping pid/pgid pinned in the kernel so callers can safely signal -pid before cmd.Wait().
func waitBeforeReap(pid int) bool {
	if pid <= 0 {
		return false
	}
	kq, err := unix.Kqueue()
	if err != nil {
		return false
	}
	defer unix.Close(kq)

	ch := []unix.Kevent_t{{
		Ident:  uint64(pid),
		Filter: unix.EVFILT_PROC,
		Flags:  unix.EV_ADD | unix.EV_ONESHOT,
		Fflags: unix.NOTE_EXIT,
	}}
	ev := make([]unix.Kevent_t, 1)
	for {
		n, err := unix.Kevent(kq, ch, ev, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return false
		}
		if n > 0 {
			if ev[0].Flags&unix.EV_ERROR != 0 {
				return false
			}
			return true
		}
	}
}
