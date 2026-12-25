//go:build !windows

package tunnel

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// setLowDelayQoS best-effort sets IPTOS_LOWDELAY (0x10) on the underlying SSH TCP socket.
func setLowDelayQoS(conn net.Conn) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, 0x10)
	})
}
