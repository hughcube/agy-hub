//go:build !windows

package tunnel

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// setLowDelayQoS best-effort sets IPTOS_LOWDELAY (IPv4) or IPV6_TCLASS (IPv6) on the SSH TCP socket.
func setLowDelayQoS(conn net.Conn) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return
	}
	isIPv6 := false
	if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok && ta != nil && ta.IP != nil && ta.IP.To4() == nil {
		isIPv6 = true
	}
	_ = rc.Control(func(fd uintptr) {
		if isIPv6 {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS, 0x10)
		} else {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, 0x10)
		}
	})
}
