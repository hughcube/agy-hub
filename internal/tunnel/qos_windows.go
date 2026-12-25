//go:build windows

package tunnel

import "net"

// setLowDelayQoS is a no-op on modern Windows where IP_TOS is ignored without QWAVE/policy;
// TCP_NODELAY handles interactive latency.
func setLowDelayQoS(_ net.Conn) {}
