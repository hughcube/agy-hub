package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// socks4Dialer implements a pure-Go SOCKS4 / SOCKS4A client dialer with context support.
type socks4Dialer struct {
	proxyAddr string
	userID    string
	socks4a   bool
	forward   *net.Dialer
}

func (d *socks4Dialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

func (d *socks4Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("socks4: unsupported network %q", network)
	}
	if len(d.userID) > 255 {
		return nil, fmt.Errorf("socks4: userid exceeds 255 bytes (%d)", len(d.userID))
	}
	if strings.ContainsRune(d.userID, 0) {
		return nil, errors.New("socks4: userid contains NUL byte")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("socks4: invalid target address %q: %w", addr, err)
	}
	if len(host) > 255 {
		return nil, fmt.Errorf("socks4: target host exceeds 255 bytes (%d)", len(host))
	}
	if strings.ContainsRune(host, 0) {
		return nil, errors.New("socks4: target host contains NUL byte")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("socks4: invalid target port %q", portStr)
	}

	fwd := d.forward
	if fwd == nil {
		fwd = &net.Dialer{}
	}
	conn, err := fwd.DialContext(ctx, "tcp", d.proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks4: dial proxy %s: %w", d.proxyAddr, err)
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	fail := func(err error) (net.Conn, error) {
		stopCancel()
		_ = conn.Close()
		return nil, err
	}

	ip4 := net.ParseIP(host).To4()
	useRemoteHost := d.socks4a || ip4 == nil

	req := make([]byte, 0, 9+len(d.userID)+len(host)+1)
	req = append(req, 0x04, 0x01)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if useRemoteHost {
		req = append(req, 0x00, 0x00, 0x00, 0x01)
	} else {
		req = append(req, ip4[0], ip4[1], ip4[2], ip4[3])
	}
	req = append(req, d.userID...)
	req = append(req, 0x00)
	if useRemoteHost {
		req = append(req, host...)
		req = append(req, 0x00)
	}

	if _, err := conn.Write(req); err != nil {
		return fail(fmt.Errorf("socks4: write request: %w", err))
	}

	var resp [8]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fail(fmt.Errorf("socks4: read reply: %w", err))
	}
	if resp[0] != 0x00 || resp[1] != 0x5A {
		return fail(fmt.Errorf("socks4: connect rejected (vn=0x%02x status=0x%02x)", resp[0], resp[1]))
	}
	if !stopCancel() {
		_ = conn.Close()
		return nil, ctx.Err()
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
