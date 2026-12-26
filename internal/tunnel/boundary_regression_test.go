package tunnel

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/keys"
)

func TestTunnelAbortsWhenEnsureKnownHostsFails(t *testing.T) {
	tmp := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var dialed atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dialed.Add(1)
			_ = c.Close()
		}
	}()

	keyPath := filepath.Join(tmp, "tunnel.key")
	khDir := filepath.Join(tmp, "known_hosts_as_dir")

	cfg := config.Default()
	cfg.LaunchMode = "tunnel"
	cfg.SSH.Enabled = true
	cfg.SSH.Host = "127.0.0.1"
	cfg.SSH.Port = ln.Addr().(*net.TCPAddr).Port
	cfg.SSH.User = "tunnel"
	cfg.SSH.RemotePort = 4400
	cfg.SSH.HostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleTestHostKey1234567890"
	cfg.SSH.KeyPath = keyPath
	cfg.SSH.KnownHostsPath = khDir
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	if _, _, err := keys.InitKeys(cfg, paths, true); err != nil {
		t.Fatal(err)
	}
	// Replace known_hosts with a directory after InitKeys so EnsureKnownHosts fails in runLoop.
	_ = os.Remove(khDir)
	if err := os.MkdirAll(khDir, 0o700); err != nil {
		t.Fatal(err)
	}

	stateCh := make(chan string, 4)
	var sup *Supervisor
	sup = NewSupervisor(cfg, paths, func() {
		select {
		case stateCh <- sup.State():
		default:
		}
	})
	sup.sleepFn = func(ctx context.Context, _ time.Duration) {
		<-ctx.Done()
	}

	sup.Start(context.Background())
	defer sup.Stop()

	select {
	case st := <-stateCh:
		if st != "error_known_hosts" {
			t.Fatalf("expected error_known_hosts state, got %q", st)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for error_known_hosts state (got %q)", sup.State())
	}

	if dialed.Load() != 0 {
		t.Fatalf("expected zero TCP dials when EnsureKnownHosts fails, got %d", dialed.Load())
	}
}

func TestKnownHostsAlgorithmsRejectsSymlinkAndLowDelayQoS(t *testing.T) {
	tmp := t.TempDir()
	realKH := filepath.Join(tmp, "real_kh")
	line := "[tunnel.example.com]:50101 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"
	if err := os.WriteFile(realKH, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	algos := knownHostsAlgorithms(realKH, "tunnel.example.com", 50101)
	if len(algos) != 1 || algos[0] != "ssh-ed25519" {
		t.Fatalf("knownHostsAlgorithms(real) = %v, want [ssh-ed25519]", algos)
	}

	symKH := filepath.Join(tmp, "sym_kh")
	if err := os.Symlink(realKH, symKH); err == nil {
		if symAlgos := knownHostsAlgorithms(symKH, "tunnel.example.com", 50101); len(symAlgos) != 0 {
			t.Fatalf("expected knownHostsAlgorithms to reject symlink, got %v", symAlgos)
		}
	}

	// Smoke-test setLowDelayQoS on real IPv4 and IPv6 loopback TCP sockets.
	for _, network := range []string{"tcp4", "tcp6"} {
		addr := "127.0.0.1:0"
		if network == "tcp6" {
			addr = "[::1]:0"
		}
		ln, err := net.Listen(network, addr)
		if err != nil {
			continue // IPv6 loopback may be unavailable in some CI containers
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			if c, err := ln.Accept(); err == nil {
				_ = c.Close()
			}
		}()
		c, err := net.DialTimeout(network, ln.Addr().String(), 2*time.Second)
		if err != nil {
			_ = ln.Close()
			<-done
			if network == "tcp6" {
				continue // IPv6 loopback dial may be restricted by host firewall/sandbox
			}
			t.Fatalf("dial %s failed: %v", network, err)
		}
		setLowDelayQoS(c)
		_ = c.Close()
		<-done
		_ = ln.Close()
	}
}
