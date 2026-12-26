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
