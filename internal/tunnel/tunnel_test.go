package tunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/hughcube/agy-hub/internal/config"
)

func TestSelectBackend(t *testing.T) {
	b, err := SelectBackend("gossh")
	if err != nil || b != "gossh" {
		t.Fatalf("expected gossh backend, got %q err=%v", b, err)
	}
	bAuto, err := SelectBackend("auto")
	if err != nil || (bAuto != "openssh" && bAuto != "gossh") {
		t.Fatalf("expected auto to pick openssh or gossh, got %q err=%v", bAuto, err)
	}
	if _, err := SelectBackend("invalid"); err == nil {
		t.Fatal("expected invalid backend to fail")
	}
}

func TestBuildOpenSSHCmdUsesVerboseLogLevel(t *testing.T) {
	cfg := config.Default()
	cfg.SSH.Host = "tunnel.example.com"
	cfg.SSH.User = "tunnel"
	cfg.SSH.Port = 50101
	paths := config.ResolvePaths(cfg, t.TempDir(), filepath.Join(t.TempDir(), "config.json"), config.Overrides{})
	sup, err := NewSupervisor(cfg, paths, "gossh", nil)
	if err != nil {
		t.Fatal(err)
	}
	cmd := sup.buildOpenSSHCmd("ssh")
	if !slices.Contains(cmd, "LogLevel=VERBOSE") {
		t.Fatalf("expected LogLevel=VERBOSE in cmd: %v", cmd)
	}
	for _, a := range cmd {
		if strings.Contains(a, "DEBUG1") {
			t.Fatalf("unexpected DEBUG1 in cmd: %v", cmd)
		}
	}
}

func TestFilterSupportedGoSSHCiphers(t *testing.T) {
	got := filterSupportedGoSSHCiphers("aes128-gcm@openssh.com, madeup-cipher@example, chacha20-poly1305@openssh.com")
	if len(got) != 2 || got[0] != "aes128-gcm@openssh.com" || got[1] != "chacha20-poly1305@openssh.com" {
		t.Fatalf("unexpected filtered ciphers: %v", got)
	}
	if none := filterSupportedGoSSHCiphers("totally-unsupported-cipher"); len(none) != 0 {
		t.Fatalf("expected empty slice when no cipher is supported, got %v", none)
	}
}

func TestGoSSHHandshakeAbortOnCancel(t *testing.T) {
	// Accept TCP connection and stall forever during SSH handshake.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Keep socket open without sending SSH banner.
			go func(conn net.Conn) {
				time.Sleep(15 * time.Second)
				_ = conn.Close()
			}(c)
		}
	}()

	tmp := t.TempDir()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pemBlk, err := ssh.MarshalPrivateKey(priv, "test")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(tmp, "tunnel.key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(pemBlk), 0o600); err != nil {
		t.Fatal(err)
	}
	khPath := filepath.Join(tmp, "known_hosts")
	if err := os.WriteFile(khPath, []byte("127.0.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	addr := ln.Addr().(*net.TCPAddr)
	cfg := config.Default()
	cfg.SSH.Host = "127.0.0.1"
	cfg.SSH.Port = addr.Port
	cfg.SSH.ConnectTimeout = 10
	cfg.SSH.KeyPath = keyPath
	cfg.SSH.KnownHostsPath = khPath

	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	sup, err := NewSupervisor(cfg, paths, "gossh", nil)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	rc, _ := sup.runGoSSHOnce(ctx)
	elapsed := time.Since(t0)
	if rc != 0 {
		t.Fatalf("expected clean cancel rc=0, got %d", rc)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("handshake did not abort promptly on ctx cancel (took %v, ConnectTimeout=10s)", elapsed)
	}
}
