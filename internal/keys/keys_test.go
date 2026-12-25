package keys

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/hughcube/agy-hub/internal/config"
)

func TestInitKeysAndKnownHosts(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.SSH.Host = "tunnel.example.com"
	cfg.SSH.Port = 50101
	cfg.SSH.HostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})

	pub1, gen1, err := InitKeys(cfg, paths, false)
	if err != nil {
		t.Fatalf("InitKeys failed: %v", err)
	}
	if !gen1 || !strings.HasPrefix(pub1, "ssh-ed25519 ") {
		t.Fatalf("expected generated ed25519 pubkey, got gen=%v pub=%q", gen1, pub1)
	}

	// Verify generated private key parses cleanly with x/crypto/ssh
	privBytes, err := os.ReadFile(paths.SSHKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ssh.ParsePrivateKey(privBytes); err != nil {
		t.Fatalf("generated private key failed ssh.ParsePrivateKey: %v", err)
	}

	// Re-run without force reuses key
	pub2, gen2, err := InitKeys(cfg, paths, false)
	if err != nil || gen2 || pub2 != pub1 {
		t.Fatalf("expected reuse of existing key, got gen=%v err=%v", gen2, err)
	}

	// Verify known_hosts entry format
	khBytes, err := os.ReadFile(paths.SSHKnownHostsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(khBytes), "[tunnel.example.com]:50101 ssh-ed25519 ") {
		t.Fatalf("unexpected known_hosts content: %q", string(khBytes))
	}

	// Verify ReadPublicKey
	readPub, err := ReadPublicKey(paths)
	if err != nil || readPub != pub1 {
		t.Fatalf("ReadPublicKey mismatch: %q vs %q (err=%v)", readPub, pub1, err)
	}
}
