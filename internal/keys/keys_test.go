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

func TestEnsureKnownHostsRejectsSymlinkParent(t *testing.T) {
	tmp := t.TempDir()
	realDir := filepath.Join(tmp, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	symDir := filepath.Join(tmp, "symdir")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Skipf("symlink creation not permitted in this environment: %v", err)
	}

	cfg := config.Default()
	cfg.SSH.Host = "tunnel.example.com"
	cfg.SSH.Port = 50101
	cfg.SSH.HostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	cfg.SSH.KnownHostsPath = filepath.Join(symDir, "known_hosts")

	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	if _, err := EnsureKnownHosts(cfg, paths); err == nil {
		t.Fatal("expected EnsureKnownHosts to reject symlink parent directory")
	}

	// Also verify symlink known_hosts file itself is rejected.
	realFile := filepath.Join(realDir, "target_kh")
	_ = os.WriteFile(realFile, []byte("old"), 0o600)
	symFile := filepath.Join(realDir, "known_hosts")
	if err := os.Symlink(realFile, symFile); err != nil {
		t.Skipf("file symlink creation not permitted: %v", err)
	}
	paths.SSHKnownHostsPath = symFile
	if _, err := EnsureKnownHosts(cfg, paths); err == nil {
		t.Fatal("expected EnsureKnownHosts to reject symlink known_hosts file")
	}
}
