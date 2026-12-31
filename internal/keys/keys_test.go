package keys

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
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

func TestLockKeyACLAndDirPermissions(t *testing.T) {
	tmp := t.TempDir()
	keyDir := filepath.Join(tmp, "ssh")
	if err := os.MkdirAll(keyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(keyDir, 0o755)

	keyPath := filepath.Join(keyDir, "tunnel.key")
	if err := os.WriteFile(keyPath, []byte("dummy-key"), 0o644); err != nil {
		t.Fatal(err)
	}

	if runtime.GOOS != "windows" {
		if err := LockKeyACL(keyPath, false); err != nil {
			t.Fatalf("LockKeyACL failed: %v", err)
		}
		dirInfo, err := os.Stat(keyDir)
		if err != nil {
			t.Fatal(err)
		}
		if dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("expected parent dir mode 0700, got %o", dirInfo.Mode().Perm())
		}
		fileInfo, err := os.Stat(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		if fileInfo.Mode().Perm() != 0o600 {
			t.Fatalf("expected key file mode 0600, got %o", fileInfo.Mode().Perm())
		}

		// LockKeyACL must return error when parent dir or key does not exist.
		if err := LockKeyACL(filepath.Join(tmp, "missing-dir", "tunnel.key"), false); err == nil {
			t.Fatal("expected LockKeyACL to fail when parent dir chmod fails")
		}

		// InitKeys & EnsureKnownHosts must tighten loose existing directories to 0700.
		looseDir := filepath.Join(tmp, "loose")
		if err := os.MkdirAll(looseDir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(looseDir, 0o755)
		cfg := config.Default()
		cfg.SSH.Host = "tunnel.example.com"
		cfg.SSH.Port = 50101
		cfg.SSH.HostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
		cfg.SSH.KeyPath = filepath.Join(looseDir, "tunnel.key")
		cfg.SSH.KnownHostsPath = filepath.Join(looseDir, "known_hosts")
		paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
		if _, _, err := InitKeys(cfg, paths, false); err != nil {
			t.Fatalf("InitKeys failed: %v", err)
		}
		if fi, err := os.Stat(looseDir); err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("expected InitKeys to tighten dir to 0700, got %v (err=%v)", fi.Mode().Perm(), err)
		}
		return
	}

	// Windows: verify native Win32 SetSecurityInfo succeeds even when icacls/powershell are absent from PATH.
	emptyDir := filepath.Join(tmp, "empty-win")
	if err := os.MkdirAll(emptyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SystemRoot", emptyDir)
	t.Setenv("WINDIR", emptyDir)
	t.Setenv("PATH", emptyDir)

	if err := LockKeyACL(keyPath, true); err != nil {
		t.Fatalf("expected native Win32 LockKeyACL to succeed without icacls/powershell, got: %v", err)
	}
}

func TestReadPrivateKeySafeGuards(t *testing.T) {
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "tunnel.key")
	want := []byte("mock-private-key-material")
	if err := os.WriteFile(keyPath, want, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadPrivateKeySafe(keyPath)
	if err != nil {
		t.Fatalf("ReadPrivateKeySafe failed on regular file: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("ReadPrivateKeySafe content mismatch: got %q, want %q", string(got), string(want))
	}

	// Hardlink must be rejected.
	hardPath := filepath.Join(tmp, "hard.key")
	if err := os.Link(keyPath, hardPath); err == nil {
		if _, err := ReadPrivateKeySafe(hardPath); err == nil {
			t.Fatal("expected ReadPrivateKeySafe to reject hardlinked private key")
		}
		_ = os.Remove(hardPath)
	}

	// Oversized file (>64 KiB) must be rejected.
	bigPath := filepath.Join(tmp, "big.key")
	if err := os.WriteFile(bigPath, bytes.Repeat([]byte("A"), 70*1024), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivateKeySafe(bigPath); err == nil {
		t.Fatal("expected ReadPrivateKeySafe to reject oversized private key")
	}

	// Directory must be rejected.
	dirPath := filepath.Join(tmp, "keydir")
	if err := os.MkdirAll(dirPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivateKeySafe(dirPath); err == nil {
		t.Fatal("expected ReadPrivateKeySafe to reject directory")
	}

	// Overly permissive POSIX mode (0644) must be rejected at runtime.
	if runtime.GOOS != "windows" {
		openPath := filepath.Join(tmp, "open.key")
		if err := os.WriteFile(openPath, want, 0o644); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(openPath, 0o644)
		if err := CheckPrivateKeySafe(openPath); err == nil {
			t.Fatal("expected CheckPrivateKeySafe to reject 0644 private key")
		}
		if _, err := ReadPrivateKeySafe(openPath); err == nil {
			t.Fatal("expected ReadPrivateKeySafe to reject 0644 private key")
		}
	}
}

func TestEnsureKnownHostsExplicitPreservesOtherEntries(t *testing.T) {
	tmp := t.TempDir()
	khPath := filepath.Join(tmp, "user_known_hosts")
	otherLine := "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	multiHostLine := "[tunnel.example.com]:50101,[192.0.2.1]:50101 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOLDKEYOLDKEYOLDKEYOLDKEYOLDKEYOLDKEYOLDKEY"
	if err := os.WriteFile(khPath, []byte("# user comment\n"+otherLine+"\n"+multiHostLine+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.SSH.Host = "tunnel.example.com"
	cfg.SSH.Port = 50101
	cfg.SSH.HostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINEWKEYNEWKEYNEWKEYNEWKEYNEWKEYNEWKEYNEWKEY"
	cfg.SSH.KnownHostsPath = khPath
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	if !paths.SSHKnownHostsExplicit {
		t.Fatal("expected SSHKnownHostsExplicit=true")
	}

	if _, err := EnsureKnownHosts(cfg, paths); err != nil {
		t.Fatalf("EnsureKnownHosts failed: %v", err)
	}
	gotBytes, err := os.ReadFile(khPath)
	if err != nil {
		t.Fatal(err)
	}
	got := string(gotBytes)
	if !strings.Contains(got, otherLine) {
		t.Fatalf("explicit known_hosts clobbered unrelated host entry:\n%s", got)
	}
	if !strings.Contains(got, "# user comment") {
		t.Fatalf("explicit known_hosts dropped user comment:\n%s", got)
	}
	if strings.Contains(got, "[tunnel.example.com]:50101 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOLDKEY") ||
		strings.Contains(got, "[tunnel.example.com]:50101,[192.0.2.1]:50101") {
		t.Fatalf("expected target host to be stripped from old multi-host line:\n%s", got)
	}
	if !strings.Contains(got, "[192.0.2.1]:50101 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOLDKEY") {
		t.Fatalf("expected unrelated sibling host from comma-separated line to be preserved:\n%s", got)
	}
	if !strings.Contains(got, cfg.SSH.KnownHostsEntry()) {
		t.Fatalf("expected updated host entry in explicit known_hosts:\n%s", got)
	}
}

func TestInitKeysPreservesPrivateKeyWhenPubMissing(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})

	pub1, gen1, err := InitKeys(cfg, paths, false)
	if err != nil || !gen1 || pub1 == "" {
		t.Fatalf("initial InitKeys failed: pub=%q gen=%v err=%v", pub1, gen1, err)
	}
	origPriv, err := os.ReadFile(paths.SSHKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(paths.SSHPubPath); err != nil {
		t.Fatal(err)
	}

	pub2, gen2, err := InitKeys(cfg, paths, false)
	if err != nil {
		t.Fatalf("InitKeys with missing .pub failed: %v", err)
	}
	if gen2 {
		t.Fatal("expected InitKeys without --force not to regenerate existing private key")
	}
	afterPriv, err := os.ReadFile(paths.SSHKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(origPriv) != string(afterPriv) {
		t.Fatal("existing private key was overwritten when .pub was missing")
	}
	if pub1 != pub2 {
		t.Fatalf("regenerated pubkey (including comment) mismatch: orig=%q new=%q", pub1, pub2)
	}
	if len(strings.Fields(pub2)) < 3 {
		t.Fatalf("expected regenerated pubkey to include comment, got %q", pub2)
	}
}

func TestMergeKnownHostsReplacesHashedEntry(t *testing.T) {
	// OpenSSH hashed entry for "tunnel.example.com" with salt "0123456789abcdef0123"
	salt := []byte("0123456789abcdef0123")
	mac := hmac.New(sha1.New, salt)
	_, _ = mac.Write([]byte("tunnel.example.com"))
	hashedHost := fmt.Sprintf("|1|%s|%s", base64.StdEncoding.EncodeToString(salt), base64.StdEncoding.EncodeToString(mac.Sum(nil)))

	existing := fmt.Sprintf("%s ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOLDKEY\nother.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOTHER\n", hashedHost)
	expected := "tunnel.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINEWKEY"
	merged := mergeKnownHostsEntry(existing, "Tunnel.Example.COM", expected)
	if strings.Contains(merged, hashedHost) {
		t.Fatalf("expected hashed entry for target host to be replaced:\n%s", merged)
	}
	if !strings.Contains(merged, expected) || !strings.Contains(merged, "other.example.com") {
		t.Fatalf("merged known_hosts missing expected or unrelated entry:\n%s", merged)
	}
}

func TestMergeKnownHostsReplacesBracketedPort22Variant(t *testing.T) {
	existing := "[tunnel.example.com]:22 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOLDKEY\nother.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOTHER\n"
	expected := "tunnel.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINEWKEY"
	merged := mergeKnownHostsEntry(existing, "tunnel.example.com", expected)
	if strings.Contains(merged, "[tunnel.example.com]:22") || strings.Contains(merged, "AAAAC3NzaC1lZDI1NTE5AAAAIOLDKEY") {
		t.Fatalf("expected [host]:22 old entry to be replaced, got:\n%s", merged)
	}
	if !strings.Contains(merged, expected) || !strings.Contains(merged, "other.example.com") {
		t.Fatalf("merged known_hosts missing expected/unrelated entries:\n%s", merged)
	}
}

func TestEnsureKnownHostsFailsClosedOnOversizedFile(t *testing.T) {
	tmp := t.TempDir()
	kh := filepath.Join(tmp, "known_hosts")
	oversized := bytes.Repeat([]byte("other.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOTHER\n"), 10000) // > 512KB
	if err := os.WriteFile(kh, oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.SSH.Host = "tunnel.example.com"
	cfg.SSH.HostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINEWKEY"
	paths := &config.ResolvedPaths{
		SSHKnownHostsPath:     kh,
		SSHKnownHostsExplicit: true,
	}
	if _, err := EnsureKnownHosts(cfg, paths); err == nil {
		t.Fatal("expected EnsureKnownHosts to fail closed on >512KB known_hosts")
	}
	after, err := os.ReadFile(kh)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(oversized) {
		t.Fatalf("oversized known_hosts was modified/truncated: got %d bytes, want %d", len(after), len(oversized))
	}
}
