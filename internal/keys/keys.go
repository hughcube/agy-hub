package keys

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/hughcube/agy-hub/internal/config"
)

func keyComment() string {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		host = "local"
	}
	return fmt.Sprintf("agy-hub@%s", strings.TrimSpace(host))
}

// InitKeys generates (or reuses) a dedicated ED25519 keypair in pure Go and writes known_hosts if configured.
func InitKeys(cfg *config.Config, paths *config.ResolvedPaths, force bool) (pubLine string, generated bool, err error) {
	keyPath := paths.SSHKeyPath
	pubPath := paths.SSHPubPath
	keyDir := filepath.Dir(keyPath)
	if isUnsafeLink(keyDir, false) {
		return "", false, fmt.Errorf("refusing to use symlink/reparse key directory: %s", keyDir)
	}
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return "", false, fmt.Errorf("create key directory: %w", err)
	}
	if isUnsafeLink(keyDir, false) {
		return "", false, fmt.Errorf("refusing to use symlink/reparse key directory: %s", keyDir)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(keyDir, 0o700); err != nil {
			slog.Warn("failed to tighten key directory permissions", "dir", keyDir, "error", err)
		}
	}

	if cfg.SSH.Host != "" && cfg.SSH.HostKey != "" {
		if _, err := EnsureKnownHosts(cfg, paths); err != nil {
			return "", false, err
		}
	}
	if fileExists(keyPath) && isUnsafeLink(keyPath, true) {
		return "", false, fmt.Errorf("refusing to touch symlink/reparse/hardlink private key: %s", keyPath)
	}
	if !force && fileExists(keyPath) && fileExists(pubPath) {
		if isUnsafeLink(pubPath, false) {
			return "", false, fmt.Errorf("refusing to read symlink/reparse public key: %s", pubPath)
		}
		if err := LockKeyACL(keyPath, false); err != nil {
			return "", false, err
		}
		b, err := os.ReadFile(pubPath)
		if err != nil {
			return "", false, err
		}
		return strings.TrimSpace(string(b)), false, nil
	}

	pubLine, err = generateED25519Pair(keyPath, pubPath)
	if err != nil {
		return "", false, err
	}
	return pubLine, true, nil
}

// ReadPublicKey returns the public key contents without touching the private key.
func ReadPublicKey(paths *config.ResolvedPaths) (string, error) {
	pubPath := paths.SSHPubPath
	if isUnsafeLink(pubPath, false) {
		return "", fmt.Errorf("refusing to read symlink/reparse public key: %s", pubPath)
	}
	b, err := os.ReadFile(pubPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("public key not found: %s (run `agy-hub init` first)", pubPath)
		}
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// EnsureKnownHosts idempotently writes the pinned host key entry into known_hosts.
func EnsureKnownHosts(cfg *config.Config, paths *config.ResolvedPaths) (string, error) {
	if strings.TrimSpace(cfg.SSH.Host) == "" || strings.TrimSpace(cfg.SSH.HostKey) == "" {
		return paths.SSHKnownHostsPath, nil
	}
	kh := paths.SSHKnownHostsPath
	khDir := filepath.Dir(kh)
	if isUnsafeLink(khDir, false) {
		return "", fmt.Errorf("refusing to use symlink/reparse known_hosts directory: %s", khDir)
	}
	if err := os.MkdirAll(khDir, 0o700); err != nil {
		return "", err
	}
	if isUnsafeLink(khDir, false) {
		return "", fmt.Errorf("refusing to use symlink/reparse known_hosts directory: %s", khDir)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(khDir, 0o700); err != nil {
			slog.Warn("failed to tighten known_hosts directory permissions", "dir", khDir, "error", err)
		}
	}
	if isUnsafeLink(kh, false) {
		return "", fmt.Errorf("refusing to overwrite symlink/reparse known_hosts: %s", kh)
	}
	expected := cfg.SSH.KnownHostsEntry() + "\n"
	if cur, err := os.ReadFile(kh); err == nil && string(cur) == expected {
		return kh, nil
	}
	if err := atomicWriteFile(kh, []byte(expected), 0o644); err != nil {
		return "", err
	}
	return kh, nil
}

func generateED25519Pair(keyPath, pubPath string) (string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate ed25519 key: %w", err)
	}
	comment := keyComment()
	pemBlock, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return "", fmt.Errorf("marshal openssh private key: %w", err)
	}
	privBytes := pem.EncodeToMemory(pemBlock)
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("marshal openssh public key: %w", err)
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " " + comment

	if err := writePrivateBytes(keyPath, privBytes); err != nil {
		return "", err
	}
	if err := atomicWriteFile(pubPath, []byte(pubLine+"\n"), 0o644); err != nil {
		return "", err
	}
	return pubLine, nil
}

func writePrivateBytes(path string, data []byte) error {
	if isUnsafeLink(path, false) {
		return fmt.Errorf("refusing to write symlink/reparse private key: %s", path)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tunnel.key.*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	_ = tmp.Close()
	cleanup := func() { _ = os.Remove(tmpName) }

	// Harden permissions on the empty temp file BEFORE writing private key bytes.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tmpName, 0o600); err != nil {
			cleanup()
			return err
		}
	} else {
		if err := LockKeyACL(tmpName, true); err != nil {
			cleanup()
			return err
		}
	}
	if err := os.WriteFile(tmpName, data, 0o600); err != nil {
		cleanup()
		return err
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(tmpName, 0o600)
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return err
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(path, 0o600)
	}
	return nil
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	if isUnsafeLink(path, false) {
		return fmt.Errorf("refusing to write symlink/reparse file: %s", path)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(tmpName, mode)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func fileExists(p string) bool {
	info, err := os.Lstat(p)
	return err == nil && !info.IsDir()
}

// CheckPrivateKeySafe verifies that keyPath exists, is a regular file, and is not a symlink/reparse-point/hardlink.
func CheckPrivateKeySafe(keyPath string) error {
	if isUnsafeLink(filepath.Dir(keyPath), false) {
		return fmt.Errorf("key parent directory is a symlink/reparse point: %s", filepath.Dir(keyPath))
	}
	info, err := os.Lstat(keyPath)
	if err != nil || info.IsDir() {
		return fmt.Errorf("private key not found: %s", keyPath)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to use non-regular private key file: %s", keyPath)
	}
	if runtime.GOOS != "windows" && (info.Mode().Perm()&0o077) != 0 {
		return fmt.Errorf("private key file permissions %04o are too open (expected 0600): %s", info.Mode().Perm(), keyPath)
	}
	if isUnsafeLink(keyPath, true) {
		return fmt.Errorf("refusing to use symlink/reparse/hardlink private key: %s", keyPath)
	}
	return nil
}

// ReadPrivateKeySafe opens and reads keyPath without following symlinks, reparse points, hardlinks, or FIFOs.
func ReadPrivateKeySafe(keyPath string) ([]byte, error) {
	if isUnsafeLink(filepath.Dir(keyPath), false) {
		return nil, fmt.Errorf("key parent directory is a symlink/reparse point: %s", filepath.Dir(keyPath))
	}
	return readRegularPrivateKeyNoFollow(keyPath)
}

// LockKeyACL tightens private key file permissions (Windows DACL / POSIX 0600).
func LockKeyACL(keyPath string, allowReset bool) error {
	parent := filepath.Dir(keyPath)
	if isUnsafeLink(parent, false) {
		return fmt.Errorf("refusing to tighten ACL on symlink/reparse key directory: %s", parent)
	}
	if isUnsafeLink(keyPath, true) {
		return fmt.Errorf("refusing to tighten ACL on symlink/reparse/hardlink path: %s", keyPath)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(parent, 0o700); err != nil {
			return err
		}
		return os.Chmod(keyPath, 0o600)
	}
	return lockKeyACLWindows(keyPath, allowReset)
}

func resolveWinSystemExe(rel, fallback string) string {
	for _, envKey := range []string{"SystemRoot", "WINDIR"} {
		if root := strings.TrimSpace(os.Getenv(envKey)); root != "" {
			cand := filepath.Join(root, rel)
			if info, err := os.Stat(cand); err == nil && !info.IsDir() {
				return cand
			}
		}
	}
	if p, err := exec.LookPath(fallback); err == nil {
		return p
	}
	return fallback
}
