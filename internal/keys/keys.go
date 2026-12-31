package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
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
	"github.com/hughcube/agy-hub/internal/fsguard"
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

	if fileExists(keyPath) && isUnsafeLink(keyPath, true) {
		return "", false, fmt.Errorf("refusing to touch symlink/reparse/hardlink private key: %s", keyPath)
	}
	if !force && fileExists(keyPath) {
		if err := LockKeyACL(keyPath, false); err != nil {
			return "", false, err
		}
		if fileExists(pubPath) {
			if isUnsafeLink(pubPath, false) {
				return "", false, fmt.Errorf("refusing to read symlink/reparse public key: %s", pubPath)
			}
			b, err := fsguard.ReadRegularFileNoFollow(pubPath, 64*1024)
			if err != nil {
				return "", false, err
			}
			if cfg.SSH.Host != "" && cfg.SSH.HostKey != "" {
				if _, err := EnsureKnownHosts(cfg, paths); err != nil {
					return "", false, err
				}
			}
			return strings.TrimSpace(string(b)), false, nil
		}
		// Never silently overwrite an existing private key when .pub is missing; derive .pub from the private key instead.
		if isUnsafeLink(pubPath, false) {
			return "", false, fmt.Errorf("refusing to overwrite symlink/reparse public key: %s", pubPath)
		}
		privBytes, err := ReadPrivateKeySafe(keyPath)
		if err != nil {
			return "", false, fmt.Errorf("read existing private key to regenerate public key: %w", err)
		}
		signer, err := ssh.ParsePrivateKey(privBytes)
		if err != nil {
			return "", false, fmt.Errorf("existing private key at %s cannot be parsed (pass --force to regenerate): %w", keyPath, err)
		}
		pubLine = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " " + keyComment()
		if err := atomicWriteFile(pubPath, []byte(pubLine+"\n"), 0o644); err != nil {
			return "", false, fmt.Errorf("write regenerated public key: %w", err)
		}
		if cfg.SSH.Host != "" && cfg.SSH.HostKey != "" {
			if _, err := EnsureKnownHosts(cfg, paths); err != nil {
				return "", false, err
			}
		}
		return pubLine, false, nil
	}

	pubLine, err = generateED25519Pair(keyPath, pubPath)
	if err != nil {
		return "", false, err
	}
	if cfg.SSH.Host != "" && cfg.SSH.HostKey != "" {
		if _, err := EnsureKnownHosts(cfg, paths); err != nil {
			return "", false, err
		}
	}
	return pubLine, true, nil
}

// ReadPublicKey returns the public key contents without touching the private key.
func ReadPublicKey(paths *config.ResolvedPaths) (string, error) {
	pubPath := paths.SSHPubPath
	if isUnsafeLink(pubPath, false) {
		return "", fmt.Errorf("refusing to read symlink/reparse public key: %s", pubPath)
	}
	b, err := fsguard.ReadRegularFileNoFollow(pubPath, 64*1024)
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
	kh := paths.SSHKnownHostsPath
	khDir := filepath.Dir(kh)
	// Always validate symlink/reparse safety even when HostKey is empty so callers cannot be tricked
	// into loading an unsafe explicit known_hosts symlink.
	if isUnsafeLink(khDir, false) {
		return "", fmt.Errorf("refusing to use symlink/reparse known_hosts directory: %s", khDir)
	}
	if isUnsafeLink(kh, false) {
		return "", fmt.Errorf("refusing to use symlink/reparse known_hosts: %s", kh)
	}
	if strings.TrimSpace(cfg.SSH.Host) == "" || strings.TrimSpace(cfg.SSH.HostKey) == "" {
		return kh, nil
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
	expected := cfg.SSH.KnownHostsEntry()
	expectedLine := expected + "\n"
	curBytes, readErr := fsguard.ReadRegularFileNoFollow(kh, 512*1024)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		// Fail closed on read errors (e.g. >512KB existing known_hosts, EACCES, symlink race)
		// so we never silently truncate or overwrite user host keys.
		return "", fmt.Errorf("read existing known_hosts %s: %w", kh, readErr)
	}
	if readErr == nil && string(curBytes) == expectedLine {
		return kh, nil
	}
	if paths.SSHKnownHostsExplicit && readErr == nil && len(bytes.TrimSpace(curBytes)) > 0 {
		merged := mergeKnownHostsEntry(string(curBytes), cfg.SSH.KnownHostsTarget(), expected)
		if merged == string(curBytes) {
			return kh, nil
		}
		if err := atomicWriteFile(kh, []byte(merged), 0o644); err != nil {
			return "", err
		}
		return kh, nil
	}
	if err := atomicWriteFile(kh, []byte(expectedLine), 0o644); err != nil {
		return "", err
	}
	return kh, nil
}

// matchHashedKnownHostEntry matches an OpenSSH "|1|<b64-salt>|<b64-hmac>" hashed hostname token.
func matchHashedKnownHostEntry(pattern, candidate string) bool {
	if !strings.HasPrefix(pattern, "|1|") || candidate == "" {
		return false
	}
	parts := strings.Split(pattern[3:], "|")
	if len(parts) != 2 {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil || len(salt) == 0 {
		return false
	}
	want, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil || len(want) == 0 {
		return false
	}
	mac := hmac.New(sha1.New, salt)
	_, _ = mac.Write([]byte(candidate))
	return hmac.Equal(mac.Sum(nil), want)
}

// knownHostMatchTargets returns equivalent known_hosts tokens for targetHost (e.g. host and [host]:22).
func knownHostMatchTargets(targetHost string) []string {
	t := strings.TrimSpace(targetHost)
	if t == "" {
		return nil
	}
	out := []string{t}
	if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]:22") {
		bare := strings.TrimSuffix(strings.TrimPrefix(t, "["), "]:22")
		if bare != "" {
			out = append(out, bare)
		}
	} else if !strings.HasPrefix(t, "[") {
		out = append(out, "["+t+"]:22")
	}
	return out
}

// mergeKnownHostsEntry updates or appends the entry for targetHost in an explicit known_hosts file
// without clobbering unrelated host entries (including comma-separated multi-host lines).
func mergeKnownHostsEntry(existing, targetHost, expectedLine string) string {
	lines := strings.Split(strings.ReplaceAll(existing, "\r\n", "\n"), "\n")
	// Drop trailing empty element produced by final newline.
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	targets := knownHostMatchTargets(targetHost)
	inserted := false
	out := make([]string, 0, len(lines)+1)
	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			out = append(out, ln)
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 3 {
			out = append(out, ln)
			continue
		}
		// Marker lines (e.g. @cert-authority / @revoked) carry hosts in fields[1]; leave them untouched.
		if strings.HasPrefix(fields[0], "@") {
			out = append(out, ln)
			continue
		}
		hostTokens := strings.Split(fields[0], ",")
		kept := make([]string, 0, len(hostTokens))
		matched := false
		for _, tok := range hostTokens {
			t := strings.TrimSpace(tok)
			tokMatched := false
			for _, cand := range targets {
				if strings.EqualFold(t, cand) || matchHashedKnownHostEntry(t, strings.ToLower(cand)) {
					tokMatched = true
					break
				}
			}
			if tokMatched {
				matched = true
				continue
			}
			if tok != "" {
				kept = append(kept, tok)
			}
		}
		if !matched {
			out = append(out, ln)
			continue
		}
		// Keep unrelated hosts from a comma-separated line intact, stripping only targetHost.
		if len(kept) > 0 {
			out = append(out, strings.Join(kept, ",")+" "+strings.Join(fields[1:], " "))
		}
		if !inserted {
			out = append(out, expectedLine)
			inserted = true
		}
	}
	if !inserted {
		out = append(out, expectedLine)
	}
	return strings.Join(out, "\n") + "\n"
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
	// Remove any stale .pub after the new private key is safely on disk so a failed .pub write
	// never leaves a mismatched old public key alongside the new private key (InitKeys rebuilds .pub).
	if !isUnsafeLink(pubPath, false) {
		_ = os.Remove(pubPath)
	}
	if err := atomicWriteFile(pubPath, []byte(pubLine+"\n"), 0o644); err != nil {
		return "", err
	}
	return pubLine, nil
}

func writePrivateBytes(path string, data []byte) error {
	if isUnsafeLink(path, true) {
		return fmt.Errorf("refusing to write symlink/reparse/hardlinked private key: %s", path)
	}
	var prepFn func(string) error
	if runtime.GOOS == "windows" {
		// Harden Windows DACL on the temp file before writing private key bytes.
		prepFn = func(tmpPath string) error {
			return LockKeyACL(tmpPath, true)
		}
	}
	return fsguard.AtomicWriteFileWithPrep(path, data, 0o600, prepFn)
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	return fsguard.AtomicWriteFile(path, data, mode)
}

func fileExists(p string) bool {
	info, err := os.Lstat(p)
	return err == nil && info.Mode().IsRegular()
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
		return lockKeyACLUnix(keyPath)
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
