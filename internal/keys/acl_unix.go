//go:build !windows

package keys

import (
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/hughcube/agy-hub/internal/fsguard"
)

const maxPrivateKeyBytes = 64 * 1024

func isUnsafeLink(path string, rejectHardlink bool) bool {
	return fsguard.IsUnsafeLink(path, rejectHardlink)
}

func readRegularPrivateKeyNoFollow(keyPath string) ([]byte, error) {
	fd, err := syscall.Open(keyPath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), keyPath)
	defer f.Close()

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if (st.Mode & syscall.S_IFMT) != syscall.S_IFREG {
		return nil, fmt.Errorf("refusing to read non-regular private key file: %s", keyPath)
	}
	if (st.Mode & 0o077) != 0 {
		return nil, fmt.Errorf("private key file permissions %04o are too open (expected 0600; run `chmod 600 %s`): %s", st.Mode&0o777, keyPath, keyPath)
	}
	if st.Nlink > 1 {
		return nil, fmt.Errorf("refusing to read hardlinked private key: %s", keyPath)
	}
	if st.Size > maxPrivateKeyBytes {
		return nil, fmt.Errorf("private key file too large (%d bytes): %s", st.Size, keyPath)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPrivateKeyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPrivateKeyBytes {
		return nil, fmt.Errorf("private key file exceeds max size: %s", keyPath)
	}
	return data, nil
}

func lockKeyACLUnix(keyPath string) error {
	fd, err := syscall.Open(keyPath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if (st.Mode & syscall.S_IFMT) != syscall.S_IFREG {
		return fmt.Errorf("refusing to tighten ACL on non-regular private key file: %s", keyPath)
	}
	if st.Nlink > 1 {
		return fmt.Errorf("refusing to tighten ACL on hardlinked private key: %s", keyPath)
	}
	return syscall.Fchmod(fd, 0o600)
}

func lockKeyACLWindows(_ string, _ bool) error { return nil }
