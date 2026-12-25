//go:build !windows

package assets

import (
	"fmt"
	"os"
	"syscall"
)

func openRegularNoFollow(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || (st.Mode&syscall.S_IFMT) != syscall.S_IFREG {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("refusing non-regular file: %s", path)
	}
	return os.NewFile(uintptr(fd), path), nil
}
