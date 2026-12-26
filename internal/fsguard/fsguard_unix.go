//go:build !windows

package fsguard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

func isDarwinSystemRootLink(path string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	clean := filepath.Clean(path)
	if clean != "/tmp" && clean != "/var" && clean != "/etc" {
		return false
	}
	resolved, err := filepath.EvalSymlinks(clean)
	return err == nil && resolved == "/private"+clean
}

func isUnsafeLink(path string, rejectHardlink bool) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	clean := filepath.Clean(path)
	abs, err := filepath.Abs(clean)
	if err != nil {
		return true // fail closed when relative path cannot be resolved
	}
	clean = abs
	cur := clean
	for depth := 0; depth < 64; depth++ {
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		if !isDarwinSystemRootLink(cur) {
			fi, err := os.Lstat(cur)
			if err != nil {
				// Fail closed on unexpected stat errors (e.g. EACCES) to match Windows semantics;
				// only missing paths (ENOENT/ENOTDIR) may be skipped while traversing ancestors.
				if !os.IsNotExist(err) && !errors.Is(err, syscall.ENOTDIR) {
					return true
				}
			} else {
				if fi.Mode()&os.ModeSymlink != 0 {
					return true
				}
				if depth == 0 && rejectHardlink && !fi.IsDir() {
					if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
						return true
					}
				}
			}
		}
		cur = parent
	}
	return true // fail closed if path exceeds max traversal depth
}

func openRegularNoFollow(path string) (*os.File, os.FileInfo, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("refusing to open non-regular file: %s", path)
	}
	return f, fi, nil
}

func renameAtomic(tmpPath, dstPath string) error {
	return os.Rename(tmpPath, dstPath)
}
