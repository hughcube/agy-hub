//go:build !windows

package keys

import (
	"os"
	"syscall"
)

func isUnsafeLink(path string, rejectHardlink bool) bool {
	fi, err := os.Lstat(path)
	if err != nil {
		return false
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return true
	}
	if rejectHardlink && !fi.IsDir() {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
			return true
		}
	}
	return false
}

func lockKeyACLWindows(_ string, _ bool) error { return nil }
