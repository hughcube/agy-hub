package fsguard

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

// IsUnsafeLink reports whether path or any existing ancestor directory (below filesystem root)
// is a symlink or (on Windows) an NTFS junction/reparse point. When rejectHardlink is true,
// regular files with more than one hard link are also treated as unsafe.
func IsUnsafeLink(path string, rejectHardlink bool) bool {
	return isUnsafeLink(path, rejectHardlink)
}

// OpenRegularNoFollow opens an existing regular file without following symlinks/reparse points
// and without blocking on FIFOs. It validates ancestor directories before opening.
func OpenRegularNoFollow(path string) (*os.File, os.FileInfo, error) {
	if isUnsafeLink(path, false) {
		return nil, nil, fmt.Errorf("refusing to open symlink/reparse path: %s", path)
	}
	return openRegularNoFollow(path)
}

// ReadRegularFileNoFollow safely reads a regular file without following symlinks/reparse points,
// enforcing an upper bound maxBytes (if maxBytes > 0).
func ReadRegularFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	f, fi, err := OpenRegularNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if maxBytes > 0 && fi.Size() > maxBytes {
		return nil, fmt.Errorf("file %s exceeds max size (%d > %d)", path, fi.Size(), maxBytes)
	}
	var r io.Reader = f
	if maxBytes > 0 {
		r = io.LimitReader(f, maxBytes+1)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds max size (%d)", path, maxBytes)
	}
	return data, nil
}

// RenameAtomic atomically moves tmpPath to dstPath, retrying transient Windows sharing/access errors.
func RenameAtomic(tmpPath, dstPath string) error {
	return renameAtomic(tmpPath, dstPath)
}

// AtomicWriteFile safely writes data to path via a same-directory temp file and atomic rename.
// It rejects symlinks/reparse points on both the target file and any ancestor directory.
func AtomicWriteFile(path string, data []byte, perm os.FileMode) error {
	return AtomicWriteFileWithPrep(path, data, perm, nil)
}

// AtomicWriteFileWithPrep is like AtomicWriteFile but invokes prepFn(tmpPath) on the newly created
// temp file before writing data (for example, to lock Windows DACLs before private key bytes are written).
func AtomicWriteFileWithPrep(path string, data []byte, perm os.FileMode, prepFn func(tmpPath string) error) error {
	dir := filepath.Dir(path)
	if isUnsafeLink(dir, false) {
		return fmt.Errorf("refusing to write under symlink/reparse directory: %s", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if isUnsafeLink(dir, false) {
		return fmt.Errorf("refusing to write under symlink/reparse directory: %s", dir)
	}
	if isUnsafeLink(path, false) {
		return fmt.Errorf("refusing to overwrite symlink/reparse file: %s", path)
	}

	tmp, err := os.CreateTemp(dir, ".agy-atomic-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(perm); err != nil {
			cleanup()
			return err
		}
	}
	if prepFn != nil {
		if err := prepFn(tmpName); err != nil {
			cleanup()
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if isUnsafeLink(path, false) {
		_ = os.Remove(tmpName)
		return fmt.Errorf("refusing to overwrite symlink/reparse file: %s", path)
	}
	if err := renameAtomic(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}
