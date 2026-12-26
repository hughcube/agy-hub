//go:build windows

package fsguard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const (
	// Win32 IsReparseTagNameSurrogate bit: covers symlinks (0xA000000C), mount points/junctions (0xA0000003),
	// and WSL symlinks (0xA000001D), while allowing cloud-sync placeholders (0x9000xxxx).
	reparseTagNameSurrogateBit = 0x20000000
)

func isWinNotExistErr(err error) bool {
	return errors.Is(err, windows.ERROR_FILE_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_PATH_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_NOT_READY)
}

func isWinReparsePoint(path string, leaf bool) bool {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return true // fail closed on invalid UTF-16 / NUL byte
	}
	attrs, aerr := windows.GetFileAttributes(p16)
	if aerr != nil {
		if isWinNotExistErr(aerr) {
			return false
		}
		return true // fail closed on ACCESS_DENIED / CANT_ACCESS_FILE
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		if leaf {
			return true
		}
		// On ancestor directories, block name-surrogate reparse points (symlinks, NTFS junctions, WSL links)
		// without breaking unrelated cloud-sync reparse placeholders.
		var fd windows.Win32finddata
		h, ferr := windows.FindFirstFile(p16, &fd)
		if ferr != nil {
			return true
		}
		_ = windows.FindClose(h)
		return (fd.Reserved0 & reparseTagNameSurrogateBit) != 0
	}
	if leaf {
		fi, err := os.Lstat(path)
		return err == nil && fi.Mode()&os.ModeSymlink != 0
	}
	return false
}

func isWinHardlinked(path string) bool {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return true
	}
	h, err := windows.CreateFile(
		p16,
		windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if isWinNotExistErr(err) {
			return false
		}
		return true // fail closed when hardlink count cannot be verified
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return true
	}
	return info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 && info.NumberOfLinks > 1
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
		if isWinReparsePoint(cur, depth == 0) {
			return true
		}
		if depth == 0 && rejectHardlink && isWinHardlinked(cur) {
			return true
		}
		cur = parent
	}
	return true // fail closed if path exceeds max traversal depth
}

func openRegularNoFollow(path string) (*os.File, os.FileInfo, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, nil, err
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return nil, nil, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		_ = windows.CloseHandle(h)
		return nil, nil, fmt.Errorf("refusing to open non-regular or reparse file: %s", path)
	}
	f := os.NewFile(uintptr(h), path)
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
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		err := os.Rename(tmpPath, dstPath)
		if err == nil {
			return nil
		}
		lastErr = err
		var errno syscall.Errno
		if errors.As(err, &errno) && (errno == windows.ERROR_SHARING_VIOLATION || errno == windows.ERROR_ACCESS_DENIED) {
			time.Sleep(time.Duration(attempt+1) * 10 * time.Millisecond)
			continue
		}
		return err
	}
	return lastErr
}
