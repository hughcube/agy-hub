//go:build windows

package service

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/hughcube/agy-hub/internal/config"
)

const runKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`

var (
	modKernel32     = windows.NewLazySystemDLL("kernel32.dll")
	procFreeConsole = modKernel32.NewProc("FreeConsole")
)

// DetachConsoleForDaemon detaches the daemon from any attached Windows console window.
func DetachConsoleForDaemon() {
	_, _, _ = procFreeConsole.Call()
}

const (
	ioReparseTagMountPoint = 0xA0000003
	ioReparseTagSymlink    = 0xA000000C
)

func isWinReparsePoint(path string, leaf bool) bool {
	p16, err := windows.UTF16PtrFromString(path)
	if err == nil {
		attrs, aerr := windows.GetFileAttributes(p16)
		if aerr == nil && attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			if leaf {
				return true
			}
			// On ancestor directories, block NTFS junctions (mount points) and symlinks
			// without breaking unrelated cloud-sync reparse placeholders.
			var fd windows.Win32finddata
			h, ferr := windows.FindFirstFile(p16, &fd)
			if ferr != nil {
				return true
			}
			_ = windows.FindClose(h)
			return fd.Reserved0 == ioReparseTagSymlink || fd.Reserved0 == ioReparseTagMountPoint
		}
	}
	if leaf {
		fi, err := os.Lstat(path)
		return err == nil && fi.Mode()&os.ModeSymlink != 0
	}
	return false
}

// isUnsafeLink returns true if path or any of its existing ancestor directories (below volume root)
// is a Windows symlink or NTFS junction/reparse point.
func isUnsafeLink(path string) bool {
	clean := filepath.Clean(path)
	if clean == "" || clean == "." {
		return false
	}
	if abs, err := filepath.Abs(clean); err == nil {
		clean = abs
	}
	cur := clean
	for depth := 0; depth < 64; depth++ {
		parent := filepath.Dir(cur)
		if parent == cur {
			return false // reached volume root cleanly
		}
		if isWinReparsePoint(cur, depth == 0) {
			return true
		}
		cur = parent
	}
	return true // fail closed if path exceeds max traversal depth
}

// InstanceLock holds a non-blocking exclusive OS file lock on lockPath.
type InstanceLock struct {
	path string
	f    *os.File
}

func openNoReparse(path string, access uint32, share uint32, createmode uint32) (*os.File, error) {
	if isUnsafeLink(path) {
		return nil, fmt.Errorf("refusing to open symlink/reparse point path: %s", path)
	}
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		p16,
		access,
		share,
		nil,
		createmode,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("refusing to open symlink/reparse point: %s", path)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("refusing to open directory: %s", path)
	}
	return os.NewFile(uintptr(h), path), nil
}

func AcquireInstanceLock(lockPath string) (*InstanceLock, error) {
	dir := filepath.Dir(lockPath)
	if isSymlink(dir) {
		return nil, fmt.Errorf("refusing to lock under symlink directory: %s", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if isUnsafeLink(lockPath) {
		return nil, fmt.Errorf("refusing to lock symlink/reparse point: %s", lockPath)
	}
	f, err := openNoReparse(
		lockPath,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		windows.OPEN_ALWAYS,
	)
	if err != nil {
		return nil, err
	}
	h := windows.Handle(f.Fd())
	var ov windows.Overlapped
	err = windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("instance lock already held: %w", err)
	}
	return &InstanceLock{path: lockPath, f: f}, nil
}

func (l *InstanceLock) Release() {
	if l == nil || l.f == nil {
		return
	}
	h := windows.Handle(l.f.Fd())
	var ov windows.Overlapped
	_ = windows.UnlockFileEx(h, 0, 1, 0, &ov)
	_ = l.f.Close()
	l.f = nil
}

func IsLockHeld(lockPath string) bool {
	fi, err := os.Lstat(lockPath)
	if err != nil || isUnsafeLink(lockPath) || fi.IsDir() {
		return false
	}
	p16, err := windows.UTF16PtrFromString(lockPath)
	if err != nil {
		return false
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return errors.Is(err, windows.ERROR_SHARING_VIOLATION)
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return false
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return false
	}
	// Shared non-blocking lock probe: succeeds when no exclusive daemon lock is held and never contends with other readers.
	var ov windows.Overlapped
	if err := windows.LockFileEx(h, windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov); err != nil {
		return errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_SHARING_VIOLATION)
	}
	_ = windows.UnlockFileEx(h, 0, 1, 0, &ov)
	return false
}

func openAppendNoFollow(path string) (*os.File, error) {
	return openNoReparse(
		path,
		windows.FILE_APPEND_DATA|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		windows.OPEN_ALWAYS,
	)
}

// OpenReadOnlyShareDelete opens a regular non-reparse file for reading with FILE_SHARE_DELETE
// so `agy-hub log -f` never blocks lumberjack rename-based log rotation on Windows.
func OpenReadOnlyShareDelete(path string) (*os.File, error) {
	return openNoReparse(
		path,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		windows.OPEN_EXISTING,
	)
}

func startDetachedProcess(exe string, args []string, errLogFile string) (int, error) {
	errF, err := openAppendNoSymlink(errLogFile)
	if err != nil {
		return 0, err
	}
	defer errF.Close()

	// Try with CREATE_BREAKAWAY_FROM_JOB first so daemon escapes caller Job Objects; fallback without it.
	flagsList := []uint32{
		windows.DETACHED_PROCESS | windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_BREAKAWAY_FROM_JOB,
		windows.DETACHED_PROCESS | windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP,
	}
	var lastErr error
	for _, fl := range flagsList {
		cmd := exec.Command(exe, args...)
		cmd.Stdin = nil
		cmd.Stdout = nil
		cmd.Stderr = errF
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: fl}
		if err := cmd.Start(); err == nil {
			pid := cmd.Process.Pid
			_ = cmd.Process.Release()
			return pid, nil
		} else {
			lastErr = err
		}
	}
	return 0, lastErr
}

// RegisterAutostart installs a Windows HKCU\...\Run entry.
func RegisterAutostart(paths *config.ResolvedPaths, exe string, extraArgs []string) (string, error) {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
	if err != nil {
		return "", err
	}
	defer k.Close()

	parts := []string{quoteCmdPart(exe)}
	for _, a := range extraArgs {
		parts = append(parts, quoteCmdPart(a))
	}
	val := strings.Join(parts, " ")
	if err := k.SetStringValue(paths.ServiceName, val); err != nil {
		return "", err
	}
	return `HKCU\` + runKeyPath + `\` + paths.ServiceName, nil
}

func UnregisterAutostart(paths *config.ResolvedPaths) (bool, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
	if err != nil {
		return false, nil
	}
	defer k.Close()
	if err := k.DeleteValue(paths.ServiceName); err != nil {
		if err == registry.ErrNotExist {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func GetAutostartStatus(paths *config.ResolvedPaths) (bool, string) {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.QUERY_VALUE)
	if err != nil {
		return false, ""
	}
	defer k.Close()
	val, _, err := k.GetStringValue(paths.ServiceName)
	if err != nil {
		return false, ""
	}
	return true, val
}

func stopManagedAutostartService(_ *config.ResolvedPaths) {}

func quoteCmdPart(s string) string {
	return syscall.EscapeArg(s)
}

func EnableVTMode() bool {
	ok := false
	for _, h := range []windows.Handle{windows.Stdout, windows.Stderr} {
		var mode uint32
		if windows.GetConsoleMode(h, &mode) == nil {
			if windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) == nil {
				ok = true
			}
		}
	}
	return ok
}
