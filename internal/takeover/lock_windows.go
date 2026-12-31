//go:build windows

package takeover

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/hughcube/agy-hub/internal/fsguard"
)

const (
	errSharingViolation = 32
	errMoreData         = 234
	cchRmMaxAppName     = 255
	cchRmMaxSvcName     = 63
	rmSessionKeyLen     = 32 + 1
	procTerminate       = 0x0001
	procSynchronize     = 0x00100000
	procQueryLimited    = 0x1000
)

var (
	modRstrtmgr             = windows.NewLazySystemDLL("rstrtmgr.dll")
	procRmStartSession      = modRstrtmgr.NewProc("RmStartSession")
	procRmRegisterResources = modRstrtmgr.NewProc("RmRegisterResources")
	procRmGetList           = modRstrtmgr.NewProc("RmGetList")
	procRmEndSession        = modRstrtmgr.NewProc("RmEndSession")
)

type rmUniqueProcess struct {
	ProcessID        uint32
	ProcessStartTime windows.Filetime
}

type rmProcessInfo struct {
	Process          rmUniqueProcess
	AppName          [cchRmMaxAppName + 1]uint16
	ServiceShortName [cchRmMaxSvcName + 1]uint16
	ApplicationType  uint32
	AppStatus        uint32
	TSSessionID      uint32
	Restartable      int32
}

// isUnsafeLinkPath delegates to fsguard for consistent fail-closed Windows reparse/junction/symlink checks.
func isUnsafeLinkPath(path string) bool {
	return fsguard.IsUnsafeLink(path, false)
}

// IsPresenceLockHeld probes a presence lock file with a non-blocking shared LockFileEx.
func IsPresenceLockHeld(lockPath string) bool {
	if isUnsafeLinkPath(lockPath) {
		return false
	}
	p16, err := windows.UTF16PtrFromString(lockPath)
	if err != nil {
		return false
	}
	attrs, err := windows.GetFileAttributes(p16)
	if err != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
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
		if errno, ok := err.(windows.Errno); ok && errno == errSharingViolation {
			return true
		}
		return false
	}
	defer windows.CloseHandle(h)

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return false
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return false
	}

	var ov windows.Overlapped
	// Non-blocking shared lock: does not conflict with concurrent readers, fails if held exclusively.
	if err := windows.LockFileEx(h, windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov); err != nil {
		return true
	}
	_ = windows.UnlockFileEx(h, 0, 1, 0, &ov)
	return false
}

// FindOSLockOwners queries Windows Restart Manager for PIDs holding an open handle to lockPath.
func FindOSLockOwners(lockPath string, _ []int) (bool, []int) {
	if isUnsafeLinkPath(lockPath) {
		return false, nil
	}
	_, lerr := os.Lstat(lockPath)
	if errors.Is(lerr, os.ErrNotExist) {
		return true, nil
	}
	if lerr != nil {
		return false, nil
	}
	p16Attr, err := windows.UTF16PtrFromString(lockPath)
	if err != nil {
		return false, nil
	}
	if attrs, err := windows.GetFileAttributes(p16Attr); err == nil && attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false, nil
	}
	realPath, err := filepath.EvalSymlinks(lockPath)
	if err != nil {
		realPath = lockPath
	}
	var session uint32
	var sessionKey [rmSessionKeyLen]uint16
	r1, _, _ := procRmStartSession.Call(
		uintptr(unsafe.Pointer(&session)),
		0,
		uintptr(unsafe.Pointer(&sessionKey[0])),
	)
	if r1 != 0 {
		return false, nil
	}
	defer procRmEndSession.Call(uintptr(session))

	p16, err := windows.UTF16PtrFromString(realPath)
	if err != nil {
		return false, nil
	}
	files := [1]*uint16{p16}
	r2, _, _ := procRmRegisterResources.Call(
		uintptr(session),
		1,
		uintptr(unsafe.Pointer(&files[0])),
		0, 0, 0, 0,
	)
	runtime.KeepAlive(p16)
	runtime.KeepAlive(files)
	if r2 != 0 {
		return false, nil
	}

	var needed, count, reason uint32
	for attempt := 0; attempt < 3; attempt++ {
		var buf []rmProcessInfo
		var rc uintptr
		if count > 0 {
			buf = make([]rmProcessInfo, count)
			rc, _, _ = procRmGetList.Call(
				uintptr(session),
				uintptr(unsafe.Pointer(&needed)),
				uintptr(unsafe.Pointer(&count)),
				uintptr(unsafe.Pointer(&buf[0])),
				uintptr(unsafe.Pointer(&reason)),
			)
			runtime.KeepAlive(buf)
		} else {
			rc, _, _ = procRmGetList.Call(
				uintptr(session),
				uintptr(unsafe.Pointer(&needed)),
				uintptr(unsafe.Pointer(&count)),
				0,
				uintptr(unsafe.Pointer(&reason)),
			)
		}
		if rc == errMoreData {
			count = needed + 4
			continue
		}
		if rc != 0 {
			return false, nil
		}
		seen := map[int]bool{}
		for i := uint32(0); i < count && int(i) < len(buf); i++ {
			if buf[i].Process.ProcessID > 0 {
				seen[int(buf[i].Process.ProcessID)] = true
			}
		}
		pids := make([]int, 0, len(seen))
		for p := range seen {
			pids = append(pids, p)
		}
		sort.Ints(pids)
		return true, pids
	}
	return false, nil
}

// terminatePIDVerified pins the kernel process handle, verifies create_time & exe name,
// runs preKillHook (final RPC verify + write takeover_events/<pid>.json), then terminates.
func terminatePIDVerified(pid int, expectedCTime string, preKillHook func() (bool, string, map[string]any)) (bool, string, map[string]any) {
	h, err := windows.OpenProcess(procTerminate|procSynchronize|procQueryLimited, false, uint32(pid))
	if err != nil {
		return false, "open_process_failed", map[string]any{"detail": err.Error()}
	}
	defer windows.CloseHandle(h)

	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return false, "process_identity_mismatch", map[string]any{"detail": "failed to verify process creation time"}
	}
	ft64 := (uint64(creation.HighDateTime) << 32) | uint64(creation.LowDateTime)
	actualCTime := fmt.Sprintf("win:%d", ft64)
	if expectedCTime == "" || actualCTime != expectedCTime {
		return false, "process_identity_mismatch", map[string]any{"detail": "PID creation time mismatch (PID reused)"}
	}

	buf := make([]uint16, 1024)
	sz := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &sz); err != nil {
		return false, "process_identity_mismatch", map[string]any{"detail": "failed to query process image name"}
	}
	exeName := strings.ToLower(filepath.Base(windows.UTF16ToString(buf[:sz])))
	if exeName != "agy" && exeName != "agy.exe" {
		return false, "process_identity_mismatch", map[string]any{"detail": "process image is not agy"}
	}

	if preKillHook != nil {
		ok, reason, extra := preKillHook()
		if !ok {
			return false, reason, extra
		}
	}

	if err := windows.TerminateProcess(h, 1); err != nil {
		// Check if already exited right before TerminateProcess.
		ev, _ := windows.WaitForSingleObject(h, 100)
		if ev == uint32(windows.WAIT_OBJECT_0) {
			return true, "", nil
		}
		return false, "terminate_failed", map[string]any{"detail": err.Error()}
	}
	ev, _ := windows.WaitForSingleObject(h, 5000)
	if ev != uint32(windows.WAIT_OBJECT_0) {
		time.Sleep(100 * time.Millisecond)
		ev2, _ := windows.WaitForSingleObject(h, 500)
		if ev2 != uint32(windows.WAIT_OBJECT_0) {
			return false, "terminate_timeout", map[string]any{"detail": "process did not exit within 5s"}
		}
	}
	return true, "", nil
}

func configureNotifyCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
}
