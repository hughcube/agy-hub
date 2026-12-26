//go:build windows

package procutil

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	processQueryLimitedInformation = 0x1000
	processSynchronize             = 0x00100000
	stillActive                    = 259
	processCommandLineInformation  = 60
)

type cmdlineCacheEntry struct {
	cmdline   string
	expiresAt time.Time // zero means no expiry (positive lookup); non-zero for short-TTL negative cache
}

const negativeCmdlineCacheTTL = 15 * time.Second

var (
	cmdlineCacheMu sync.Mutex
	cmdlineCache   = map[string]cmdlineCacheEntry{}
)

// IsPIDAlive checks whether a Windows process is still running.
func IsPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(processQueryLimitedInformation|processSynchronize, false, uint32(pid))
	if err == nil {
		defer windows.CloseHandle(h)
		ev, _ := windows.WaitForSingleObject(h, 0)
		return ev == uint32(windows.WAIT_TIMEOUT)
	}
	h, err = windows.OpenProcess(processQueryLimitedInformation, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == stillActive
}

// GetPIDCreateTime returns a stable creation-time fingerprint `win:<ft64>` for pid.
func GetPIDCreateTime(pid int) string {
	if pid <= 0 {
		return ""
	}
	h, err := windows.OpenProcess(processQueryLimitedInformation, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return ""
	}
	ft64 := (uint64(creation.HighDateTime) << 32) | uint64(creation.LowDateTime)
	if ft64 == 0 {
		return ""
	}
	return fmt.Sprintf("win:%d", ft64)
}

// GetProcessIdentity queries executable path, creation time, and full command line of pid.
func GetProcessIdentity(pid int) *ProcessIdentity {
	if pid <= 0 {
		return nil
	}
	// Open once with SYNCHRONIZE when permitted so liveness and identity come from the same kernel handle.
	h, err := windows.OpenProcess(processQueryLimitedInformation|processSynchronize, false, uint32(pid))
	if err == nil {
		ev, _ := windows.WaitForSingleObject(h, 0)
		if ev != uint32(windows.WAIT_TIMEOUT) {
			_ = windows.CloseHandle(h)
			return nil
		}
	} else {
		if !IsPIDAlive(pid) {
			return nil
		}
		h, err = windows.OpenProcess(processQueryLimitedInformation, false, uint32(pid))
		if err != nil {
			return nil
		}
	}
	defer windows.CloseHandle(h)

	var creation, exit, kernel, user windows.Filetime
	ctime := ""
	if windows.GetProcessTimes(h, &creation, &exit, &kernel, &user) == nil {
		ft64 := (uint64(creation.HighDateTime) << 32) | uint64(creation.LowDateTime)
		if ft64 > 0 {
			ctime = fmt.Sprintf("win:%d", ft64)
		}
	}

	buf := make([]uint16, 1024)
	sz := uint32(len(buf))
	exePath := ""
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &sz) == nil {
		exePath = windows.UTF16ToString(buf[:sz])
	}
	exeName := normalizeExeName(exePath)
	cmdline := queryWindowsCmdlineWithHandle(h, pid, ctime)

	return &ProcessIdentity{
		PID:        pid,
		ExePath:    exePath,
		ExeName:    exeName,
		Cmdline:    cmdline,
		CreateTime: ctime,
	}
}

// queryWindowsCmdlineNative reads ProcessCommandLineInformation directly via ntdll in microseconds
// without spawning powershell.exe. Requires only PROCESS_QUERY_LIMITED_INFORMATION on Win8.1+.
func queryWindowsCmdlineNative(h windows.Handle) (string, bool) {
	// Use 8-byte aligned []uint64 backing storage so casting to *windows.NTUnicodeString satisfies checkptr & Win64 alignment.
	buf := make([]uint64, 4096/8)
	bufBytes := uint32(len(buf) * 8)
	var retLen uint32
	err := windows.NtQueryInformationProcess(h, processCommandLineInformation, unsafe.Pointer(&buf[0]), bufBytes, &retLen)
	if err != nil && retLen > bufBytes && retLen <= 128*1024 {
		buf = make([]uint64, (retLen+7)/8)
		bufBytes = uint32(len(buf) * 8)
		err = windows.NtQueryInformationProcess(h, processCommandLineInformation, unsafe.Pointer(&buf[0]), bufBytes, &retLen)
	}
	if err != nil || int(unsafe.Sizeof(windows.NTUnicodeString{})) > int(bufBytes) {
		return "", false
	}
	basePtr := uintptr(unsafe.Pointer(&buf[0]))
	endPtr := basePtr + uintptr(bufBytes)
	us := (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0]))
	if us.Length == 0 || us.Buffer == nil {
		runtime.KeepAlive(buf)
		return "", true
	}
	if us.Length%2 != 0 {
		runtime.KeepAlive(buf)
		return "", false
	}
	strPtr := uintptr(unsafe.Pointer(us.Buffer))
	strBytes := uintptr(us.Length)
	if strPtr < basePtr || strPtr >= endPtr || strPtr%2 != 0 || strBytes > endPtr-strPtr {
		runtime.KeepAlive(buf)
		return "", false
	}
	charCount := int(us.Length / 2)
	u16 := unsafe.Slice(us.Buffer, charCount)
	res := strings.TrimSpace(windows.UTF16ToString(u16))
	runtime.KeepAlive(buf)
	return res, true
}

func queryWindowsCmdline(pid int, ctime string) string {
	var h windows.Handle
	if pid > 0 {
		if opened, err := windows.OpenProcess(processQueryLimitedInformation, false, uint32(pid)); err == nil {
			h = opened
			defer windows.CloseHandle(h)
		}
	}
	return queryWindowsCmdlineWithHandle(h, pid, ctime)
}

func queryWindowsCmdlineWithHandle(h windows.Handle, pid int, ctime string) string {
	cacheKey := ""
	if ctime != "" {
		cacheKey = fmt.Sprintf("%d|%s", pid, ctime)
		cmdlineCacheMu.Lock()
		if ent, ok := cmdlineCache[cacheKey]; ok {
			if ent.expiresAt.IsZero() || time.Now().Before(ent.expiresAt) {
				cmdlineCacheMu.Unlock()
				return ent.cmdline
			}
			delete(cmdlineCache, cacheKey)
		}
		cmdlineCacheMu.Unlock()
	}

	if h != 0 {
		if res, ok := queryWindowsCmdlineNative(h); ok {
			if cacheKey != "" {
				cmdlineCacheMu.Lock()
				if len(cmdlineCache) >= 256 {
					cmdlineCache = map[string]cmdlineCacheEntry{}
				}
				var exp time.Time
				if res == "" {
					exp = time.Now().Add(negativeCmdlineCacheTTL)
				}
				cmdlineCache[cacheKey] = cmdlineCacheEntry{cmdline: res, expiresAt: exp}
				cmdlineCacheMu.Unlock()
			}
			return res
		}
	}

	psExe := ""
	for _, envKey := range []string{"SystemRoot", "WINDIR"} {
		if root := strings.TrimSpace(os.Getenv(envKey)); root != "" {
			cand := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
			if info, err := os.Stat(cand); err == nil && !info.IsDir() {
				psExe = cand
				break
			}
		}
	}
	if psExe == "" {
		if p, err := exec.LookPath("powershell.exe"); err == nil {
			psExe = p
		} else if p, err := exec.LookPath("pwsh.exe"); err == nil {
			psExe = p
		} else {
			psExe = "powershell"
		}
	}
	script := fmt.Sprintf(
		"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "+
			"$p = Get-CimInstance Win32_Process -Filter 'ProcessId=%d' -ErrorAction SilentlyContinue; "+
			"if ($p -and $p.CommandLine) { [Console]::Out.Write($p.CommandLine) }",
		pid,
	)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, psExe, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.Output()
	if err != nil {
		// Short-TTL negative cache for lookup failures (e.g. PPL protected processes like Defender)
		// so repeated inspections do not repeatedly cold-start PowerShell/WMI while transient errors recover quickly.
		if cacheKey != "" {
			cmdlineCacheMu.Lock()
			if len(cmdlineCache) >= 256 {
				cmdlineCache = map[string]cmdlineCacheEntry{}
			}
			cmdlineCache[cacheKey] = cmdlineCacheEntry{cmdline: "", expiresAt: time.Now().Add(negativeCmdlineCacheTTL)}
			cmdlineCacheMu.Unlock()
		}
		return ""
	}
	res := strings.TrimSpace(string(out))
	if cacheKey != "" {
		cmdlineCacheMu.Lock()
		if len(cmdlineCache) >= 256 {
			cmdlineCache = map[string]cmdlineCacheEntry{}
		}
		var exp time.Time
		if res == "" {
			exp = time.Now().Add(negativeCmdlineCacheTTL)
		}
		cmdlineCache[cacheKey] = cmdlineCacheEntry{cmdline: res, expiresAt: exp}
		cmdlineCacheMu.Unlock()
	}
	return res
}

// ParentPIDMap returns a snapshot map of pid -> ppid using Toolhelp32Snapshot.
func ParentPIDMap() map[int]int {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil
	}
	m := make(map[int]int, 256)
	for {
		m[int(pe.ProcessID)] = int(pe.ParentProcessID)
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return m
}

// IsInsideProcessTree reports whether the current process is a descendant of any target PID.
func IsInsideProcessTree(targetPIDs ...int) bool {
	targets := make(map[int]bool, len(targetPIDs))
	for _, p := range targetPIDs {
		if p > 0 {
			targets[p] = true
		}
	}
	if len(targets) == 0 {
		return false
	}
	pmap := ParentPIDMap()
	cur := os.Getpid()
	visited := map[int]bool{}
	for depth := 0; depth < 256 && cur > 0; depth++ {
		if targets[cur] {
			return true
		}
		if visited[cur] {
			break
		}
		visited[cur] = true
		ppid, ok := pmap[cur]
		if !ok || ppid <= 0 || ppid == cur {
			break
		}
		cur = ppid
	}
	return false
}

// KillProcessTree force-terminates pid and its descendants on Windows.
func KillProcessTree(pid int) {
	KillProcessTreeVerified(pid, "")
}

// KillProcessTreeVerified force-terminates pid and its descendants on Windows after verifying expectedCTime.
func KillProcessTreeVerified(pid int, expectedCTime string) {
	if pid <= 0 {
		return
	}
	if expectedCTime != "" && !PIDMatchesCreateTime(pid, expectedCTime) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	taskkillExe := "taskkill.exe"
	if sr := strings.TrimSpace(os.Getenv("SystemRoot")); sr != "" {
		cand := filepath.Join(sr, "System32", "taskkill.exe")
		if _, err := os.Stat(cand); err == nil {
			taskkillExe = cand
		}
	}
	cmd := exec.CommandContext(ctx, taskkillExe, "/F", "/T", "/PID", strconv.Itoa(pid))
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	_ = cmd.Run()
}
