//go:build windows

package procutil

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
)

var (
	cmdlineCacheMu sync.Mutex
	cmdlineCache   = map[string]string{}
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
	h, err := windows.OpenProcess(processQueryLimitedInformation, false, uint32(pid))
	if err != nil {
		return nil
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
	cmdline := queryWindowsCmdline(pid, ctime)

	return &ProcessIdentity{
		PID:        pid,
		ExePath:    exePath,
		ExeName:    exeName,
		Cmdline:    cmdline,
		CreateTime: ctime,
	}
}

func queryWindowsCmdline(pid int, ctime string) string {
	cacheKey := ""
	if ctime != "" {
		cacheKey = fmt.Sprintf("%d|%s", pid, ctime)
		cmdlineCacheMu.Lock()
		if v, ok := cmdlineCache[cacheKey]; ok {
			cmdlineCacheMu.Unlock()
			return v
		}
		cmdlineCacheMu.Unlock()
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
		return ""
	}
	res := strings.TrimSpace(string(out))
	if res != "" && cacheKey != "" {
		cmdlineCacheMu.Lock()
		if len(cmdlineCache) >= 128 {
			cmdlineCache = map[string]string{}
		}
		cmdlineCache[cacheKey] = res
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
	if pid <= 0 {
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
