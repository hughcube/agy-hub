//go:build windows

package ptyproc

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	extendedStartupinfoPresent    = 0x00080000
	createUnicodeEnvironment      = 0x00000400
	createSuspended               = 0x00000004
	procThreadAttrPseudoconsole   = 0x00020016
	startfUseStdHandles           = 0x00000100
)

var (
	modKernel32                        = windows.NewLazySystemDLL("kernel32.dll")
	procCreatePseudoConsole            = modKernel32.NewProc("CreatePseudoConsole")
	procClosePseudoConsole             = modKernel32.NewProc("ClosePseudoConsole")
	procInitializeProcThreadAttrList   = modKernel32.NewProc("InitializeProcThreadAttributeList")
	procUpdateProcThreadAttribute      = modKernel32.NewProc("UpdateProcThreadAttribute")
	procDeleteProcThreadAttributeList  = modKernel32.NewProc("DeleteProcThreadAttributeList")
)

type startupInfoEx struct {
	StartupInfo   windows.StartupInfo
	AttributeList uintptr
}

// PTYProcess abstracts a cross-platform PTY-attached child process with tree cleanup.
type PTYProcess struct {
	pid        int
	hpc        uintptr
	hProc      windows.Handle
	runJob     windows.Handle
	rOut       windows.Handle
	wIn        windows.Handle

	mu            sync.Mutex
	cond          *sync.Cond
	activeReads   int
	stopDrain     bool
	wantCloseROut bool
	terminating   bool
	terminated    bool
	handlesClosed bool
	ownerGrace    time.Duration
	lastExitCode  int
	hasExitCode   bool
	termDone      chan struct{}
}

func quoteWinArg(a string) string {
	return syscall.EscapeArg(a)
}

func buildWinCmdline(args []string) string {
	parts := make([]string, len(args))
	for i, a := range args {
		parts[i] = quoteWinArg(a)
	}
	return strings.Join(parts, " ")
}

func envEntryUpperKey(kv string) string {
	if k, _, ok := strings.Cut(kv, "="); ok {
		return strings.ToUpper(k)
	}
	return strings.ToUpper(kv)
}

func buildWinEnvBlock(env []string) []uint16 {
	// Win32 CreateProcessW with CREATE_UNICODE_ENVIRONMENT requires keys sorted
	// case-insensitively in ascending lexical order.
	sorted := make([]string, 0, len(env))
	for _, kv := range env {
		if kv == "" {
			continue
		}
		sorted = append(sorted, kv)
	}
	sort.SliceStable(sorted, func(i, j int) bool {
		return envEntryUpperKey(sorted[i]) < envEntryUpperKey(sorted[j])
	})

	var out []uint16
	for _, kv := range sorted {
		u, err := windows.UTF16FromString(kv)
		if err != nil {
			continue
		}
		out = append(out, u...)
	}
	out = append(out, 0)
	if len(out) == 1 {
		out = append(out, 0)
	}
	return out
}

// SpawnPTY launches args attached to a Windows ConPTY (512x40) bound to a per-run Job Object.
func SpawnPTY(args []string, env []string, cwd string) (*PTYProcess, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("empty command args")
	}
	for _, p := range []*windows.LazyProc{
		procCreatePseudoConsole,
		procClosePseudoConsole,
		procInitializeProcThreadAttrList,
		procUpdateProcThreadAttribute,
		procDeleteProcThreadAttributeList,
	} {
		if err := p.Find(); err != nil {
			return nil, fmt.Errorf("Windows ConPTY API %s unavailable (requires Windows 10 1809+): %w", p.Name, err)
		}
	}

	var rIn, wIn, rOut, wOut windows.Handle
	if err := windows.CreatePipe(&rIn, &wIn, nil, 0); err != nil {
		return nil, fmt.Errorf("CreatePipe(in): %w", err)
	}
	if err := windows.CreatePipe(&rOut, &wOut, nil, 0); err != nil {
		_ = windows.CloseHandle(rIn)
		_ = windows.CloseHandle(wIn)
		return nil, fmt.Errorf("CreatePipe(out): %w", err)
	}

	// 512 cols x 40 rows prevents long `#t=<bootstrapToken>` banners from wrapping.
	coord := uintptr((40 << 16) | 512)
	var hpc uintptr
	r1, _, _ := procCreatePseudoConsole.Call(coord, uintptr(rIn), uintptr(wOut), 0, uintptr(unsafe.Pointer(&hpc)))
	_ = windows.CloseHandle(rIn)
	_ = windows.CloseHandle(wOut)
	if r1 != 0 {
		_ = windows.CloseHandle(wIn)
		_ = windows.CloseHandle(rOut)
		return nil, fmt.Errorf("CreatePseudoConsole failed: HRESULT 0x%x", r1)
	}

	var attrSize uintptr
	_, _, _ = procInitializeProcThreadAttrList.Call(0, 1, 0, uintptr(unsafe.Pointer(&attrSize)))
	if attrSize == 0 {
		_, _, _ = procClosePseudoConsole.Call(hpc)
		_ = windows.CloseHandle(wIn)
		_ = windows.CloseHandle(rOut)
		return nil, fmt.Errorf("InitializeProcThreadAttributeList returned zero attribute size")
	}
	attrBuf := make([]byte, attrSize)
	attrPtr := uintptr(unsafe.Pointer(&attrBuf[0]))
	okInit, _, errInit := procInitializeProcThreadAttrList.Call(attrPtr, 1, 0, uintptr(unsafe.Pointer(&attrSize)))
	if okInit == 0 {
		_, _, _ = procClosePseudoConsole.Call(hpc)
		_ = windows.CloseHandle(wIn)
		_ = windows.CloseHandle(rOut)
		return nil, fmt.Errorf("InitializeProcThreadAttributeList: %w", errInit)
	}
	defer func() {
		_, _, _ = procDeleteProcThreadAttributeList.Call(attrPtr)
		runtime.KeepAlive(attrBuf)
	}()

	okUpd, _, errUpd := procUpdateProcThreadAttribute.Call(
		attrPtr, 0, procThreadAttrPseudoconsole, hpc, unsafe.Sizeof(hpc), 0, 0,
	)
	if okUpd == 0 {
		_, _, _ = procClosePseudoConsole.Call(hpc)
		_ = windows.CloseHandle(wIn)
		_ = windows.CloseHandle(rOut)
		return nil, fmt.Errorf("UpdateProcThreadAttribute: %w", errUpd)
	}

	var si startupInfoEx
	si.StartupInfo.Cb = uint32(unsafe.Sizeof(si))
	// Set STARTF_USESTDHANDLES while leaving StdInput/StdOutput/StdError at 0 so the child
	// does not inherit redirected parent pipe handles instead of binding to ConPTY.
	si.StartupInfo.Flags = startfUseStdHandles
	si.AttributeList = attrPtr

	cmdline, err := windows.UTF16PtrFromString(buildWinCmdline(args))
	if err != nil {
		_, _, _ = procClosePseudoConsole.Call(hpc)
		_ = windows.CloseHandle(wIn)
		_ = windows.CloseHandle(rOut)
		return nil, err
	}
	var cwdPtr *uint16
	if cwd != "" {
		cwdPtr, _ = windows.UTF16PtrFromString(cwd)
	}
	var envPtr *uint16
	var envBlock []uint16
	if len(env) > 0 {
		envBlock = buildWinEnvBlock(env)
		if len(envBlock) > 0 {
			envPtr = &envBlock[0]
		}
	}

	var pi windows.ProcessInformation
	flags := uint32(extendedStartupinfoPresent | createUnicodeEnvironment | createSuspended)
	err = windows.CreateProcess(
		nil,
		cmdline,
		nil,
		nil,
		false,
		flags,
		envPtr,
		cwdPtr,
		&si.StartupInfo,
		&pi,
	)
	runtime.KeepAlive(attrBuf)
	runtime.KeepAlive(envBlock)
	if err != nil {
		_, _, _ = procClosePseudoConsole.Call(hpc)
		_ = windows.CloseHandle(wIn)
		_ = windows.CloseHandle(rOut)
		return nil, fmt.Errorf("CreateProcess(ConPTY): %w", err)
	}

	var runJob windows.Handle
	if j, jerr := createKillOnCloseJob(); jerr == nil {
		if err := windows.AssignProcessToJobObject(j, pi.Process); err == nil {
			runJob = j
		} else {
			slog.Warn("AssignProcessToJobObject failed for per-run job", "pid", pi.ProcessId, "error", err)
			_ = windows.CloseHandle(j)
			if sj := getSharedJob(); sj != 0 {
				if serr := windows.AssignProcessToJobObject(sj, pi.Process); serr != nil {
					slog.Warn("AssignProcessToJobObject failed for shared job", "pid", pi.ProcessId, "error", serr)
				}
			}
		}
	} else if sj := getSharedJob(); sj != 0 {
		if serr := windows.AssignProcessToJobObject(sj, pi.Process); serr != nil {
			slog.Warn("AssignProcessToJobObject failed for shared job", "pid", pi.ProcessId, "error", serr)
		}
	}

	_, _ = windows.ResumeThread(pi.Thread)
	_ = windows.CloseHandle(pi.Thread)

	p := &PTYProcess{
		pid:      int(pi.ProcessId),
		hpc:      hpc,
		hProc:    pi.Process,
		runJob:   runJob,
		rOut:     rOut,
		wIn:      wIn,
		termDone: make(chan struct{}),
	}
	p.cond = sync.NewCond(&p.mu)
	return p, nil
}

func (p *PTYProcess) PID() int { return p.pid }

func (p *PTYProcess) isAliveRaw() bool {
	p.mu.Lock()
	h := p.hProc
	p.mu.Unlock()
	if h == 0 {
		return false
	}
	ev, _ := windows.WaitForSingleObject(h, 0)
	return ev == uint32(windows.WAIT_TIMEOUT)
}

// Poll returns (exitCode, exited). Holds p.mu during non-blocking WaitForSingleObject(0) to prevent hProc use-after-close.
func (p *PTYProcess) Poll() (int, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.hProc == 0 || p.handlesClosed {
		if p.hasExitCode {
			return p.lastExitCode, true
		}
		return -1, true
	}
	ev, _ := windows.WaitForSingleObject(p.hProc, 0)
	if ev == uint32(windows.WAIT_TIMEOUT) {
		return 0, false
	}
	var code uint32
	if err := windows.GetExitCodeProcess(p.hProc, &code); err != nil {
		if p.hasExitCode {
			return p.lastExitCode, true
		}
		return -1, true
	}
	p.lastExitCode = int(int32(code))
	p.hasExitCode = true
	return p.lastExitCode, true
}

// ReadChunk reads up to size bytes from the ConPTY output pipe. Returns nil on EOF/shutdown.
func (p *PTYProcess) ReadChunk(size int) []byte {
	if size <= 0 {
		size = 4096
	}
	p.mu.Lock()
	if p.stopDrain || p.rOut == 0 {
		p.mu.Unlock()
		return nil
	}
	h := p.rOut
	p.activeReads++
	p.mu.Unlock()

	defer func() {
		p.mu.Lock()
		p.activeReads--
		if p.activeReads == 0 && p.wantCloseROut && p.rOut != 0 {
			_ = windows.CloseHandle(p.rOut)
			p.rOut = 0
			p.wantCloseROut = false
		}
		p.cond.Broadcast()
		p.mu.Unlock()
	}()

	buf := make([]byte, size)
	var n uint32
	err := windows.ReadFile(h, buf, &n, nil)
	if err != nil || n == 0 {
		return nil
	}
	return buf[:n]
}

// TerminateTree gracefully stops the process (Ctrl+C while keeping output drain alive),
// then terminates the Job Object / process tree and closes ConPTY without deadlocking.
func (p *PTYProcess) TerminateTree(grace time.Duration) {
	p.mu.Lock()
	if p.terminated {
		p.mu.Unlock()
		return
	}
	if p.terminating {
		done := p.termDone
		waitGrace := p.ownerGrace
		if grace > waitGrace {
			waitGrace = grace
		}
		p.mu.Unlock()
		// Cover first caller's grace + taskkill (5s) + WaitForSingleObject (2s) + ClosePseudoConsole (3s) + reader drain (2s) + margin.
		select {
		case <-done:
		case <-time.After(waitGrace + 14*time.Second):
		}
		return
	}
	p.terminating = true
	p.ownerGrace = grace
	wIn := p.wIn
	hpc := p.hpc
	runJob := p.runJob
	hProc := p.hProc
	pid := p.pid
	p.mu.Unlock()

	defer func() {
		p.mu.Lock()
		p.terminated = true
		p.terminating = false
		close(p.termDone)
		p.mu.Unlock()
	}()

	// 1. Send Ctrl+C and wait up to grace while output pipe continues draining.
	if wIn != 0 && grace > 0 && p.isAliveRaw() {
		var written uint32
		_ = windows.WriteFile(wIn, []byte{0x03}, &written, nil)
		deadline := time.Now().Add(grace)
		for time.Now().Before(deadline) {
			if !p.isAliveRaw() {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}

	// 2. Unconditionally clean up entire tree (even if main process exited on Ctrl+C, grandchildren may linger).
	jobTerminated := false
	if runJob != 0 {
		if err := windows.TerminateJobObject(runJob, 1); err == nil {
			jobTerminated = true
		}
		_ = windows.CloseHandle(runJob)
		p.mu.Lock()
		p.runJob = 0
		p.mu.Unlock()
	}
	if hProc != 0 && (p.isAliveRaw() || !jobTerminated) {
		tkCtx, tkCancel := context.WithTimeout(context.Background(), 5*time.Second)
		taskkillExe := "taskkill.exe"
		if sr := strings.TrimSpace(os.Getenv("SystemRoot")); sr != "" {
			cand := filepath.Join(sr, "System32", "taskkill.exe")
			if _, serr := os.Stat(cand); serr == nil {
				taskkillExe = cand
			}
		}
		cmd := exec.CommandContext(tkCtx, taskkillExe, "/F", "/T", "/PID", strconv.Itoa(pid))
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
		_ = cmd.Run()
		tkCancel()
		if p.isAliveRaw() {
			_ = windows.TerminateProcess(hProc, 1)
			_, _ = windows.WaitForSingleObject(hProc, 2000)
		}
	}

	// 3. Close ConPTY in a watchdog goroutine (still keeping drain active so conhost never deadlocks).
	if hpc != 0 {
		closed := make(chan struct{})
		go func() {
			_, _, _ = procClosePseudoConsole.Call(hpc)
			close(closed)
		}()
		select {
		case <-closed:
		case <-time.After(3 * time.Second):
			slog.Warn("ClosePseudoConsole exceeded 3s watchdog timeout", "pid", pid)
		}
	}

	// 4. Stop drain, cancel any pending ReadFile, wait for readers via p.cond, then release handles.
	p.mu.Lock()
	p.stopDrain = true
	deadline := time.Now().Add(2 * time.Second)
	stopRetry := make(chan struct{})
	go func() {
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopRetry:
				return
			case <-ticker.C:
				p.mu.Lock()
				if p.activeReads > 0 && p.rOut != 0 {
					_ = windows.CancelIoEx(p.rOut, nil)
				}
				p.cond.Broadcast()
				p.mu.Unlock()
			}
		}
	}()
	for p.activeReads > 0 && time.Now().Before(deadline) {
		if p.rOut != 0 {
			_ = windows.CancelIoEx(p.rOut, nil)
		}
		p.cond.Wait()
	}
	close(stopRetry)

	if !p.handlesClosed {
		p.handlesClosed = true
		if p.wIn != 0 {
			_ = windows.CloseHandle(p.wIn)
			p.wIn = 0
		}
		if p.rOut != 0 {
			if p.activeReads == 0 {
				_ = windows.CloseHandle(p.rOut)
				p.rOut = 0
			} else {
				// Defer closing rOut until the last ReadChunk exits so the handle never leaks.
				p.wantCloseROut = true
			}
		}
		if p.hProc != 0 {
			if !p.hasExitCode {
				ev, _ := windows.WaitForSingleObject(p.hProc, 0)
				if ev != uint32(windows.WAIT_TIMEOUT) {
					var code uint32
					if windows.GetExitCodeProcess(p.hProc, &code) == nil {
						p.lastExitCode = int(int32(code))
						p.hasExitCode = true
					}
				}
			}
			_ = windows.CloseHandle(p.hProc)
			p.hProc = 0
		}
		p.hpc = 0
	}
	p.mu.Unlock()
}
