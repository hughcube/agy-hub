//go:build !windows

package ptyproc

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

// PTYProcess abstracts a POSIX PTY-attached child process with session/process-group cleanup.
type PTYProcess struct {
	pid      int
	cmd      *exec.Cmd
	master   *os.File
	slave    *os.File // Retained on Darwin until teardown so XNU does not flush t_outq on slave close.
	masterFD int

	mu          sync.Mutex
	activeReads int
	wantClose   bool
	exited      bool
	exitCode    int
	pgidCleaned bool
	terminating bool
	closed      bool
	ownerGrace  time.Duration
	waitDone    chan struct{}
	termDone    chan struct{}
}

// SpawnPTY launches args inside a new POSIX PTY session (pgid == pid).
func SpawnPTY(args []string, env []string, cwd string) (*PTYProcess, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("empty command args")
	}
	cmd := exec.Command(args[0], args[1:]...)
	if len(env) > 0 {
		cmd.Env = env
	}
	if cwd != "" {
		cmd.Dir = cwd
	}
	ptmx, tty, err := pty.Open()
	if err != nil {
		return nil, fmt.Errorf("pty.StartWithSize: %w", err)
	}
	// Preserve 512x40 winsize so long `#t=<bootstrapToken>` banners do not wrap.
	if err := pty.Setsize(ptmx, &pty.Winsize{Rows: 40, Cols: 512}); err != nil {
		_ = tty.Close()
		_ = ptmx.Close()
		return nil, fmt.Errorf("pty.StartWithSize: %w", err)
	}
	cmd.Stdin = tty
	cmd.Stdout = tty
	cmd.Stderr = tty
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
	}
	if err := cmd.Start(); err != nil {
		_ = tty.Close()
		_ = ptmx.Close()
		return nil, fmt.Errorf("pty.StartWithSize: %w", err)
	}
	// On macOS (Darwin), closing the last slave fd triggers XNU ptsclose() -> ttyclose() ->
	// ttyflush(FREAD|FWRITE), discarding unread bytes in t_outq if the child exits before the
	// parent drains them. Keeping our slave reference open until teardown preserves buffered
	// output across fast child exits; ReadChunk relies on p.exited + non-blocking reads so it
	// never hangs after exit. On Linux, closing tty immediately gives instant POLLHUP wakeups
	// while keeping buffered bytes readable.
	var retainedSlave *os.File
	if runtime.GOOS == "darwin" {
		retainedSlave = tty
	} else {
		_ = tty.Close()
	}
	// Extract the raw fd once and switch it to non-blocking mode. Calling ptmx.Fd()
	// repeatedly resets O_NONBLOCK to blocking in Go's os package; keeping it
	// non-blocking lets ReadChunk safely drain remaining bytes without ever hanging.
	masterFD := int(ptmx.Fd())
	_ = unix.SetNonblock(masterFD, true)
	p := &PTYProcess{
		pid:      cmd.Process.Pid,
		cmd:      cmd,
		master:   ptmx,
		slave:    retainedSlave,
		masterFD: masterFD,
		waitDone: make(chan struct{}),
		termDone: make(chan struct{}),
	}
	go func() {
		// Wait for exit without reaping the zombie first so pid/pgid stays pinned
		// until lingering grandchildren are killed, preventing PID/PGID reuse races.
		waitedWithoutReap := waitBeforeReap(p.pid)
		p.mu.Lock()
		if waitedWithoutReap && !p.pgidCleaned && p.pid > 0 {
			_ = unix.Kill(-p.pid, unix.SIGKILL)
		}
		// Mark pgidCleaned BEFORE cmd.Wait() reaps the PID so TerminateTree can never
		// signal -pid after the kernel releases p.pid for reuse.
		p.pgidCleaned = true
		p.mu.Unlock()

		err := cmd.Wait()
		code := 0
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else {
				code = -1
			}
		}
		p.mu.Lock()
		p.exited = true
		p.exitCode = code
		p.pgidCleaned = true
		p.mu.Unlock()
		close(p.waitDone)
	}()
	return p, nil
}

func (p *PTYProcess) PID() int { return p.pid }

func (p *PTYProcess) Poll() (int, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.exited {
		return p.exitCode, true
	}
	return 0, false
}

func readNonBlocking(fd int, buf []byte) (data []byte, eof bool, wouldBlock bool) {
	for {
		n, err := unix.Read(fd, buf)
		if n > 0 {
			return buf[:n], false, false
		}
		if err == nil {
			return nil, true, false
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
			return nil, false, true
		}
		// EIO / EBADF / other terminal read errors signify slave hangup/EOF.
		return nil, true, false
	}
}

func (p *PTYProcess) ReadChunk(size int) []byte {
	if size <= 0 {
		size = 4096
	}
	p.mu.Lock()
	f := p.master
	if p.closed || p.wantClose || f == nil {
		p.mu.Unlock()
		return nil
	}
	p.activeReads++
	fd := p.masterFD
	p.mu.Unlock()

	defer func() {
		var closeMaster, closeSlave *os.File
		p.mu.Lock()
		p.activeReads--
		if p.activeReads == 0 && p.wantClose {
			closeMaster = p.master
			p.master = nil
			closeSlave = p.slave
			p.slave = nil
		}
		p.mu.Unlock()
		if closeMaster != nil {
			_ = closeMaster.Close()
		}
		if closeSlave != nil {
			_ = closeSlave.Close()
		}
		runtime.KeepAlive(f)
	}()

	buf := make([]byte, size)
	pollFds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		p.mu.Lock()
		stop := p.closed || p.wantClose || p.master == nil
		exited := p.exited
		p.mu.Unlock()
		if stop {
			return nil
		}

		timeoutMs := 250
		if exited {
			// Process already exited; perform a non-blocking drain check so escaped
			// grandchildren holding the slave PTY fd cannot hang ReadChunk.
			timeoutMs = 0
		}
		pollFds[0].Revents = 0
		nready, err := unix.Poll(pollFds, timeoutMs)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return nil
		}
		if nready == 0 {
			p.mu.Lock()
			stop = p.closed || p.wantClose || p.master == nil
			nowExited := p.exited
			p.mu.Unlock()
			if stop {
				return nil
			}
			if exited || nowExited {
				// One final non-blocking read to drain any kernel-buffered bytes after exit.
				if data, _, _ := readNonBlocking(fd, buf); len(data) > 0 {
					return data
				}
				return nil
			}
			continue
		}

		rev := pollFds[0].Revents
		if rev&(unix.POLLIN|unix.POLLHUP) != 0 {
			// Always attempt a non-blocking drain even on POLLHUP without POLLIN:
			// on macOS (Darwin), closing the last slave fd sets POLLHUP alone even
			// while unread bytes remain in the PTY master buffer.
			data, eof, wouldBlock := readNonBlocking(fd, buf)
			if len(data) > 0 {
				return data
			}
			if eof || rev&unix.POLLHUP != 0 || exited {
				return nil
			}
			if wouldBlock {
				continue
			}
			return nil
		}
		if rev&(unix.POLLERR|unix.POLLNVAL) != 0 {
			return nil
		}
	}
}

func (p *PTYProcess) TerminateTree(grace time.Duration) {
	if grace < 500*time.Millisecond {
		grace = 500 * time.Millisecond
	}
	p.mu.Lock()
	if p.closed {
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
		select {
		case <-done:
		case <-time.After(waitGrace + 6*time.Second):
		}
		return
	}
	p.terminating = true
	p.ownerGrace = grace
	pid := p.pid
	sentTerm := false
	if !p.exited && !p.pgidCleaned && pid > 0 {
		_ = unix.Kill(-pid, unix.SIGTERM)
		sentTerm = true
	}
	p.mu.Unlock()

	defer func() {
		p.mu.Lock()
		p.closed = true
		p.terminating = false
		close(p.termDone)
		p.mu.Unlock()
	}()

	if sentTerm {
		if grace < 500*time.Millisecond {
			grace = 500 * time.Millisecond
		}
		select {
		case <-p.waitDone:
		case <-time.After(grace):
		}
	}

	p.mu.Lock()
	if !p.pgidCleaned && !p.exited && pid > 0 {
		p.pgidCleaned = true
		_ = unix.Kill(-pid, unix.SIGKILL)
	}
	p.wantClose = true
	var closeMaster, closeSlave *os.File
	if p.activeReads == 0 {
		closeMaster = p.master
		p.master = nil
		closeSlave = p.slave
		p.slave = nil
	}
	p.mu.Unlock()

	if closeMaster != nil {
		_ = closeMaster.Close()
	}
	if closeSlave != nil {
		_ = closeSlave.Close()
	}
	select {
	case <-p.waitDone:
	case <-time.After(2 * time.Second):
	}
}
