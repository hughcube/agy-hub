//go:build !windows

package ptyproc

import (
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
)

// PTYProcess abstracts a POSIX PTY-attached child process with session/process-group cleanup.
type PTYProcess struct {
	pid    int
	cmd    *exec.Cmd
	master *os.File

	mu          sync.Mutex
	exited      bool
	exitCode    int
	pgidCleaned bool
	terminating bool
	closed      bool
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
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 40, Cols: 512})
	if err != nil {
		return nil, fmt.Errorf("pty.StartWithSize: %w", err)
	}
	p := &PTYProcess{
		pid:      cmd.Process.Pid,
		cmd:      cmd,
		master:   ptmx,
		waitDone: make(chan struct{}),
		termDone: make(chan struct{}),
	}
	go func() {
		err := cmd.Wait()
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				code = -1
			}
		}
		p.mu.Lock()
		p.exited = true
		p.exitCode = code
		if !p.pgidCleaned && p.pid > 0 {
			p.pgidCleaned = true
			_ = syscall.Kill(-p.pid, syscall.SIGKILL)
		}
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

func (p *PTYProcess) ReadChunk(size int) []byte {
	p.mu.Lock()
	f := p.master
	if p.closed || f == nil {
		p.mu.Unlock()
		return nil
	}
	p.mu.Unlock()

	buf := make([]byte, size)
	n, err := f.Read(buf)
	if n > 0 {
		return buf[:n]
	}
	if err != nil {
		return nil
	}
	return nil
}

func (p *PTYProcess) TerminateTree(grace time.Duration) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	if p.terminating {
		done := p.termDone
		p.mu.Unlock()
		select {
		case <-done:
		case <-time.After(grace + 5*time.Second):
		}
		return
	}
	p.terminating = true
	pid := p.pid
	exited := p.exited
	p.mu.Unlock()

	defer func() {
		p.mu.Lock()
		p.closed = true
		p.terminating = false
		close(p.termDone)
		p.mu.Unlock()
	}()

	if !exited && pid > 0 {
		_ = syscall.Kill(-pid, syscall.SIGTERM)
		if grace < 500*time.Millisecond {
			grace = 500 * time.Millisecond
		}
		select {
		case <-p.waitDone:
		case <-time.After(grace):
		}
	}

	p.mu.Lock()
	if !p.pgidCleaned && pid > 0 {
		p.pgidCleaned = true
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
	f := p.master
	p.master = nil
	p.mu.Unlock()

	if f != nil {
		_ = f.Close()
	}
	select {
	case <-p.waitDone:
	case <-time.After(2 * time.Second):
	}
}
