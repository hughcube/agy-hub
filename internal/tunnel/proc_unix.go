//go:build !windows

package tunnel

import (
	"os/exec"
	"syscall"
)

func configureSSHProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}
}
