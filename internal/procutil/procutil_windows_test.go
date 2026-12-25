//go:build windows

package procutil

import (
	"os"
	"strings"
	"testing"
)

func TestQueryWindowsCmdlineCurrentAndUTF8(t *testing.T) {
	selfPID := os.Getpid()
	ctime := GetPIDCreateTime(selfPID)
	if ctime == "" {
		t.Fatalf("expected non-empty CreateTime for self PID %d", selfPID)
	}

	cmdStr := queryWindowsCmdline(selfPID, ctime)
	if cmdStr == "" {
		t.Fatalf("expected non-empty queryWindowsCmdline output for self PID %d", selfPID)
	}

	// Verify UTF-8 Chinese characters in child command line are preserved without mojibake.
	const utf8Arg = `--win-utf8-path=C:\测试目录\用户配置_αβγ`
	child := startHelperProcess(t, utf8Arg)
	childPID := child.Process.Pid
	childCTime := GetPIDCreateTime(childPID)
	got := queryWindowsCmdline(childPID, childCTime)
	if !strings.Contains(got, utf8Arg) {
		t.Fatalf("queryWindowsCmdline(%d) = %q, want substring %q", childPID, got, utf8Arg)
	}
}
