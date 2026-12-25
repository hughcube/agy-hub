package procutil

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestHelperProcess is a standard Go subprocess helper used by procutil tests.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	time.Sleep(30 * time.Second)
	os.Exit(0)
}

func startHelperProcess(t *testing.T, extraArgs ...string) *exec.Cmd {
	t.Helper()
	args := append([]string{"-test.run=^TestHelperProcess$", "--"}, extraArgs...)
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), "GO_WANT_HELPER_PROCESS=1")
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start helper process: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	return cmd
}

func TestNormalizeExeName(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{`""`, ""},
		{"/usr/bin/agy (deleted)", "agy"},
		{"/opt/homebrew/bin/AGY", "agy"},
		{`"C:\Program Files\Agy\agy.EXE"`, "agy.exe"},
	}
	for _, tc := range cases {
		if got := normalizeExeName(tc.in); got != tc.want {
			t.Errorf("normalizeExeName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestIsPIDAliveSelfAndInvalid(t *testing.T) {
	if !IsPIDAlive(os.Getpid()) {
		t.Fatalf("expected current PID %d to be alive", os.Getpid())
	}
	for _, bad := range []int{0, -1, -42, 99999999} {
		if IsPIDAlive(bad) {
			t.Fatalf("expected PID %d not to be alive", bad)
		}
	}
}

func TestPIDMatchesCreateTimeAndStillRunningForStop(t *testing.T) {
	pid := os.Getpid()
	ctime := GetPIDCreateTime(pid)
	if ctime == "" {
		t.Fatalf("expected non-empty GetPIDCreateTime for current PID %d", pid)
	}
	var wantPrefix string
	switch runtime.GOOS {
	case "windows":
		wantPrefix = "win:"
	case "linux":
		wantPrefix = "linux:"
	case "darwin":
		wantPrefix = "darwin:"
	}
	if wantPrefix != "" && !strings.HasPrefix(ctime, wantPrefix) {
		t.Fatalf("GetPIDCreateTime(%d) = %q, expected prefix %q", pid, ctime, wantPrefix)
	}

	if !PIDMatchesCreateTime(pid, ctime) {
		t.Fatalf("PIDMatchesCreateTime(%d, %q) = false, want true", pid, ctime)
	}
	if !PIDMatchesCreateTime(pid, "") {
		t.Fatalf("PIDMatchesCreateTime(%d, \"\") = false, want true", pid)
	}
	if PIDMatchesCreateTime(pid, wantPrefix+"mismatch_999999") {
		t.Fatalf("PIDMatchesCreateTime should return false on create-time mismatch")
	}
	if PIDMatchesCreateTime(-1, ctime) {
		t.Fatalf("PIDMatchesCreateTime(-1, ...) should return false")
	}

	if !PIDStillRunningForStop(pid, ctime) {
		t.Fatalf("PIDStillRunningForStop(%d, %q) = false, want true", pid, ctime)
	}
	if !PIDStillRunningForStop(pid, "") {
		t.Fatalf("PIDStillRunningForStop(%d, \"\") = false, want true", pid)
	}
	if PIDStillRunningForStop(pid, wantPrefix+"mismatch_999999") {
		t.Fatalf("PIDStillRunningForStop should return false on clear PID reuse")
	}
	if PIDStillRunningForStop(-1, ctime) {
		t.Fatalf("PIDStillRunningForStop(-1, ...) should return false")
	}
}

func TestGetProcessIdentitySelfAndUTF8Child(t *testing.T) {
	if ident := GetProcessIdentity(-1); ident != nil {
		t.Fatalf("expected nil ProcessIdentity for invalid PID, got %+v", ident)
	}
	self := GetProcessIdentity(os.Getpid())
	if self == nil {
		t.Fatalf("expected non-nil ProcessIdentity for self")
	}
	if self.PID != os.Getpid() || self.ExePath == "" || self.ExeName == "" || self.CreateTime == "" {
		t.Fatalf("incomplete self ProcessIdentity: %+v", self)
	}

	const utf8Token = "--utf8-tag=中文测试路径_αβγ"
	cmd := startHelperProcess(t, utf8Token)
	childPID := cmd.Process.Pid

	ident := GetProcessIdentity(childPID)
	if ident == nil {
		t.Fatalf("expected non-nil ProcessIdentity for child %d", childPID)
	}
	if ident.PID != childPID {
		t.Fatalf("ident.PID = %d, want %d", ident.PID, childPID)
	}
	if ident.ExePath == "" || ident.ExeName == "" {
		t.Fatalf("expected non-empty ExePath/ExeName, got %+v", ident)
	}
	if !strings.Contains(ident.Cmdline, utf8Token) {
		t.Fatalf("expected Cmdline %q to contain UTF-8 token %q", ident.Cmdline, utf8Token)
	}
}

func TestIsInsideProcessTree(t *testing.T) {
	if IsInsideProcessTree() {
		t.Fatalf("expected false for empty targetPIDs")
	}
	if !IsInsideProcessTree(os.Getpid()) {
		t.Fatalf("expected true for current PID %d", os.Getpid())
	}
	if ppid := os.Getppid(); ppid > 1 {
		if !IsInsideProcessTree(ppid) {
			t.Fatalf("expected true for parent PID %d", ppid)
		}
	}
	if IsInsideProcessTree(99999999) {
		t.Fatalf("expected false for unrelated PID")
	}
}

func TestKillProcessTreeTerminatesChild(t *testing.T) {
	cmd := startHelperProcess(t, "--sleep-target")
	pid := cmd.Process.Pid
	if !IsPIDAlive(pid) {
		t.Fatalf("expected child %d to be alive before KillProcessTree", pid)
	}

	KillProcessTree(pid)
	_ = cmd.Wait()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && IsPIDAlive(pid) {
		time.Sleep(25 * time.Millisecond)
	}
	if IsPIDAlive(pid) {
		t.Fatalf("expected child %d to be dead after KillProcessTree", pid)
	}
}
