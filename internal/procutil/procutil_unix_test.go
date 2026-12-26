//go:build !windows

package procutil

import (
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestUnixZombieHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_ZOMBIE_HELPER") != "1" {
		return
	}
	os.Exit(0)
}

func TestDarwinLstartNormalizationAndSpacePathParsing(t *testing.T) {
	// Single-digit day (e.g. Dec  6) has two spaces in BSD ps lstart=; both paths must normalize identically.
	rawLstart := "Sat Dec  6 17:00:00 2026"
	metaLine := "S+   " + rawLstart + " /Users/alice/My Apps/agy"
	st, lstart, comm, ok := parseDarwinStateLstartComm(metaLine)
	if !ok {
		t.Fatalf("parseDarwinStateLstartComm failed for %q", metaLine)
	}
	if st != "S+" {
		t.Fatalf("state = %q, want S+", st)
	}
	if got := normalizeDarwinLstart(rawLstart); lstart != got {
		t.Fatalf("lstart mismatch between parseDarwinStateLstartComm (%q) and normalizeDarwinLstart (%q)", lstart, got)
	}
	if comm != "/Users/alice/My Apps/agy" {
		t.Fatalf("comm = %q, want /Users/alice/My Apps/agy", comm)
	}

	// Zombie state and malformed lines.
	zst, zlstart, zcomm, zok := parseDarwinStateLstartComm("Z+   Sat Dec 26 17:00:00 2026 /usr/local/bin/agy")
	if !zok || !strings.HasPrefix(zst, "Z") || zlstart == "" || zcomm != "/usr/local/bin/agy" {
		t.Fatalf("unexpected zombie parse: st=%q lstart=%q comm=%q ok=%v", zst, zlstart, zcomm, zok)
	}
	if _, _, _, badOK := parseDarwinStateLstartComm("S+ only three"); badOK {
		t.Fatal("expected parseDarwinStateLstartComm to reject truncated line")
	}

	args := buildDarwinArgs(comm, comm+` --msg "a server b" --flag`)
	want := []string{comm, "--msg", "a server b", "--flag"}
	if !slices.Equal(args, want) {
		t.Fatalf("buildDarwinArgs = %#v, want %#v", args, want)
	}

	// Exact match with no arguments.
	if exact := buildDarwinArgs(comm, comm); !slices.Equal(exact, []string{comm}) {
		t.Fatalf("buildDarwinArgs exact = %#v, want [%q]", exact, comm)
	}

	// Unbalanced apostrophe in a path (e.g. /Users/Bob's/repo) must NOT swallow trailing `server`.
	unbalanced := buildDarwinArgs("/usr/local/bin/agy", "/usr/local/bin/agy --project /Users/Bob's/repo server")
	if !slices.Contains(unbalanced, "server") {
		t.Fatalf("expected unbalanced apostrophe fallback to preserve trailing server token, got %#v", unbalanced)
	}

	// Prefix collision without whitespace delimiter must return nil.
	if got := buildDarwinArgs("/Applications/agy", "/Applications/agy2 server"); got != nil {
		t.Fatalf("expected nil on non-delimited prefix match, got %#v", got)
	}
}

func TestUnixLiveCreateTimeConsistencyAndVerifiedKill(t *testing.T) {
	selfPID := os.Getpid()
	ctime := GetPIDCreateTime(selfPID)
	ident := GetProcessIdentity(selfPID)
	if ident == nil || ctime == "" || ident.CreateTime != ctime {
		t.Fatalf("expected consistent CreateTime on %s: GetPIDCreateTime=%q ident=%+v", runtime.GOOS, ctime, ident)
	}

	cmd := startHelperProcess(t, "--tag", "space value", "--utf8=测试")
	childPID := cmd.Process.Pid
	if ppid := parentPID(childPID); ppid != selfPID {
		t.Fatalf("parentPID(%d) = %d, want %d", childPID, ppid, selfPID)
	}
	childCTime := GetPIDCreateTime(childPID)
	childIdent := GetProcessIdentity(childPID)
	if childIdent == nil || childCTime == "" || childIdent.CreateTime != childCTime {
		t.Fatalf("child identity/ctime mismatch: ctime=%q ident=%+v", childCTime, childIdent)
	}

	// Mismatched create time must NOT kill the child.
	KillProcessTreeVerified(childPID, childCTime+"_mismatch")
	time.Sleep(100 * time.Millisecond)
	if !IsPIDAlive(childPID) {
		t.Fatalf("KillProcessTreeVerified killed child despite mismatched create time")
	}

	// Matching create time MUST kill the child.
	KillProcessTreeVerified(childPID, childCTime)
	_ = cmd.Wait()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && IsPIDAlive(childPID) {
		time.Sleep(25 * time.Millisecond)
	}
	if IsPIDAlive(childPID) {
		t.Fatalf("expected child %d to be terminated by KillProcessTreeVerified", childPID)
	}
}

func TestUnixZombieProcessNotAlive(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestUnixZombieHelperProcess$")
	cmd.Env = append(os.Environ(), "GO_WANT_ZOMBIE_HELPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start zombie helper: %v", err)
	}
	pid := cmd.Process.Pid
	defer func() { _ = cmd.Wait() }()

	// Poll until the un-reaped child transitions to zombie (Z) so IsPIDAlive returns false.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && IsPIDAlive(pid) {
		time.Sleep(20 * time.Millisecond)
	}
	if IsPIDAlive(pid) {
		t.Fatalf("expected un-reaped zombie PID %d to report IsPIDAlive=false on %s", pid, runtime.GOOS)
	}
	if ident := GetProcessIdentity(pid); ident != nil {
		t.Fatalf("expected GetProcessIdentity(%d)=nil for zombie on %s, got %+v", pid, runtime.GOOS, ident)
	}
	if runtime.GOOS == "darwin" {
		if ct := GetPIDCreateTime(pid); ct != "" {
			t.Fatalf("expected GetPIDCreateTime(%d)==\"\" for Darwin zombie, got %q", pid, ct)
		}
	}
}
