//go:build windows

package ptyproc

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func decodeWinEnvBlock(block []uint16) []string {
	var out []string
	start := 0
	for i := 0; i < len(block); i++ {
		if block[i] == 0 {
			if i == start {
				break
			}
			out = append(out, string(utf16.Decode(block[start:i])))
			start = i + 1
		}
	}
	return out
}

func TestBuildWinEnvBlockSortedCaseInsensitive(t *testing.T) {
	in := []string{
		"Zebra=1",
		"",
		"Alpha=first=val",
		"beta=2",
		"a_mid=3",
	}
	// Verify caller slice is not mutated
	origCopy := append([]string(nil), in...)
	block := buildWinEnvBlock(in)
	if !reflect.DeepEqual(in, origCopy) {
		t.Fatalf("buildWinEnvBlock mutated input slice: %v", in)
	}
	if len(block) < 2 || block[len(block)-1] != 0 || block[len(block)-2] != 0 {
		t.Fatalf("expected double-NUL terminated env block, got tail=%v", block)
	}
	got := decodeWinEnvBlock(block)
	// Case-insensitive uppercase order: "ALPHA" < "A_MID" ('L'=76 < '_'=95) < "BETA" < "ZEBRA"
	// (Note: case-sensitive sort would wrongly put "Zebra" before "a_mid").
	want := []string{
		"Alpha=first=val",
		"a_mid=3",
		"beta=2",
		"Zebra=1",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("env block order mismatch: got %v, want %v", got, want)
	}
}

func TestBuildWinEnvBlockEmpty(t *testing.T) {
	block := buildWinEnvBlock([]string{"", ""})
	if len(block) != 2 || block[0] != 0 || block[1] != 0 {
		t.Fatalf("expected [0, 0] for empty env, got %v", block)
	}
}

func TestWinConPTYPollCachesExitCodeAfterTerminateTree(t *testing.T) {
	cmdExe := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	if _, err := os.Stat(cmdExe); err != nil {
		cmdExe = "cmd.exe"
	}
	proc, err := SpawnPTY([]string{cmdExe, "/c", "echo pty_ok & exit 42"}, os.Environ(), "")
	if err != nil {
		t.Fatalf("SpawnPTY failed: %v", err)
	}

	var output strings.Builder
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		for {
			chunk := proc.ReadChunk(4096)
			if len(chunk) == 0 {
				return
			}
			output.Write(chunk)
		}
	}()

	deadline := time.Now().Add(5 * time.Second)
	var exited bool
	var code int
	for time.Now().Before(deadline) {
		code, exited = proc.Poll()
		if exited {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !exited || code != 42 {
		proc.TerminateTree(200 * time.Millisecond)
		t.Fatalf("expected exit 42 before TerminateTree, got (%d, %v)", code, exited)
	}

	proc.TerminateTree(200 * time.Millisecond)
	<-drainDone

	// Poll after handlesClosed must still return cached exit code 42 (not -1 or 0).
	codeAfter, exitedAfter := proc.Poll()
	if !exitedAfter || codeAfter != 42 {
		t.Fatalf("expected cached (42, true) after TerminateTree, got (%d, %v)", codeAfter, exitedAfter)
	}
	if !strings.Contains(output.String(), "pty_ok") {
		t.Fatalf("expected ConPTY output to contain pty_ok, got %q", output.String())
	}
}
