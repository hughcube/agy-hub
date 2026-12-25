//go:build !windows

package service

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestIsLockHeldRejectsFIFO(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "named.pipe")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() {
		done <- IsLockHeld(fifo)
	}()
	select {
	case held := <-done:
		if held {
			t.Fatal("expected IsLockHeld=false for FIFO")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("IsLockHeld hung on FIFO")
	}
}

func TestEscapeSystemdArg(t *testing.T) {
	for _, bad := range []string{"foo\nbar", "foo\rbar", "foo\x00bar"} {
		if _, err := escapeSystemdArg(bad); err == nil {
			t.Fatalf("expected error for control char in %q", bad)
		}
	}

	cases := []struct {
		in   string
		want string
	}{
		{"/usr/local/bin/agy-hub", "/usr/local/bin/agy-hub"},
		{"hello world", `"hello world"`},
		{`a"b`, `"a\"b"`},
		{"a'b", `"a'b"`},
		{"$HOME", `"$$HOME"`},
		{"100%ok", `"100%%ok"`},
		{"`cmd`", "\"`cmd`\""},
		{`a\b c`, `"a\\b c"`},
	}
	for _, tc := range cases {
		got, err := escapeSystemdArg(tc.in)
		if err != nil {
			t.Fatalf("escapeSystemdArg(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("escapeSystemdArg(%q): want %q, got %q", tc.in, tc.want, got)
		}
		if strings.Contains(tc.in, "%") && !strings.HasPrefix(got, `"`) {
			t.Fatalf("expected %% arg to be double-quoted: %q", got)
		}
	}
}
