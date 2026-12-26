//go:build !windows

package service

import (
	"os"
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

func TestAcquireInstanceLockContentionFIFOAndSymlink(t *testing.T) {
	tmp := t.TempDir()
	lockPath := filepath.Join(tmp, "hub.lock")

	lk, err := AcquireInstanceLock(lockPath)
	if err != nil {
		t.Fatalf("AcquireInstanceLock failed: %v", err)
	}
	if !IsLockHeld(lockPath) {
		lk.Release()
		t.Fatal("expected IsLockHeld=true while InstanceLock is held")
	}
	if lk2, err := AcquireInstanceLock(lockPath); err == nil {
		lk2.Release()
		lk.Release()
		t.Fatal("expected second AcquireInstanceLock to fail while lock is held")
	}
	lk.Release()
	if IsLockHeld(lockPath) {
		t.Fatal("expected IsLockHeld=false after Release")
	}

	// FIFO must be rejected immediately without hanging.
	fifo := filepath.Join(tmp, "lock.fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	errCh := make(chan error, 1)
	go func() {
		l, e := AcquireInstanceLock(fifo)
		if l != nil {
			l.Release()
		}
		errCh <- e
	}()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected AcquireInstanceLock to reject FIFO")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("AcquireInstanceLock hung on FIFO")
	}

	// Symlink must be rejected.
	realFile := filepath.Join(tmp, "real.lock")
	_ = os.WriteFile(realFile, []byte("x"), 0o600)
	symLock := filepath.Join(tmp, "sym.lock")
	if err := os.Symlink(realFile, symLock); err != nil {
		t.Fatal(err)
	}
	if l, err := AcquireInstanceLock(symLock); err == nil {
		l.Release()
		t.Fatal("expected AcquireInstanceLock to reject symlink")
	}
}

func TestOpenReadOnlyAndAppendRejectFIFOAndSymlink(t *testing.T) {
	tmp := t.TempDir()
	fifo := filepath.Join(tmp, "log.fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() {
		f1, err1 := OpenReadOnlyShareDelete(fifo)
		if f1 != nil {
			_ = f1.Close()
		}
		f2, err2 := openAppendNoFollow(fifo)
		if f2 != nil {
			_ = f2.Close()
		}
		done <- (err1 != nil && err2 != nil)
	}()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("expected OpenReadOnlyShareDelete and openAppendNoFollow to reject FIFO")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OpenReadOnlyShareDelete / openAppendNoFollow hung on FIFO")
	}

	realLog := filepath.Join(tmp, "real.log")
	_ = os.WriteFile(realLog, []byte("ok\n"), 0o600)
	symLog := filepath.Join(tmp, "sym.log")
	if err := os.Symlink(realLog, symLog); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenReadOnlyShareDelete(symLog); err == nil {
		_ = f.Close()
		t.Fatal("expected OpenReadOnlyShareDelete to reject symlink")
	}
	if f, err := openAppendNoFollow(symLog); err == nil {
		_ = f.Close()
		t.Fatal("expected openAppendNoFollow to reject symlink")
	}
}

func TestEscapeXMLSpecialChars(t *testing.T) {
	got := escapeXML(`<a & "b" 'c'>`)
	want := `&lt;a &amp; &quot;b&quot; &apos;c&apos;&gt;`
	if got != want {
		t.Fatalf("escapeXML = %q, want %q", got, want)
	}
}
