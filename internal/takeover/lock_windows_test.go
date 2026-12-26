//go:build windows

package takeover

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/windows"
)

func TestIsPresenceLockHeldRejectsReparseAndDir(t *testing.T) {
	tmp := t.TempDir()

	// 1. Missing file -> false
	if IsPresenceLockHeld(filepath.Join(tmp, "missing.lock")) {
		t.Fatal("expected IsPresenceLockHeld=false for missing file")
	}

	// 2. Directory -> false
	dir := filepath.Join(tmp, "dir.lock")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if IsPresenceLockHeld(dir) {
		t.Fatal("expected IsPresenceLockHeld=false for directory")
	}

	// 3. Regular unlocked file -> false; exclusively locked file -> true
	reg := filepath.Join(tmp, "reg.lock")
	if err := os.WriteFile(reg, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if IsPresenceLockHeld(reg) {
		t.Fatal("expected IsPresenceLockHeld=false for unlocked regular file")
	}
	p16, err := windows.UTF16PtrFromString(reg)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}
	var ov windows.Overlapped
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov); err != nil {
		_ = windows.CloseHandle(h)
		t.Fatal(err)
	}
	if !IsPresenceLockHeld(reg) {
		_ = windows.UnlockFileEx(h, 0, 1, 0, &ov)
		_ = windows.CloseHandle(h)
		t.Fatal("expected IsPresenceLockHeld=true while exclusive LockFileEx held")
	}
	_ = windows.UnlockFileEx(h, 0, 1, 0, &ov)
	_ = windows.CloseHandle(h)

	// 4. Junction reparse point -> false
	realDir := filepath.Join(tmp, "real_junc_dir")
	_ = os.MkdirAll(realDir, 0o700)
	junc := filepath.Join(tmp, "junc.lock")
	if err := exec.Command("cmd", "/c", "mklink", "/J", junc, realDir).Run(); err == nil {
		if IsPresenceLockHeld(junc) {
			t.Fatal("expected IsPresenceLockHeld=false for junction reparse point")
		}
	}

	// 5. Symlink to locked file -> false (if symlink creation permitted)
	sym := filepath.Join(tmp, "sym.lock")
	if err := os.Symlink(reg, sym); err == nil {
		if IsPresenceLockHeld(sym) {
			t.Fatal("expected IsPresenceLockHeld=false for symlink")
		}
	}
}

func TestFindOSLockOwnersNonexistentAndSymlink(t *testing.T) {
	tmp := t.TempDir()

	// 1. Nonexistent lock path -> (true, nil) (file vanished / no lock holder)
	missing := filepath.Join(tmp, "missing.lock")
	sup, owners := FindOSLockOwners(missing, nil)
	if !sup || len(owners) != 0 {
		t.Fatalf("expected (true, nil) for nonexistent lockPath, got (%v, %v)", sup, owners)
	}

	// 2. Symlink (if OS privileges allow) -> fail-closed (false, nil)
	realFile := filepath.Join(tmp, "real.lock")
	if err := os.WriteFile(realFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	symFile := filepath.Join(tmp, "sym.lock")
	if err := os.Symlink(realFile, symFile); err == nil {
		supSym, ownersSym := FindOSLockOwners(symFile, nil)
		if supSym || len(ownersSym) != 0 {
			t.Fatalf("expected (false, nil) for symlink lockPath, got (%v, %v)", supSym, ownersSym)
		}
	}

	// 3. Directory junction reparse point -> fail-closed (false, nil)
	realDir := filepath.Join(tmp, "real_dir")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(tmp, "junction_dir")
	if err := exec.Command("cmd", "/c", "mklink", "/J", junction, realDir).Run(); err == nil {
		supJunc, ownersJunc := FindOSLockOwners(junction, nil)
		if supJunc || len(ownersJunc) != 0 {
			t.Fatalf("expected (false, nil) for reparse point junction, got (%v, %v)", supJunc, ownersJunc)
		}
	}

	// 4. Open file handle held by current process -> Restart Manager reports supported and includes current PID.
	heldFile := filepath.Join(tmp, "held.lock")
	f, err := os.OpenFile(heldFile, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("lock"); err != nil {
		t.Fatal(err)
	}
	supHeld, ownersHeld := FindOSLockOwners(heldFile, nil)
	if !supHeld || !slices.Contains(ownersHeld, os.Getpid()) {
		t.Fatalf("expected Restart Manager to report current PID %d for held file, got (%v, %v)", os.Getpid(), supHeld, ownersHeld)
	}
}
