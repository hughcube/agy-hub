//go:build windows

package keys

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/hughcube/agy-hub/internal/fsguard"
)

func isUnsafeLink(path string, rejectHardlink bool) bool {
	return fsguard.IsUnsafeLink(path, rejectHardlink)
}

const maxPrivateKeyBytes = 64 * 1024

func readRegularPrivateKeyNoFollow(keyPath string) ([]byte, error) {
	p16, err := windows.UTF16PtrFromString(keyPath)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("refusing to read symlink/reparse/directory private key: %s", keyPath)
	}
	if info.NumberOfLinks > 1 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("refusing to read hardlinked private key: %s", keyPath)
	}
	size := (uint64(info.FileSizeHigh) << 32) | uint64(info.FileSizeLow)
	if size > maxPrivateKeyBytes {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("private key file too large (%d bytes): %s", size, keyPath)
	}
	f := os.NewFile(uintptr(h), keyPath)
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxPrivateKeyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPrivateKeyBytes {
		return nil, fmt.Errorf("private key file exceeds max size: %s", keyPath)
	}
	return data, nil
}

func lockKeyACLUnix(_ string) error { return nil }

var errUnsafeKeyTarget = errors.New("unsafe private key target")

func lockKeyACLNative(keyPath string) error {
	tok := windows.GetCurrentProcessToken()
	u, err := tok.GetTokenUser()
	if err != nil || u == nil || u.User.Sid == nil {
		return fmt.Errorf("resolve current user SID: %w", err)
	}
	ea := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE | windows.DELETE,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(u.User.Sid),
			},
		},
	}
	acl, err := windows.ACLFromEntries(ea, nil)
	if err != nil {
		return fmt.Errorf("build exclusive DACL: %w", err)
	}
	// Open without following reparse points so SetSecurityInfo atomically hardens the exact regular file handle.
	p16, err := windows.UTF16PtrFromString(keyPath)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(
		p16,
		windows.WRITE_DAC|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return fmt.Errorf("%w: refusing to set DACL on reparse point or directory: %s", errUnsafeKeyTarget, keyPath)
	}
	if info.NumberOfLinks > 1 {
		return fmt.Errorf("%w: refusing to set DACL on hardlinked private key: %s", errUnsafeKeyTarget, keyPath)
	}
	if err := windows.SetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		acl,
		nil,
	); err != nil {
		return fmt.Errorf("SetSecurityInfo: %w", err)
	}
	return nil
}

func lockKeyACLWindows(keyPath string, _ bool) error {
	// Primary path: atomic Win32 handle-based PROTECTED_DACL_SECURITY_INFORMATION (no child process,
	// no icacls /L inheritance-copy quirk, and zero TOCTOU / intermediate reset window).
	if err := lockKeyACLNative(keyPath); err == nil {
		return nil
	} else if errors.Is(err, errUnsafeKeyTarget) {
		return err
	} else {
		slog.Warn("native Win32 DACL hardening failed; falling back to PowerShell SetAccessControl",
			"path", keyPath, "error", err)
	}

	psExe := resolveWinSystemExe(`System32\WindowsPowerShell\v1.0\powershell.exe`, "powershell")
	psScript := `$ErrorActionPreference = 'Stop';` +
		`$p = [System.Environment]::GetEnvironmentVariable('AGY_LOCK_PATH');` +
		`$item = Get-Item -LiteralPath $p -Force;` +
		`if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or $item.PSIsContainer) { throw 'refusing to set DACL on reparse point or directory' };` +
		`$acl = $item.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Access);` +
		`$acl.SetAccessRuleProtection($true, $false);` +
		`foreach ($r in @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))) { [void]$acl.RemoveAccessRuleSpecific($r) };` +
		`$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User;` +
		`$rule = New-Object System.Security.AccessControl.FileSystemAccessRule($me, 'Read,Write,Delete', 'Allow');` +
		`$acl.AddAccessRule($rule);` +
		`$item.SetAccessControl($acl);`
	cmd := exec.Command(psExe, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", psScript)
	cmd.Env = append(os.Environ(), "AGY_LOCK_PATH="+keyPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("failed to tighten Windows DACL on %s: %v (%s)", keyPath, err, strings.TrimSpace(string(out)))
	}
	return nil
}
