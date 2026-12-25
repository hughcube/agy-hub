//go:build windows

package keys

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

func isUnsafeLink(path string, rejectHardlink bool) bool {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return true
	}
	attrs, err := windows.GetFileAttributes(p16)
	if err != nil {
		return false
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return true
	}
	if rejectHardlink && attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		h, err := windows.CreateFile(p16, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err == nil {
			defer windows.CloseHandle(h)
			var info windows.ByHandleFileInformation
			if windows.GetFileInformationByHandle(h, &info) == nil && info.NumberOfLinks > 1 {
				return true
			}
		}
	}
	return false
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

func currentWindowsSID() string {
	tok := windows.GetCurrentProcessToken()
	u, err := tok.GetTokenUser()
	if err != nil || u == nil || u.User.Sid == nil {
		return ""
	}
	return u.User.Sid.String()
}

func lockKeyACLWindows(keyPath string, allowReset bool) error {
	sid := currentWindowsSID()
	principal := ""
	if sid != "" {
		principal = "*" + sid
	} else {
		dom := strings.TrimSpace(os.Getenv("USERDOMAIN"))
		usr := strings.TrimSpace(os.Getenv("USERNAME"))
		if dom != "" && usr != "" {
			principal = dom + `\` + usr
		} else {
			principal = usr
		}
	}
	if principal == "" {
		return fmt.Errorf("unable to resolve current Windows user identity for ACL hardening")
	}

	if allowReset {
		icacls := resolveWinSystemExe(`System32\icacls.exe`, "icacls")
		r1 := exec.Command(icacls, keyPath, "/L", "/reset")
		r1.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
		if out1, err1 := r1.CombinedOutput(); err1 != nil {
			slog.Warn("icacls /reset failed; falling back to PowerShell SetAccessControl",
				"path", keyPath, "error", err1, "output", strings.TrimSpace(string(out1)))
		} else {
			r2 := exec.Command(icacls, keyPath, "/L", "/inheritance:r", "/grant:r", principal+":(R,W,D)")
			r2.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
			if out2, err2 := r2.CombinedOutput(); err2 != nil {
				slog.Warn("icacls /grant failed; falling back to PowerShell SetAccessControl",
					"path", keyPath, "error", err2, "output", strings.TrimSpace(string(out2)))
			} else {
				return nil
			}
		}
	}

	psExe := resolveWinSystemExe(`System32\WindowsPowerShell\v1.0\powershell.exe`, "powershell")
	psScript := `$ErrorActionPreference = 'Stop';` +
		`$p = [System.Environment]::GetEnvironmentVariable('AGY_LOCK_PATH');` +
		`$item = Get-Item -LiteralPath $p -Force;` +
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
