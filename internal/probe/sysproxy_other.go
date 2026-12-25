//go:build !windows

package probe

func readWindowsSystemProxy(string) string {
	return ""
}
