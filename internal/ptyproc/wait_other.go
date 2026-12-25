//go:build !windows && !linux && !darwin

package ptyproc

// waitBeforeReap is unsupported on this Unix variant; callers fall back to cmd.Wait().
func waitBeforeReap(_ int) bool {
	return false
}
