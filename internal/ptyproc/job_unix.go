//go:build !windows

package ptyproc

// AssignPIDToJob is a no-op on POSIX platforms (process groups are used instead).
func AssignPIDToJob(_ int) bool { return false }
