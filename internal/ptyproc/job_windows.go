//go:build windows

package ptyproc

import (
	"log/slog"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	sharedJobOnce   sync.Once
	sharedJobHandle windows.Handle
)

func createKillOnCloseJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	if err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

func getSharedJob() windows.Handle {
	sharedJobOnce.Do(func() {
		if j, err := createKillOnCloseJob(); err == nil {
			sharedJobHandle = j
		}
	})
	return sharedJobHandle
}

// AssignPIDToJob attaches an arbitrary child PID (e.g. ssh.exe) to the shared KILL_ON_JOB_CLOSE Job Object.
func AssignPIDToJob(pid int) bool {
	if pid <= 0 {
		return false
	}
	job := getSharedJob()
	if job == 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	if err := windows.AssignProcessToJobObject(job, h); err != nil {
		slog.Warn("AssignProcessToJobObject failed for child PID", "pid", pid, "error", err)
		return false
	}
	return true
}
