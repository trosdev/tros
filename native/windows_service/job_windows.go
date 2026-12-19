//go:build windows

package main

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// JobObject wraps a native Win32 Job Object configured with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so no routing engines remain running.
type JobObject struct {
	handle windows.Handle
}

func NewJobObject() (*JobObject, error) {
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("CreateJobObject: %w", err)
	}

	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE

	_, err = windows.SetInformationJobObject(
		h,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("SetInformationJobObject: %w", err)
	}
	return &JobObject{handle: h}, nil
}

func (j *JobObject) AssignPID(pid int) error {
	if j == nil || j.handle == 0 || pid <= 0 {
		return nil
	}
	hProc, err := windows.OpenProcess(
		windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE,
		false,
		uint32(pid),
	)
	if err != nil {
		return fmt.Errorf("OpenProcess(%d): %w", pid, err)
	}
	defer windows.CloseHandle(hProc)

	if err := windows.AssignProcessToJobObject(j.handle, hProc); err != nil {
		return fmt.Errorf("AssignProcessToJobObject(%d): %w", pid, err)
	}
	return nil
}

func (j *JobObject) TerminateAndClose() {
	if j == nil || j.handle == 0 {
		return
	}
	h := j.handle
	j.handle = 0
	_ = windows.TerminateJobObject(h, 0)
	_ = windows.CloseHandle(h)
}

func (j *JobObject) Close() {
	if j == nil || j.handle == 0 {
		return
	}
	h := j.handle
	j.handle = 0
	_ = windows.CloseHandle(h)
}

func isProcessElevated() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	return token.IsElevated()
}
