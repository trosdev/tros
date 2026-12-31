//go:build windows

package main

import (
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Never acquire manager locks or call Windows IP Helper from a notification.
// Epoch changes are coalesced by the GUI. A late event only triggers a recheck,
// never a disconnect. The three-second service guard is independent of the UI.
var networkEpoch atomic.Uint32
var networkNotice = windows.NewCallback(func(context, row, kind uintptr) uintptr {
	networkEpoch.Add(1)
	return 0
})

func subscribeNativeChanges() func() {
	cancel := iphlpapiDLL.NewProc("CancelMibChangeNotify2")
	var handles []uintptr
	if cancel.Find() == nil {
		for _, name := range []string{"NotifyRouteChange2", "NotifyIpInterfaceChange", "NotifyUnicastIpAddressChange"} {
			proc := iphlpapiDLL.NewProc(name)
			if proc.Find() != nil {
				continue
			}
			var handle uintptr
			status, _, _ := proc.Call(windows.AF_UNSPEC, networkNotice, 0, 0, uintptr(unsafe.Pointer(&handle)))
			if status == 0 {
				handles = append(handles, handle)
			}
		}
	}
	return func() {
		for _, h := range handles {
			cancel.Call(h)
		}
	}
}
