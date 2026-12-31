//go:build windows

package main

import (
	"encoding/binary"
	"golang.org/x/sys/windows"
	"unsafe"
)

// Only the location-free WLAN_REALTIME_CONNECTION_QUALITY opcode. Never
// request SSID, BSSID, association records or a scan as a fallback.
var (
	wlan         = windows.NewLazySystemDLL("wlanapi.dll")
	wlanOpen     = wlan.NewProc("WlanOpenHandle")
	wlanClose    = wlan.NewProc("WlanCloseHandle")
	wlanQuery    = wlan.NewProc("WlanQueryInterface")
	wlanFree     = wlan.NewProc("WlanFreeMemory")
	guidFromLuid = iphlpapiDLL.NewProc("ConvertInterfaceLuidToGuid")
)

type wifiReading struct {
	Quality uint32 `json:"quality"`
	PHY     uint32 `json:"phy,omitempty"`
	Rx      uint32 `json:"rxKbps,omitempty"`
	Tx      uint32 `json:"txKbps,omitempty"`
	RSSI    int32  `json:"rssi,omitempty"`
	Band    string `json:"band,omitempty"`
	Width   uint32 `json:"widthMHz,omitempty"`
}

// Choose only an unambiguous active Wi-Fi uplink. No probe to a router,
// no change of route. Multiple plausible interfaces mean "unknown".
func wifiUplink(adapters []tunAdapter) uint64 {
	var chosen uint64
	for _, a := range adapters {
		if !a.up || !a.gateway || (a.kind != 6 && a.kind != 71) ||
			a.name == nativeXrayName || a.name == defaultTunInterfaceName || a.name == "tros_awg" {
			continue
		}
		if a.kind != 71 || a.luid == 0 || chosen != 0 {
			return 0
		}
		chosen = a.luid
	}
	return chosen
}

func readWifi() *wifiReading {
	adapters, err := readTunAdapters()
	if err != nil {
		return nil
	}
	luid := wifiUplink(adapters)
	if luid == 0 || wlanOpen.Find() != nil || wlanClose.Find() != nil || wlanQuery.Find() != nil || wlanFree.Find() != nil {
		return nil
	}
	var guid windows.GUID
	if rc, _, _ := guidFromLuid.Call(uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&guid))); rc != 0 {
		return nil
	}
	var handle uintptr
	var version, size uint32
	if rc, _, _ := wlanOpen.Call(2, 0, uintptr(unsafe.Pointer(&version)), uintptr(unsafe.Pointer(&handle))); rc != 0 {
		return nil
	}
	defer wlanClose.Call(handle, 0)
	var buf *byte
	const realtimeConnectionQuality = 19
	rc, _, _ := wlanQuery.Call(handle, uintptr(unsafe.Pointer(&guid)), realtimeConnectionQuality, 0,
		uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&buf)), 0)
	if rc != 0 || buf == nil {
		return nil
	}
	defer wlanFree.Call(uintptr(unsafe.Pointer(buf)))
	if size > 65536 {
		return nil
	}
	return decodeQuality(unsafe.Slice(buf, size))
}

func decodeQuality(buf []byte) *wifiReading {
	// Six DWORDs followed by links, each with a 16-byte header and
	// WLAN_RATE_SET (one ULONG and 126 USHORTs). Select the strongest link.
	const stride = 272
	if len(buf) < 24 {
		return nil
	}
	u := func(i int) uint32 { return binary.LittleEndian.Uint32(buf[i:]) }
	n := int(u(20))
	if n > 16 || n*stride > len(buf)-24 || u(4) > 100 {
		return nil
	}
	q := &wifiReading{Quality: u(4), PHY: u(0), Rx: u(8), Tx: u(12)}
	for i := 0; i < n; i++ {
		pos := 24 + i*stride
		db := int32(u(pos + 12))
		if db >= 0 || db < -127 || (q.RSSI != 0 && db <= q.RSSI) {
			continue
		}
		q.RSSI, q.Band, q.Width = db, "", 0
		freq := u(pos + 4)
		if freq >= 1000000 {
			freq /= 1000
		}
		switch {
		case freq >= 2400 && freq <= 2500:
			q.Band = "2.4"
		case freq >= 4900 && freq < 5925:
			q.Band = "5"
		case freq >= 5925 && freq <= 7125:
			q.Band = "6"
		}
		width := u(pos + 8)
		if width >= 1000 && width%1000 == 0 {
			width /= 1000
		}
		switch width {
		case 5, 10, 20, 40, 80, 160, 320:
			q.Width = width
		}
	}
	return q
}
