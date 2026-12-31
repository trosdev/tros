//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// One authenticated, bounded snapshot per request. No background sampler,
// packet capture, list of remote addresses or client-selected ping targets.
type diagnosticSampler struct {
	mu   sync.Mutex
	wlan sync.Mutex
	last time.Time
}

// The WLAN service may be unavailable or slow. Admit at most one call and
// never let a stalled driver prevent the next host or socket observation.
func (s *diagnosticSampler) wirelessSnapshot(query func() *wifiReading) <-chan *wifiReading {
	if !s.wlan.TryLock() {
		return nil
	}
	result := make(chan *wifiReading, 1)
	go func() {
		defer s.wlan.Unlock()
		result <- query()
	}()
	return result
}

type sampleRequest struct {
	Session  string `json:"session"`
	PID      int    `json:"pid"`
	Gateway  bool   `json:"gateway"`
	Wireless bool   `json:"wireless"`
	Peer     string `json:"peer"` // only a filter for sockets already owned by the core
	Port     uint16 `json:"port"`
}

type networkSnapshot struct {
	SystemTicks *uint64      `json:"systemTicks,omitempty"`
	IdleTicks   *uint64      `json:"idleTicks,omitempty"`
	CoreTicks   *uint64      `json:"coreTicks,omitempty"`
	WorkingSet  *uint64      `json:"workingSet,omitempty"`
	TcpOut      *uint64      `json:"tcpOut,omitempty"`
	TcpRetrans  *uint64      `json:"tcpRetrans,omitempty"`
	GatewayMs   *uint32      `json:"gatewayMs,omitempty"`
	ServerMs    *uint32      `json:"serverMs,omitempty"`
	SocketMs    []uint32     `json:"socketMs,omitempty"`
	SocketMax   *uint32      `json:"socketMaxMs,omitempty"`
	Wireless    *wifiReading `json:"wifi,omitempty"`
}

func (s *diagnosticSampler) handler(m *CoreManager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req sampleRequest
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 512)).Decode(&req) != nil || req.PID <= 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !s.mu.TryLock() {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		defer s.mu.Unlock()
		if time.Since(s.last) < time.Second {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if !m.mu.TryLock() {
			w.WriteHeader(http.StatusConflict)
			return
		}
		run, status := m.runID, m.statusLocked()
		m.mu.Unlock()
		owner := status.RunToken
		if status.NativeXrayTun {
			owner = status.NativeSession
		}
		if !status.Running || len(status.PIDs) == 0 || status.PIDs[0] != req.PID ||
			owner == "" || req.Session != owner {
			w.WriteHeader(http.StatusConflict)
			return
		}
		s.last = time.Now()
		result := cpuAndTraffic(status.PIDs)
		var quality <-chan *wifiReading
		if req.Wireless {
			quality = s.wirelessSnapshot(readWifi)
		}
		if req.Gateway && !status.StrictPrivacy && !status.KillSwitch {
			result.GatewayMs = measureGateway()
		}
		if peer, err := netip.ParseAddr(req.Peer); err == nil && peer.Is4() && req.Port != 0 && r.Context().Err() == nil {
			samples := measurePeer(r.Context(), status.PIDs, peer, req.Port)
			if samples != nil {
				result.ServerMs, result.SocketMs, result.SocketMax = &samples.median, samples.rtts, &samples.high
			}
		}
		if quality != nil {
			select {
			case result.Wireless = <-quality:
			case <-time.After(150 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
		}
		if !m.mu.TryLock() {
			w.WriteHeader(http.StatusConflict)
			return
		}
		same := m.runID == run && slices.Equal(m.statusLocked().PIDs, status.PIDs)
		m.mu.Unlock()
		if !same {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, result)
	}
}

var (
	getSystemTimes = kernel32ServiceDLL.NewProc("GetSystemTimes")
	getMemoryInfo  = kernel32ServiceDLL.NewProc("K32GetProcessMemoryInfo")
	tcpStatsEx     = iphlpapiDLL.NewProc("GetTcpStatisticsEx")
	icmpCreate     = iphlpapiDLL.NewProc("IcmpCreateFile")
	icmpClose      = iphlpapiDLL.NewProc("IcmpCloseHandle")
	icmpEcho       = iphlpapiDLL.NewProc("IcmpSendEcho")
	tcpOwners      = iphlpapiDLL.NewProc("GetExtendedTcpTable")
	getPathStats   = iphlpapiDLL.NewProc("GetPerTcpConnectionEStats")
	setPathStats   = iphlpapiDLL.NewProc("SetPerTcpConnectionEStats")
)

// FILETIME counts use the same units for processes and all processors.
// GetSystemTimes includes idle ticks in the kernel counter.
func ticks(t windows.Filetime) uint64 { return uint64(t.HighDateTime)<<32 | uint64(t.LowDateTime) }

func processCounters(pid int) (uint64, uint64, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, uint32(pid))
	if err != nil {
		return 0, 0, false
	}
	defer windows.CloseHandle(h)
	var created, exit, kernel, user windows.Filetime
	// ExitTime is undefined for a live process. The handler validates the
	// same run and live PID set again after sampling.
	if windows.GetProcessTimes(h, &created, &exit, &kernel, &user) != nil {
		return 0, 0, false
	}
	var info struct {
		Size, Faults      uint32
		Peak, WorkingSet  uintptr
		QuotasAndPagefile [6]uintptr
	}
	info.Size = uint32(unsafe.Sizeof(info))
	ok, _, _ := getMemoryInfo.Call(uintptr(h), uintptr(unsafe.Pointer(&info)), uintptr(info.Size))
	return ticks(kernel) + ticks(user), uint64(info.WorkingSet), ok != 0
}

func cpuAndTraffic(pids []int) networkSnapshot {
	var out networkSnapshot
	var idle, kernel, user windows.Filetime
	if ok, _, _ := getSystemTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user))); ok != 0 {
		total, rest := ticks(kernel)+ticks(user), ticks(idle)
		out.SystemTicks, out.IdleTicks = &total, &rest
	}
	var processes, memory uint64
	for i, pid := range pids {
		cpu, ram, ok := processCounters(pid)
		if !ok {
			break
		}
		processes += cpu
		memory += ram
		if i == len(pids)-1 {
			out.CoreTicks, out.WorkingSet = &processes, &memory
		}
	}
	// MIB_TCPSTATS_LH is 15 DWORDs. These counters cover the whole PC.
	var sent, retrans uint64
	for _, family := range []uintptr{windows.AF_INET, windows.AF_INET6} {
		var stats [15]uint32
		if rc, _, _ := tcpStatsEx.Call(uintptr(unsafe.Pointer(&stats)), family); rc != 0 {
			return out
		}
		sent += uint64(stats[10])
		retrans += uint64(stats[11])
	}
	out.TcpOut, out.TcpRetrans = &sent, &retrans
	return out
}

// Only ping one unambiguous, on-link, private Wi-Fi/Ethernet gateway, and
// only when the effective LAN policy permits it. Never add a direct route.
func localGateway(adapters []tunAdapter, best func(netip.Addr) (uint32, error)) netip.Addr {
	var found netip.Addr
	for _, a := range adapters {
		g := a.nextHop
		if !a.up || (a.kind != 6 && a.kind != 71) || !g.Is4() || !g.IsPrivate() ||
			a.name == nativeXrayName || a.name == defaultTunInterfaceName || a.name == "tros_awg" {
			continue
		}
		if !slices.ContainsFunc(a.addresses, func(p netip.Prefix) bool { return p.Contains(g) && p.Addr() != g }) {
			continue
		}
		idx, err := best(g)
		if err != nil || idx != a.index {
			continue
		}
		if found.IsValid() {
			return netip.Addr{}
		}
		found = g
	}
	return found
}

func measureGateway() *uint32 {
	adapters, err := readTunAdapters()
	if err != nil {
		return nil
	}
	g := localGateway(adapters, bestIPv4Index)
	if !g.IsValid() {
		return nil
	}
	h, _, _ := icmpCreate.Call()
	if h == uintptr(windows.InvalidHandle) || h == 0 {
		return nil
	}
	defer icmpClose.Call(h)
	var buf [16]uint64
	ip := binary.LittleEndian.Uint32(g.AsSlice())
	n, _, _ := icmpEcho.Call(h, uintptr(ip), 0, 0, 0, uintptr(unsafe.Pointer(&buf)), unsafe.Sizeof(buf), 350)
	// First ICMP_ECHO_REPLY fields are address, status and RTT (milliseconds).
	if n == 0 || uint32(buf[0]) != ip || buf[0]>>32 != 0 {
		return nil
	}
	ms := uint32(buf[1])
	return &ms
}

// Layout of MIB_TCPROW_OWNER_PID. The first five DWORDs are a MIB_TCPROW.
type tcpRow struct{ State, Local, LocalPort, Remote, RemotePort, Owner uint32 }

func selectPeer(rows []tcpRow, pids []int, peer netip.Addr, port uint16) []tcpRow {
	if !peer.Is4() || port == 0 {
		return nil
	}
	addr := binary.LittleEndian.Uint32(peer.AsSlice())
	var matches []tcpRow
	for _, r := range rows {
		if r.State == 5 && r.Remote == addr && uint16(r.RemotePort>>8|r.RemotePort<<8) == port && slices.Contains(pids, int(r.Owner)) {
			matches = append(matches, r)
		}
	}
	return matches
}
func ownedRows(pids []int, peer netip.Addr, port uint16) []tcpRow {
	size := uint32(32 << 10)
	for attempt := 0; attempt < 3 && size >= 4 && size <= 8<<20; attempt++ {
		buf := make([]byte, size)
		rc, _, _ := tcpOwners.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, 5, 0)
		if rc == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			continue
		}
		if rc != 0 {
			return nil
		}
		n := int(binary.LittleEndian.Uint32(buf))
		if n == 0 || n > (len(buf)-4)/24 {
			return nil
		}
		return selectPeer(unsafe.Slice((*tcpRow)(unsafe.Pointer(&buf[4])), n), pids, peer, port)
	}
	return nil
}

// TcpConnectionEstatsPath = 3. PATH_ROD_v0 is 40 ULONGs, SampleRtt,
// SmoothedRtt and CountRtt are fields 26, 27 and 32 (zero based).
func readPath(row tcpRow) (enabled bool, count, ms, peak uint32, ok bool) {
	var rw byte
	var rod [40]uint32
	rc, _, _ := getPathStats.Call(uintptr(unsafe.Pointer(&row)), 3, uintptr(unsafe.Pointer(&rw)), 0, 1,
		0, 0, 0, uintptr(unsafe.Pointer(&rod)), 0, unsafe.Sizeof(rod))
	return rw != 0, rod[32], rod[26], rod[29], rc == 0
}
func setPath(row tcpRow, enable byte) bool {
	rc, _, _ := setPathStats.Call(uintptr(unsafe.Pointer(&row)), 3, uintptr(unsafe.Pointer(&enable)), 0, 1, 0)
	return rc == 0
}

// Observe a bounded window on existing IPv4 connections. Never connect to
// the peer. Undo only per-socket counters that we enabled, including cancel.
func measurePeer(ctx context.Context, pids []int, peer netip.Addr, port uint16) *socketSamples {
	return samplePaths(ctx, func() []tcpRow { return ownedRows(pids, peer, port) }, readPath, setPath, 550*time.Millisecond)
}

type socketSamples struct {
	rtts         []uint32
	median, high uint32
}

func samplePaths(ctx context.Context, rows func() []tcpRow, read func(tcpRow) (bool, uint32, uint32, uint32, bool),
	set func(tcpRow, byte) bool, window time.Duration) *socketSamples {
	before := make(map[tcpRow]uint32)
	oldHigh := make(map[tcpRow]uint32)
	enabled := make(map[tcpRow]bool)
	for _, r := range rows() {
		if len(before) >= 64 || ctx.Err() != nil {
			break
		}
		on, count, _, peak, ok := read(r)
		if !ok {
			continue
		}
		if !on {
			if !set(r, 1) {
				continue
			}
			enabled[r] = true
			count = 0
		}
		before[r] = count
		oldHigh[r] = peak
	}
	if len(before) == 0 {
		return nil
	}
	select {
	case <-ctx.Done():
	case <-time.After(window):
	}
	var rtts []uint32
	var high uint32
	after := rows()
	if after == nil && len(enabled) > 0 {
		// If Windows resized the table while reading it, retry the ownership
		// check. Never reset a tuple now owned by a different process.
		after = rows()
	}
	for _, r := range after {
		n, tracked := before[r]
		if !tracked {
			continue
		}
		on, count, ms, peak, ok := read(r)
		if enabled[r] {
			set(r, 0)
		}
		if ok && on && count > n && ms < 60000 {
			rtts = append(rtts, ms)
			high = max(high, ms)
			// A maximum from an already enabled counter may predate this test.
			if peak < 60000 && (enabled[r] || peak > oldHigh[r]) {
				high = max(high, peak)
			}
		}
	}
	if len(rtts) == 0 || ctx.Err() != nil {
		return nil
	}
	slices.Sort(rtts)
	return &socketSamples{rtts, rtts[(len(rtts)-1)/2], high}
}
