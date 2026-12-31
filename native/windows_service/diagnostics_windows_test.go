//go:build windows

package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"
)

func TestDiagnosticGatewayRequiresPhysicalOnLinkAndUnambiguousRoute(t *testing.T) {
	g := netip.MustParseAddr("192.168.10.1")
	a := tunAdapter{name: "Wi-Fi", up: true, kind: 71, index: 4, nextHop: g, addresses: []netip.Prefix{netip.MustParsePrefix("192.168.10.2/24")}}
	best := func(netip.Addr) (uint32, error) { return 4, nil }
	if localGateway([]tunAdapter{a}, best) != g {
		t.Fatal("missing Wi-Fi router")
	}
	for _, edit := range []func(*tunAdapter){
		func(b *tunAdapter) { b.up = false },
		func(b *tunAdapter) { b.name = nativeXrayName },
		func(b *tunAdapter) { b.index = 3 },
		func(b *tunAdapter) { b.kind = 131 },
		func(b *tunAdapter) { b.nextHop = netip.MustParseAddr("10.0.0.1") },
		func(b *tunAdapter) { b.nextHop = netip.MustParseAddr("203.0.113.1") },
	} {
		b := a
		edit(&b)
		if localGateway([]tunAdapter{b}, best).IsValid() {
			t.Fatalf("invalid router accepted: %+v", b)
		}
	}
	if localGateway([]tunAdapter{a, a}, best).IsValid() {
		t.Fatal("ambiguous multi-homed gateway")
	}
}

// Exercise the real Windows table layout, port byte order and PID filter.
// The only connection created belongs to this test process on loopback.
func TestDiagnosticWindowsTcpTableFindsLocalSocket(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().(*net.TCPAddr)
	client, err := net.DialTimeout("tcp4", addr.String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := ln.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	peer := netip.MustParseAddr("127.0.0.1")
	port := uint16(addr.Port)
	rows := ownedRows([]int{os.Getpid()}, peer, port)
	if len(rows) != 1 || rows[0].Owner != uint32(os.Getpid()) {
		t.Fatal("expected the test client on the local ephemeral port")
	}
	if len(ownedRows([]int{0}, peer, port)) != 0 {
		t.Fatal("unrelated PID was included in the sample")
	}
}

func TestDiagnosticPeerSelectsOnlyLiveOwnedConnections(t *testing.T) {
	if unsafe.Sizeof(tcpRow{}) != 24 {
		t.Fatal("wrong owner PID row size")
	}
	peer := netip.MustParseAddr("203.0.113.42")
	row := tcpRow{Owner: 88, State: 5, Remote: 0x2a7100cb, RemotePort: 0xbb01}
	rows := []tcpRow{row}
	for _, edit := range []func(*tcpRow){
		func(r *tcpRow) { r.Owner = 123456 },
		func(r *tcpRow) { r.RemotePort = 443 },
		func(r *tcpRow) { r.State = 3 },
		func(r *tcpRow) { r.Remote = 0x0100007f },
	} {
		b := row
		edit(&b)
		rows = append(rows, b)
	}
	got := selectPeer(rows, []int{99, 88}, peer, 443)
	if len(got) != 1 || got[0] != row {
		t.Fatalf("unrelated connection included: %v", got)
	}
}

func TestDiagnosticCountersRespectPreexistingStateAndCancellation(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		rows := []tcpRow{{Owner: 1}, {Owner: 2}, {Owner: 3}}
		var calls []byte
		reads := map[uint32]int{}
		read := func(r tcpRow) (bool, uint32, uint32, uint32, bool) {
			if r.Owner == 3 {
				return false, 0, 0, 0, false
			}
			reads[r.Owner]++
			if reads[r.Owner] == 1 {
				return r.Owner == 2, 0, 0, 4000, true
			}
			if r.Owner == 2 {
				return true, 1, 39, 4000, true
			}
			return true, 1, 25, 800, true
		}
		set := func(r tcpRow, value byte) bool {
			if r.Owner != 1 {
				t.Fatalf("modified another collector's socket: %v", r)
			}
			calls = append(calls, value)
			if cancelled {
				cancel()
			}
			return true
		}
		got := samplePaths(ctx, func() []tcpRow { return rows }, read, set, time.Millisecond)
		cancel()
		if len(calls) != 2 || calls[0] != 1 || calls[1] != 0 {
			t.Fatal("stats not restored", calls)
		}
		if cancelled && got != nil || !cancelled && (got == nil || got.median != 25 || got.high != 800 || len(got.rtts) != 2 || got.rtts[1] != 39) {
			t.Fatalf("wrong result %v", got)
		}
	}
}

func TestDiagnosticCountersRecheckOwnerAfterTableChange(t *testing.T) {
	original := tcpRow{Owner: 12, LocalPort: 101}
	reused := tcpRow{Owner: 13, LocalPort: 101}
	for _, final := range []tcpRow{original, reused} {
		var n int
		enumerate := func() []tcpRow {
			n++
			if n == 1 {
				return []tcpRow{original}
			}
			if n == 2 {
				return nil
			}
			return []tcpRow{final}
		}
		read := func(row tcpRow) (bool, uint32, uint32, uint32, bool) {
			if row != original {
				t.Fatal("read an unrelated connection")
			}
			return n > 1, 1, 12, 12, true
		}
		var resets int
		set := func(row tcpRow, b byte) bool {
			if row != original {
				t.Fatal("modified an unrelated connection")
			}
			if b == 0 {
				resets++
			}
			return true
		}
		latency := samplePaths(context.Background(), enumerate, read, set, time.Millisecond)
		if (final == original) != (latency != nil && resets == 1) || (final != original && resets != 0) {
			t.Fatal("incorrect statistics ownership", final)
		}
	}
}

func TestDiagnosticSnapshotRequiresAuthenticationAndOwner(t *testing.T) {
	m := NewCoreManager(nil)
	m.activeCore, m.runToken = "sing-box", testNativeSession
	m.procs = []*managedProc{{pid: os.Getpid(), done: make(chan struct{})}}
	mux := buildMux(m, nil, nil, "test-token")
	owner := strconv.Itoa(os.Getpid())
	for _, test := range []struct {
		token, body string
		code        int
	}{
		{"", `{"pid":1}`, 401}, {"test-token", `{"pid":0}`, 400},
		{"test-token", `{"pid":1,"peer":"127.0.0.1","port":9999}`, 409},
		{"test-token", strings.Repeat("x", 700), 400},
		{"test-token", `{"pid":` + owner + `}`, 409},
		{"test-token", `{"pid":` + owner + `,"session":"other"}`, 409},
		{"test-token", `{"pid":` + owner + `,"session":"` + testNativeSession + `"}`, 200},
	} {
		req := httptest.NewRequest(http.MethodPost, "/diagnostics/sample", strings.NewReader(test.body))
		req.Header.Set("X-Tros-Token", test.token)
		resp := httptest.NewRecorder()
		mux.ServeHTTP(resp, req)
		if resp.Code != test.code {
			t.Fatalf("got %d, want %d", resp.Code, test.code)
		}
	}
}

func TestDiagnosticWindowsCountersAreReadOnlyAndAnonymous(t *testing.T) {
	sample := cpuAndTraffic([]int{os.Getpid()})
	if sample.SystemTicks == nil || *sample.SystemTicks == 0 || sample.IdleTicks == nil ||
		sample.WorkingSet == nil || *sample.WorkingSet == 0 || sample.CoreTicks == nil {
		t.Fatalf("missing counters %+v", sample)
	}
	data, _ := json.Marshal(sample)
	for _, key := range []string{"pid", "address", "peer", "command", "name", "port", "process"} {
		if strings.Contains(strings.ToLower(string(data)), key) {
			t.Fatal("identifier in aggregate report", key)
		}
	}
}
