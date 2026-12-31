//go:build windows

package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testXrayAdapter() tunAdapter {
	return tunAdapter{name: "tros-xray", index: 3, luid: 45, up: true,
		addresses: []netip.Prefix{netip.MustParsePrefix("172.29.254.1/30")},
		dns:       []netip.Addr{netip.MustParseAddr("172.29.254.2")}}
}

func TestNativeFakeRangeCollision(t *testing.T) {
	for _, tc := range []struct {
		adapter, pool string
		collision     bool
	}{
		{"198.19.20.1/32", "198.18.0.0/15", true},
		{"198.16.0.1/14", "198.18.0.0/15", true},
		{"198.20.0.1/24", "198.18.0.0/15", false},
		{"fd74:726f:7301::7/128", "fd74:726f:7301::/96", true},
		{nativeXrayV6, "fd74:726f:7301::/96", false},
	} {
		adapter := tunAdapter{addresses: []netip.Prefix{netip.MustParsePrefix(tc.adapter)}}
		if (checkFakePool([]tunAdapter{adapter}, tc.pool) != nil) != tc.collision {
			t.Errorf("unexpected collision for %s", tc.adapter)
		}
	}
}

func TestNativeConfigAndReadLock(t *testing.T) {
	const cfg = `{"inbounds":[{"protocol":"tun","tag":"tun-in","settings":{
	"name":"tros-xray","mtu":1500,"gateway":["172.29.254.1/30"],"dns":["172.29.254.2"],
	"autoSystemRoutingTable":["0.0.0.0/0"],"autoOutboundsInterface":"auto",
	"autoSystemWfpBlockLeak":["allexceptlan","dns","misconfigtun"]}},
	{"protocol":"dokodemo-door","tag":"api-in","listen":"127.0.0.1","port":19091}]}`
	for from, to := range map[string]string{
		"tros-xray": "existing", "172.29.254.1/30": "172.29.254.1/24",
		"172.29.254.2": "192.168.1.1", "127.0.0.1": "0.0.0.0", "19091": "19092",
		"1500": "65535", "0.0.0.0/0": "0.0.0.0/1", "misconfigtun": "all",
		`"auto"`: `"Wi-Fi"`, `"mtu":1500`: `"mtu":1500,"guid":"another"`,
		`"inbounds":[`: `"inbounds":[{"protocol":"socks"},`,
	} {
		if validNativeInbounds([]byte(strings.Replace(cfg, from, to, 1)), 19091) {
			t.Errorf("accepted changed %s", from)
		}
	}
	if !validNativeInbounds([]byte(strings.Replace(cfg, "allexceptlan", "all", 1)), 19091) {
		t.Fatal("strict WFP mode not accepted")
	}

	const pair = `{"protocol":"socks","tag":"socks-in","port":19880,"listen":"127.0.0.1",
    "settings":{"auth":"password","ip":"127.0.0.1","accounts":[{"user":"u","pass":"fixture"}],"udp":true}},
    {"protocol":"http","tag":"http-in","port":19881,"listen":"127.0.0.1",
    "settings":{"accounts":[{"user":"u","pass":"fixture"}]}},`
	withPair := strings.Replace(cfg, `{"protocol":"dokodemo-door"`, pair+`{"protocol":"dokodemo-door"`, 1)
	if !validNativeInbounds([]byte(withPair), 19091) {
		t.Fatal("valid proxy pair refused")
	}
	if _, _, _, err := nativeScope(strings.NewReader(withPair), true); err == nil {
		t.Fatal("strict session admitted local proxies")
	}
	for from, to := range map[string]string{
		"19880": "1023", "19881": "19880", "socks-in": "http-in", "http-in": "api-in",
		`"listen":"127.0.0.1"`: `"listen":"0.0.0.0"`,
		"password":             "noauth", "fixture": "different", "127.0.0.1": "::", `"udp":true`: `"udp":false`,
	} {
		if validNativeInbounds([]byte(strings.Replace(withPair, from, to, 1)), 19091) {
			t.Errorf("accepted malformed proxy field %s", from)
		}
	}
	if validNativeInbounds([]byte(strings.Replace(withPair, "19091", "19881", 1)), 19881) {
		t.Fatal("occupied API port accepted")
	}
	const pools = `"fakedns":[{"ipPool":"198.18.0.0/15","poolSize":32768}],`
	withDNS := strings.Replace(cfg, `"inbounds":`, pools+`"inbounds":`, 1)
	if dual, fake, _, err := nativeScope(strings.NewReader(withDNS), false); err != nil || !fake || dual {
		t.Fatalf("bad FakeDNS detection %v", err)
	}
	if _, _, _, err := nativeScope(strings.NewReader(strings.Replace(withDNS, "198.18.0.0", "10.0.0.0", 1)), false); err == nil {
		t.Fatal("accepted foreign FakeDNS pool")
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	handle, err := lockNativeXrayConfig(path, 19091)
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Close()
	if b, err := os.ReadFile(path); err != nil || string(b) != cfg {
		t.Fatal("child cannot read candidate", err)
	}
	if os.WriteFile(path, []byte("{}"), 0600) == nil {
		t.Fatal("candidate changed during launch")
	}
	if err := handle.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal("lock leaked", err)
	}
	if handle, err := lockNativeXrayConfig(path, 19091); err == nil {
		handle.Close()
		t.Fatal("accepted empty config")
	}
}

func TestXrayRouteIdentity(t *testing.T) {
	ok := func(netip.Addr) (uint32, error) { return 3, nil }
	good := testXrayAdapter()
	if err := checkXrayRoutes([]tunAdapter{{name: "Wi-Fi"}, good}, ok); err != nil {
		t.Fatal(err)
	}
	for label, change := range map[string]func(*tunAdapter){
		"wrong alias":  func(a *tunAdapter) { a.name = "tros-tun" },
		"down":         func(a *tunAdapter) { a.up = false },
		"zero luid":    func(a *tunAdapter) { a.luid = 0 },
		"no index":     func(a *tunAdapter) { a.index = 0 },
		"wrong prefix": func(a *tunAdapter) { a.addresses[0] = netip.MustParsePrefix("172.29.254.1/24") },
		"link local":   func(a *tunAdapter) { a.addresses[0] = netip.MustParsePrefix("169.254.10.1/16") },
		"no address":   func(a *tunAdapter) { a.addresses = nil },
		"foreign DNS":  func(a *tunAdapter) { a.dns[0] = netip.MustParseAddr("192.168.1.1") },
		"extra DNS":    func(a *tunAdapter) { a.dns = append(a.dns, netip.MustParseAddr("8.8.8.8")) },
	} {
		t.Run(label, func(t *testing.T) {
			broken := testXrayAdapter()
			change(&broken)
			if checkXrayRoutes([]tunAdapter{broken}, ok) == nil {
				t.Fatal("unready adapter accepted")
			}
		})
	}
	for _, target := range []string{"172.29.254.2", "1.1.1.1", "203.0.113.1"} {
		t.Run("route "+target, func(t *testing.T) {
			if checkXrayRoutes([]tunAdapter{good}, func(ip netip.Addr) (uint32, error) {
				if ip.String() == target {
					return 99, nil
				}
				return 3, nil
			}) == nil {
				t.Fatal("foreign route accepted")
			}
		})
	}
	errLookup := errors.New("route lookup failed")
	if !errors.Is(checkXrayRoutes([]tunAdapter{good}, func(netip.Addr) (uint32, error) {
		return 3, errLookup
	}), errLookup) {
		t.Fatal("route lookup failure ignored")
	}
}

func TestXrayNeverReuseAdapterOrSubnet(t *testing.T) {
	check := func(uint32) error { return nil }
	if checkXrayVacant([]tunAdapter{{name: "TROS-Xray"}}, check) == nil {
		t.Fatal("alias collision")
	}
	for _, cidr := range []string{"172.29.254.1/32", "172.29.254.2/32", "172.29.3.1/16"} {
		if checkXrayVacant([]tunAdapter{{name: "another", addresses: []netip.Prefix{netip.MustParsePrefix(cidr)}}}, check) == nil {
			t.Fatalf("collision for %s", cidr)
		}
	}
	wifi := tunAdapter{name: "wi-fi", up: true, gateway: true, index: 4, addresses: []netip.Prefix{netip.MustParsePrefix("192.168.0.2/24")}}
	if err := checkXrayVacant([]tunAdapter{wifi}, check); err != nil {
		t.Fatal(err)
	}
	if checkXrayVacant([]tunAdapter{wifi}, func(uint32) error { return errors.New("forwarding enabled") }) == nil {
		t.Fatal("unsafe uplink allowed")
	}
}

func TestNativeRouteWait(t *testing.T) {
	p := &managedProc{done: make(chan struct{})}
	count := 0
	pending := errors.New("pending")
	err := waitForXrayRoutes(p, func() error {
		count++
		if count < 2 {
			return pending
		}
		return nil
	}, time.Second)
	if err != nil || count != 2 {
		t.Fatalf("transient adapter discovery: %d %v", count, err)
	}
	if !errors.Is(waitForXrayRoutes(p, func() error { return pending }, 0), pending) {
		t.Fatal("timeout lost last route error")
	}
	if waitForXrayRoutes(p, func() error { close(p.done); return nil }, time.Second) == nil {
		t.Fatal("exited during route lookup")
	}
	if waitForXrayRoutes(p, func() error { t.Fatal("probed dead process"); return nil }, time.Second) == nil {
		t.Fatal("dead process reported healthy")
	}
}

func TestNativeStatusRequiresOneLivingProcess(t *testing.T) {
	m := NewCoreManager(nil)
	p := &managedProc{pid: 42, done: make(chan struct{})}
	m.activeCore = "xray"
	m.activeTunName = nativeXrayName
	m.procs = []*managedProc{p}
	if !m.Status().NativeXrayTun {
		t.Fatal("did not report single native process")
	}
	m.procs = append(m.procs, &managedProc{pid: 43, done: make(chan struct{})})
	if m.Status().NativeXrayTun {
		t.Fatal("bridge reported as native")
	}
	m.procs = m.procs[:1]
	m.activeTunName = defaultTunInterfaceName
	if m.Status().NativeXrayTun {
		t.Fatal("legacy interface reported as native")
	}
	m.activeTunName = nativeXrayName
	close(p.done)
	if m.Status().NativeXrayTun {
		t.Fatal("dead process reported as native")
	}
}

const testNativeSession = "f2398491-251f-4728-8549-e43620d94452"

func TestServiceStopRequiresOwnership(t *testing.T) {
	m := NewCoreManager(nil)
	m.tunExistsFn = func(string) bool { return false }
	m.activeCore, m.activeTunName, m.nativeSession = "xray", nativeXrayName, testNativeSession
	// No OS handle or live PID. A closed exit channel also ensures the
	// success path never sends a real console signal in a test.
	p := &managedProc{pid: 42, done: make(chan struct{})}
	close(p.done)
	m.procs = []*managedProc{p}
	mux := buildMux(m, nil, nil, "test-token")
	for _, tt := range []struct {
		label, body, token string
		code               int
	}{
		{"unauthenticated", `{"nativeSession":"` + testNativeSession + `"}`, "", http.StatusUnauthorized},
		{"missing id", `{"pid":42}`, "test-token", http.StatusBadRequest},
		{"negative pid", `{"nativeSession":"` + testNativeSession + `","pid":-1}`, "test-token", http.StatusBadRequest},
		{"another pid", `{"nativeSession":"` + testNativeSession + `","pid":55}`, "test-token", http.StatusOK},
		{"pid reused", `{"nativeSession":"00000000-0000-4000-8000-000000000001","pid":42}`, "test-token", http.StatusOK},
	} {
		t.Run(tt.label, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/core/stop-native-xray", strings.NewReader(tt.body))
			r.Header.Set("X-Tros-Token", tt.token)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if w.Code != tt.code || m.nativeSession != testNativeSession || len(m.procs) != 1 {
				t.Fatalf("unexpected stop or response %d", w.Code)
			}
		})
	}
	m.activeTunName = defaultTunInterfaceName
	m.stopNativeXray(testNativeSession, 42)
	if len(m.procs) != 1 {
		t.Fatal("stopped the bridge")
	}
	m.nativeSession = ""
	m.runToken = testNativeSession
	for _, tc := range []struct {
		token         string
		wantRemaining int
	}{
		{"00000000-0000-4000-8000-000000000001", 1},
		{testNativeSession, 0},
	} {
		r := httptest.NewRequest(http.MethodPost, "/core/stop", strings.NewReader(`{"runToken":"`+tc.token+`"}`))
		r.Header.Set("X-Tros-Token", "test-token")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusOK || len(m.procs) != tc.wantRemaining || (m.runToken == "") != (tc.wantRemaining == 0) {
			t.Fatalf("wrong bridge ownership after stop: %d / %d", w.Code, len(m.procs))
		}
	}
	for _, pid := range []int{42, 0} {
		m.activeCore, m.activeTunName, m.nativeSession = "xray", nativeXrayName, testNativeSession
		m.procs = []*managedProc{p}
		m.stopNativeXray(testNativeSession, pid)
		if m.nativeSession != "" || len(m.procs) != 0 {
			t.Fatal("session not released")
		}
	}
}

func TestNativeIPHelperSnapshot(t *testing.T) {
	// Read-only Windows API smoke test. No network packet or adapter change.
	list, err := readTunAdapters()
	if err != nil {
		t.Fatal(err)
	}
	loop, err := bestIPv4Index(netip.MustParseAddr("127.0.0.1"))
	if err != nil || loop == 0 {
		t.Fatalf("loopback lookup: %v", err)
	}
	for _, a := range list {
		if a.index == loop && a.luid != 0 {
			return
		}
	}
	t.Fatal("Windows adapter list did not include the loopback route")
}

func TestNativeRequestRejectsMissingOrTamperedDLL(t *testing.T) {
	dir := t.TempDir()
	req := StartCoreRequest{CoreType: "xray", TunInterface: nativeXrayName, NativeSession: testNativeSession, BinaryPath: filepath.Join(dir, "xray.exe"), ReadyPort: 19091}
	if checkNativeXrayRequest(req) == nil {
		t.Fatal("no DLL")
	}
	if err := os.WriteFile(filepath.Join(dir, "wintun.dll"), []byte("MZ-untrusted"), 0600); err != nil {
		t.Fatal(err)
	}
	if checkNativeXrayRequest(req) == nil {
		t.Fatal("fake DLL accepted")
	}
	req.PreCoreBinary = "sing-box.exe"
	if checkNativeXrayRequest(req) == nil {
		t.Fatal("bridge using reserved interface")
	}
	req.TunInterface = defaultTunInterfaceName
	if checkNativeXrayRequest(req) == nil {
		t.Fatal("bridge accepted a native session ID")
	}
	req.NativeSession = ""
	if err := checkNativeXrayRequest(req); err != nil {
		t.Fatal("legacy bridge must not require DLL", err)
	}
}

type wintunTestTransport func(*http.Request) (*http.Response, error)

func (fn wintunTestTransport) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func TestWintunAlternateHostnameStillPinsSHA(t *testing.T) {
	for _, scenario := range []string{"wrong digest", "network error", "cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ci := NewCoreInstaller(nil)
			calls := 0
			ci.httpCli.Transport = wintunTestTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls == 1 {
					if req.URL.Host != "www.wintun.net" {
						t.Fatal(req.URL.Host)
					}
					if scenario == "network error" {
						return nil, io.ErrUnexpectedEOF
					}
					if scenario == "cancelled" {
						cancel()
						return nil, context.Canceled
					}
				} else if req.URL.Host != "wintun.net" {
					t.Fatal(req.URL.Host)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("wrong archive"))}, nil
			})
			dir := t.TempDir()
			if _, err := ci.installWintun(ctx, dir); err == nil {
				t.Fatal("invalid download installed")
			}
			expected := 1
			if scenario == "network error" {
				expected = 2
			}
			if calls != expected {
				t.Fatalf("calls=%d, expected=%d", calls, expected)
			}
			if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
				t.Fatal("destination changed")
			}
		})
	}
}
