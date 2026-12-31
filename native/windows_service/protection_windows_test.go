//go:build windows

package main

import (
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
)

func testGuard(t *testing.T) (*CoreManager, *mockWfpBackend) {
	t.Helper()
	backend := newMockWfpBackend()
	backend.interfaceLuids[nativeXrayName] = 45
	ks := &KillSwitch{backend: backend, legacyStatePath: filepath.Join(t.TempDir(), "none"), serviceExeFn: func() string { return "service.exe" }}
	m := NewCoreManager(ks)
	if err := m.applyKillSwitch(killSwitchRequest{}, true); err != nil {
		t.Fatal(err)
	}
	return m, backend
}

func TestNativeGuardRejectsInvalidProtectionImmediately(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*CoreManager, *mockWfpBackend)
	}{
		{"reused adapter", func(_ *CoreManager, b *mockWfpBackend) { b.interfaceLuids[nativeXrayName] = 46 }},
		{"removed filter", func(m *CoreManager, b *mockWfpBackend) { delete(b.committed.filters, m.killSwitch.filterIDs[0]) }},
		{"disabled filter", func(m *CoreManager, b *mockWfpBackend) { b.disabledFilterID = m.killSwitch.filterIDs[0] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, b := testGuard(t)
			if err := m.bindScopeLocked(nativeXrayName); err != nil {
				t.Fatal(err)
			}
			m.runID, m.activeTunName, m.nativeSession = 8, nativeXrayName, "protected"
			if !m.inspectNative(8, true, false, nil) || !m.Status().ProtectionVerified {
				t.Fatal("valid session rejected")
			}
			tc.mutate(m, b)
			if st := m.Status(); !st.KillSwitch || st.KillSwitchFilters != 0 || st.ProtectionVerified {
				t.Fatalf("invalid policy reported as active: %+v", st)
			}
			if m.inspectNative(8, true, false, nil) || m.nativeSession != "" || m.Status().ProtectionVerified || m.Status().RecoverableSession != "" {
				t.Fatal("lost protection did not immediately stop the session")
			}
		})
	}
}

func TestNativeGuardRouteChangeResumeAndStaleTicks(t *testing.T) {
	m, _ := testGuard(t)
	m.runID, m.nativeSession = 31, "current"
	missing := errors.New("no route after resume")
	if m.inspectNative(30, true, true, missing) || m.nativeSession != "current" {
		t.Fatal("stale observation interrupted a new tunnel")
	}
	if !m.inspectNative(31, true, false, missing) || !m.inspectNative(31, true, true, nil) {
		t.Fatal("a short Wi-Fi transition should recover after the route returns")
	}
	if !m.inspectNative(31, true, false, missing) || m.inspectNative(31, true, true, missing) {
		t.Fatal("two consecutive missing routes must stop the session")
	}
	if m.nativeSession != "" || m.Status().RecoverableSession != "current" || !strings.Contains(m.lastError, missing.Error()) || !m.killSwitch.verified("") {
		t.Fatal("route loss should preserve the block and the error")
	}
}

func TestGuardStopCrashAndDynamicServiceLifetime(t *testing.T) {
	m, b := testGuard(t)
	m.scope.ServerEndpoints = []string{"198.51.100.55:51820"}
	if err := m.bindScopeLocked(nativeXrayName); err != nil {
		t.Fatal(err)
	}
	if len(m.killSwitch.Status().ServerEndpoints) != 1 {
		t.Fatal("missing AWG endpoint")
	}
	flushed := 0
	m.flushNativeDNS = func() bool { flushed++; return true }
	m.Stop()
	m.Stop()
	st := m.killSwitch.Status()
	if !st.Enabled || !m.killSwitch.verified("") || len(st.ServerEndpoints) != 0 || len(st.TunLuids) != 0 || flushed != 1 {
		t.Fatalf("idle scope leaked runtime exceptions or missed DNS restoration: %+v flushes %d", st, flushed)
	}
	for _, family := range []string{"v4", "v6"} {
		blocked := false
		for _, filter := range b.committed.filters {
			if filter.Name == "tros-ks-block-all-"+family {
				blocked = true
			}
		}
		if !blocked {
			t.Fatal("lost deny rule", family)
		}
	}
	if err := b.CloseSession(m.killSwitch.session); err != nil {
		t.Fatal(err)
	}
	if len(b.committed.filters) != 0 || m.killSwitch.verified("") {
		t.Fatal("dynamic filters must expire when service dies")
	}
}

func TestStrictTransportScope(t *testing.T) {
	const cfg = `{"inbounds":[{"settings":{"gateway":["172.29.254.1/30"],"autoSystemWfpBlockLeak":["all","dns","misconfigtun"]}},{}],
 "outbounds":[{"protocol":"vless","tag":"proxy","settings":{"address":"203.0.113.42","port":443}},{"protocol":"dns"},{"protocol":"blackhole"}]}`
	dual, _, server, err := nativeScope(strings.NewReader(cfg), true)
	if err != nil || dual || !server.IP.Equal(net.ParseIP("203.0.113.42")) || server.Port != 443 {
		t.Fatal("bad scope", err)
	}
	for old, repl := range map[string]string{
		"all": "allexceptlan", "203.0.113.42": "private.example", "443": "0", "proxy": "direct", "blackhole": "freedom",
		"vless": "socks", `{"protocol":"dns"}`: `{"protocol":"vless","tag":"proxy","settings":{"address":"192.0.2.1","port":443}}`,
	} {
		if _, _, _, err := nativeScope(strings.NewReader(strings.Replace(cfg, old, repl, 1)), true); err == nil {
			t.Errorf("accepted %s", repl)
		}
	}
	specs := buildWfpFilterSpecs(resolvedKillSwitchPlan{StrictServer: server, AllowedApps: []string{"xray.exe"}, TunLuids: []uint64{45}})
	found := 0
	for _, spec := range specs {
		if strings.Contains(spec.Name, "permit-app") || strings.Contains(spec.Name, "permit-endpoint") || strings.Contains(spec.Name, "permit-lan") {
			t.Fatal("overbroad permit", spec.Name)
		}
		if spec.Name != "tros-ks-xray-server" {
			continue
		}
		found++
		c := spec.Conditions
		if len(c) != 4 || c[0].AppPath != "xray.exe" || c[1].Proto != 6 || c[2].Kind != wfpCondRemoteV4 || c[3].Port != 443 {
			t.Fatal("missing app/IP/protocol/port constraint")
		}
	}
	if found != 1 {
		t.Fatal("missing strict transport permit")
	}
	m, _ := testGuard(t)
	m.scope.StrictServer = server
	if m.applyKillSwitch(killSwitchRequest{AllowLan: true}, true) == nil || m.applyKillSwitch(killSwitchRequest{}, false) == nil {
		t.Fatal("weakened live strict session")
	}
	if !m.killSwitch.IsEnabled() {
		t.Fatal("downgrade removed filters")
	}
	if checkNativeXrayRequest(StartCoreRequest{StrictPrivacy: true, CoreType: "sing-box"}) == nil {
		t.Fatal("accepted downgrade to another engine")
	}
}

func TestIPv6NeedsBothGatewayAndDefaultRoute(t *testing.T) {
	const cfg = `{"inbounds":[{"protocol":"tun","tag":"tun-in","settings":{"name":"tros-xray","mtu":1280,
 "gateway":["172.29.254.1/30","fd74:726f:7300::1/126"],"dns":["172.29.254.2"],
 "autoSystemRoutingTable":["0.0.0.0/0","::/0"],"autoOutboundsInterface":"auto",
 "autoSystemWfpBlockLeak":["all","dns","misconfigtun"]}},
 {"protocol":"dokodemo-door","tag":"api-in","listen":"127.0.0.1","port":19091}]}`
	if !validNativeInbounds([]byte(cfg), 19091) {
		t.Fatal("dual-stack config rejected")
	}
	for _, extra := range []string{`,"::/0"`, `,"fd74:726f:7300::1/126"`} {
		if validNativeInbounds([]byte(strings.Replace(cfg, extra, "", 1)), 19091) {
			t.Fatal("partial IPv6 accepted")
		}
	}
	a := testXrayAdapter()
	a.addresses = []netip.Prefix{netip.MustParsePrefix(nativeXrayV6), netip.MustParsePrefix("fe80::a/64")}
	a.dns = nil
	route := func(netip.Addr) (uint32, error) { return 3, nil }
	if err := checkV6Routes([]tunAdapter{a}, route); err != nil {
		t.Fatal(err)
	}
	if checkV6Routes([]tunAdapter{a}, func(netip.Addr) (uint32, error) { return 9, nil }) == nil {
		t.Fatal("accepted wrong IPv6 route")
	}
	a.dns = []netip.Addr{netip.MustParseAddr("fe80::1")}
	if checkV6Routes([]tunAdapter{a}, route) == nil {
		t.Fatal("foreign IPv6 DNS accepted")
	}
}
