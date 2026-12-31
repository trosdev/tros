//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	nativeXrayName    = "tros-xray"
	nativeXrayAddress = "172.29.254.1"
	nativeXrayDNS     = "172.29.254.2"
	nativeXrayV6      = "fd74:726f:7300::1/126"
	// bin/amd64/wintun.dll from the pinned 0.14.1 ZIP in installer.go.
	wintunAMD64SHA256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
)

var nativeSessionID = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`)

func (r StartCoreRequest) nativeXray() bool {
	return r.CoreType == "xray" && r.PreCoreBinary == "" && r.TunInterface != ""
}

func checkNativeXrayRequest(r StartCoreRequest) error {
	if r.StrictPrivacy && (!r.nativeXray() || !r.RequireKillSwitch) {
		return forbiddenf("strict privacy requires native Xray and Kill Switch")
	}
	if !r.nativeXray() {
		if r.NativeSession != "" || strings.EqualFold(r.TunInterface, nativeXrayName) {
			return forbiddenf("reserved Xray TUN interface")
		}
		return nil
	}
	if !nativeSessionID.MatchString(r.NativeSession) || r.TunInterface != nativeXrayName || r.ReadyPort <= 0 ||
		r.PreCoreReadyPort != 0 || r.PreCoreDir != "" || len(r.PreCoreArgs) != 0 {
		return forbiddenf("invalid Xray Native TUN request")
	}
	// BinaryPath has already been resolved and ACL checked by isTrustedCoreBinary.
	dll := filepath.Join(filepath.Dir(r.BinaryPath), "wintun.dll")
	resolved, err := filepath.EvalSymlinks(dll)
	if err != nil || !strings.EqualFold(resolved, dll) {
		return forbiddenf("missing or redirected wintun.dll next to Xray")
	}
	if isProcessElevated() || forceStrictACLCheckForTest {
		if err := verifyAdminOnlyACL(dll); err != nil {
			return err
		}
	}
	f, err := os.Open(dll)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 4<<20)); err != nil {
		return err
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != wintunAMD64SHA256 {
		return forbiddenf("wintun.dll checksum mismatch (expected x64 Wintun %s)", wintunVersionTag)
	}
	return nil
}

// Keep a read-only handle while the child loads the validated file, so a
// concurrent config promotion cannot swap adapters or expose the stats API.
func lockNativeXrayConfig(path string, port int) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), path)
	data, err := io.ReadAll(io.LimitReader(f, maxConfigFileBytes+1))
	if err != nil || len(data) > maxConfigFileBytes || !validNativeInbounds(data, port) {
		f.Close()
		return nil, forbiddenf("unexpected Xray Native TUN configuration")
	}
	return f, nil
}

func validNativeInbounds(data []byte, port int) bool {
	var config struct {
		Inbounds []struct {
			Protocol, Tag, Listen string
			Port                  int
			Settings              json.RawMessage
		}
	}
	if json.Unmarshal(data, &config) != nil || port <= 0 || port > 65535 ||
		(len(config.Inbounds) != 2 && len(config.Inbounds) != 4) {
		return false
	}
	// Only accept the exact local SOCKS/HTTP pair produced by the client.
	// In strict mode nativeScope rejects even this additional pair.
	if len(config.Inbounds) == 4 {
		socks, http := config.Inbounds[1], config.Inbounds[2]
		if socks.Listen != "127.0.0.1" || http.Listen != "127.0.0.1" ||
			socks.Tag != "socks-in" || socks.Protocol != "socks" ||
			http.Tag != "http-in" || http.Protocol != "http" ||
			socks.Port < 1024 || socks.Port >= 65535 || http.Port != socks.Port+1 ||
			socks.Port == port || http.Port == port {
			return false
		}
		var params struct {
			IP, Auth string
			UDP      bool
			Accounts []struct{ User, Pass string }
		}
		var httpParams struct{ Accounts []struct{ User, Pass string } }
		for _, item := range []struct {
			raw json.RawMessage
			dst any
		}{
			{socks.Settings, &params}, {http.Settings, &httpParams},
		} {
			d := json.NewDecoder(strings.NewReader(string(item.raw)))
			d.DisallowUnknownFields()
			if d.Decode(item.dst) != nil {
				return false
			}
		}
		if params.IP != "127.0.0.1" || !params.UDP ||
			!slices.Equal(params.Accounts, httpParams.Accounts) {
			return false
		}
		switch params.Auth {
		case "noauth":
			if len(params.Accounts) != 0 {
				return false
			}
		case "password":
			if len(params.Accounts) != 1 || params.Accounts[0].User == "" || params.Accounts[0].Pass == "" {
				return false
			}
		default:
			return false
		}
	}
	tun, api := config.Inbounds[0], config.Inbounds[len(config.Inbounds)-1]
	if tun.Tag != "tun-in" || tun.Protocol != "tun" || tun.Port != 0 || tun.Listen != "" ||
		api.Tag != "api-in" || api.Protocol != "dokodemo-door" || api.Listen != "127.0.0.1" || api.Port != port {
		return false
	}
	var opts struct {
		Name, AutoOutboundsInterface                                 string
		MTU                                                          int
		Gateway, DNS, AutoSystemRoutingTable, AutoSystemWfpBlockLeak []string
	}
	dec := json.NewDecoder(strings.NewReader(string(tun.Settings)))
	dec.DisallowUnknownFields()
	if dec.Decode(&opts) != nil || opts.Name != nativeXrayName || opts.MTU < 1280 || opts.MTU > 9000 ||
		!slices.Equal(opts.DNS, []string{nativeXrayDNS}) || opts.AutoOutboundsInterface != "auto" {
		return false
	}
	gw, routes := []string{nativeXrayAddress + "/30"}, []string{"0.0.0.0/0"}
	if len(opts.Gateway) == 2 {
		gw = append(gw, nativeXrayV6)
		routes = append(routes, "::/0")
	}
	if !slices.Equal(gw, opts.Gateway) || !slices.Equal(routes, opts.AutoSystemRoutingTable) {
		return false
	}
	block := opts.AutoSystemWfpBlockLeak
	return len(block) == 3 && slices.Contains(block, "dns") && slices.Contains(block, "misconfigtun") &&
		(slices.Contains(block, "all") || slices.Contains(block, "allexceptlan"))
}

// Match and stop under the same lock. PID zero is only needed when the
// caller lost the response to /core/start and has just its own request ID.
func (m *CoreManager) stopNativeXray(session string, pid int) ManagerStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	if nativeSessionID.MatchString(session) && session == m.nativeSession &&
		m.activeCore == "xray" && m.activeTunName == nativeXrayName &&
		len(m.procs) == 1 && m.procs[0] != nil && (pid == 0 || pid == m.procs[0].pid) {
		m.stopProcessesLocked()
	}
	return m.statusLocked()
}

type tunAdapter struct {
	name        string
	index       uint32
	luid        uint64
	up, gateway bool
	kind        uint32
	nextHop     netip.Addr
	addresses   []netip.Prefix
	dns         []netip.Addr
}

// Read-only snapshots. Never rewrite a foreign interface or delete routes.
func readTunAdapters() ([]tunAdapter, error) {
	return readFamily(windows.AF_INET)
}

func readFamily(family uint32) ([]tunAdapter, error) {
	size := uint32(15 * 1024)
	for attempt := 0; attempt < 3 && size > 0 && size <= 16<<20; attempt++ {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		// Include adapters without an IPv4 address in the alias collision check.
		err := windows.GetAdaptersAddresses(family, windows.GAA_FLAG_INCLUDE_GATEWAYS|windows.GAA_FLAG_INCLUDE_ALL_INTERFACES, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return nil, err
		}
		var adapters []tunAdapter
		for a := first; a != nil; a = a.Next {
			info := tunAdapter{name: windows.UTF16PtrToString(a.FriendlyName), index: a.IfIndex,
				luid: a.Luid, up: a.OperStatus == windows.IfOperStatusUp, gateway: a.FirstGatewayAddress != nil}
			info.kind = a.IfType
			if g := a.FirstGatewayAddress; g != nil {
				if ip, ok := netip.AddrFromSlice(g.Address.IP()); ok {
					info.nextHop = ip.Unmap()
				}
			}
			if family == windows.AF_INET6 {
				info.index = a.Ipv6IfIndex
			}
			for u := a.FirstUnicastAddress; u != nil; u = u.Next {
				if ip, ok := netip.AddrFromSlice(u.Address.IP()); ok {
					info.addresses = append(info.addresses, netip.PrefixFrom(ip.Unmap(), int(u.OnLinkPrefixLength)))
				}
			}
			for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
				if ip, ok := netip.AddrFromSlice(d.Address.IP()); ok {
					info.dns = append(info.dns, ip.Unmap())
				}
			}
			adapters = append(adapters, info)
		}
		return adapters, nil
	}
	return nil, errors.New("unstable Windows adapter list")
}

var dnsFlush = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

func flushWindowsDns() bool {
	if dnsFlush.Find() != nil {
		return false
	}
	result, _, _ := dnsFlush.Call()
	return result != 0
}

func (m *CoreManager) resetNativeDNSLocked() {
	if flush := m.flushNativeDNS; flush != nil {
		m.flushNativeDNS = nil
		if !flush() {
			m.AddLog("DNS", "Windows DNS cache flush failed")
		}
	}
}

var getIPInterfaceEntry = iphlpapiDLL.NewProc("GetIpInterfaceEntry")

func checkXrayUplink(index uint32) error {
	return checkUplink(index, windows.AF_INET)
}

func checkUplink(index uint32, family uint16) error {
	row := windows.MibIpInterfaceRow{Family: family, InterfaceIndex: index}
	status, _, _ := getIPInterfaceEntry.Call(uintptr(unsafe.Pointer(&row)))
	if status != 0 {
		return windows.Errno(status)
	}
	// Xray may change weak-host state temporarily. Do not start where forced
	// shutdown would leave this behind or forwarding could loop packets.
	if row.WeakHostSend != 0 || row.ForwardingEnabled != 0 {
		return errors.New("Xray Native TUN: forwarding/weak host send enabled, use compatibility mode")
	}
	return nil
}

func checkXrayVacant(adapters []tunAdapter, check func(uint32) error) error {
	subnet := netip.MustParsePrefix(nativeXrayAddress + "/30")
	for _, a := range adapters {
		if strings.EqualFold(a.name, nativeXrayName) {
			return errors.New("Xray Native TUN: interface name already in use")
		}
		for _, p := range a.addresses {
			if p.Overlaps(subnet) {
				return errors.New("Xray Native TUN: address range already in use")
			}
		}
		if a.up && a.gateway {
			if err := check(a.index); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkFakePool(adapters []tunAdapter, pool string) error {
	subnet := netip.MustParsePrefix(pool)
	for _, a := range adapters {
		for _, addr := range a.addresses {
			if addr.Overlaps(subnet) {
				return errors.New("Xray Native TUN: FakeDNS range already in use, choose remote DNS")
			}
		}
	}
	return nil
}

func checkDualVacant(fake bool) error {
	v6, err := readFamily(windows.AF_INET6)
	if err != nil {
		return err
	}
	if fake {
		if err := checkFakePool(v6, "fd74:726f:7301::/96"); err != nil {
			return err
		}
	}
	for _, a := range v6 {
		for _, p := range a.addresses {
			if p.Overlaps(netip.MustParsePrefix(nativeXrayV6)) {
				return errors.New("Xray Native TUN: IPv6 address range already in use")
			}
		}
		if a.up && a.gateway && a.index != 0 {
			if err := checkUplink(a.index, windows.AF_INET6); err != nil {
				return err
			}
		}
	}
	return nil
}

func bestIPv4Index(ip netip.Addr) (uint32, error) {
	var index uint32
	err := windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: ip.As4()}, &index)
	return index, err
}

func checkXrayRoutes(adapters []tunAdapter, best func(netip.Addr) (uint32, error)) error {
	for _, a := range adapters {
		if !strings.EqualFold(a.name, nativeXrayName) {
			continue
		}
		if !a.up || a.index == 0 || a.luid == 0 || len(a.addresses) != 1 ||
			a.addresses[0] != netip.MustParsePrefix(nativeXrayAddress+"/30") ||
			len(a.dns) != 1 || a.dns[0] != netip.MustParseAddr(nativeXrayDNS) {
			return errors.New("Xray Native TUN: adapter address or DNS not ready")
		}
		// IP Helper performs a local lookup. These addresses never receive packets.
		for _, target := range []string{nativeXrayDNS, "1.1.1.1", "203.0.113.1"} {
			idx, err := best(netip.MustParseAddr(target))
			if err != nil {
				return err
			}
			if idx != a.index {
				return errors.New("Xray Native TUN: Windows is using another route")
			}
		}
		return nil
	}
	return errors.New("Xray Native TUN: adapter missing")
}

func verifyXrayRoutes() error {
	adapters, err := readTunAdapters()
	if err != nil {
		return err
	}
	return checkXrayRoutes(adapters, bestIPv4Index)
}

func verifyNativeRouteFamily(dual bool) error {
	if err := verifyXrayRoutes(); err != nil || !dual {
		return err
	}
	v6, err := readFamily(windows.AF_INET6)
	if err != nil {
		return err
	}
	return checkV6Routes(v6, func(ip netip.Addr) (uint32, error) {
		var index uint32
		err := windows.GetBestInterfaceEx(&windows.SockaddrInet6{Addr: ip.As16()}, &index)
		return index, err
	})
}

func checkV6Routes(adapters []tunAdapter, best func(netip.Addr) (uint32, error)) error {
	for _, a := range adapters {
		if !strings.EqualFold(a.name, nativeXrayName) {
			continue
		}
		if !a.up || a.index == 0 || a.luid == 0 || len(a.dns) != 0 || !slices.Contains(a.addresses, netip.MustParsePrefix(nativeXrayV6)) {
			return errors.New("Xray Native TUN: IPv6 address or DNS mismatch")
		}
		for _, ip := range []string{"2606:4700:4700::1111", "2001:db8::1"} {
			idx, err := best(netip.MustParseAddr(ip))
			if err != nil || idx != a.index {
				return errors.New("Xray Native TUN: IPv6 route not ready")
			}
		}
		return nil
	}
	return errors.New("Xray Native TUN: IPv6 not available")
}

// Only read the file locked by lockNativeXrayConfig. WFP never trusts a
// separate client-supplied list of applications, adapters or destinations.
func nativeScope(reader io.Reader, strict bool) (dual, fake bool, server *ksEndpoint, err error) {
	var cfg struct {
		FakeDNS  []struct{ IPPool string }
		Inbounds []struct {
			Settings struct{ Gateway, AutoSystemWfpBlockLeak []string }
		}
		Outbounds []struct {
			Tag, Protocol string
			Settings      struct {
				Address string
				Port    uint16
			}
		}
	}
	if json.NewDecoder(reader).Decode(&cfg) != nil ||
		(len(cfg.Inbounds) != 2 && (strict || len(cfg.Inbounds) != 4)) {
		return false, false, nil, errors.New("invalid native config")
	}
	dual = len(cfg.Inbounds[0].Settings.Gateway) == 2
	fake = len(cfg.FakeDNS) > 0
	if fake && (cfg.FakeDNS[0].IPPool != "198.18.0.0/15" ||
		!dual && len(cfg.FakeDNS) != 1 ||
		dual && (len(cfg.FakeDNS) != 2 || cfg.FakeDNS[1].IPPool != "fd74:726f:7301::/96")) {
		return false, false, nil, errors.New("invalid native FakeDNS pool")
	}
	if !strict {
		return dual, fake, nil, nil
	}
	bad := errors.New("strict privacy: unverified Xray transport")
	if !slices.Contains(cfg.Inbounds[0].Settings.AutoSystemWfpBlockLeak, "all") {
		return false, false, nil, bad
	}
	for _, out := range cfg.Outbounds {
		switch out.Protocol {
		case "dns", "blackhole":
		case "vless":
			ip, err := netip.ParseAddr(out.Settings.Address)
			if server != nil || out.Tag != "proxy" || err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() ||
				netip.MustParsePrefix("100.64.0.0/10").Contains(ip) ||
				netip.MustParsePrefix("198.18.0.0/15").Contains(ip) ||
				netip.MustParsePrefix("192.0.0.0/24").Contains(ip) ||
				ip.As4()[0] == 0 || ip.As4()[0] >= 224 || out.Settings.Port == 0 {
				return false, false, nil, bad
			}
			server = &ksEndpoint{IP: net.IP(ip.AsSlice()), Port: out.Settings.Port}
		default:
			return false, false, nil, bad
		}
	}
	if server == nil {
		return false, false, nil, bad
	}
	return dual, fake, server, nil
}

func waitForXrayRoutes(proc *managedProc, verify func() error, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if proc.hasExited() {
			return errors.New("Xray stopped before TUN was ready")
		}
		err := verify()
		if err == nil && !proc.hasExited() {
			return nil
		}
		if time.Now().After(deadline) && err != nil {
			return err
		}
		select {
		case <-proc.done:
			return errors.New("Xray stopped during TUN setup")
		case <-time.After(75 * time.Millisecond):
		}
	}
}
