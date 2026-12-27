//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ---- In-memory transactional mock WFP engine for deterministic unit testing ----

type mockWfpState struct {
	providers map[windows.GUID]string
	sublayers map[windows.GUID]uint16
	filters   map[uint64]wfpFilterSpec
}

func cloneMockWfpState(s *mockWfpState) *mockWfpState {
	out := &mockWfpState{
		providers: make(map[windows.GUID]string, len(s.providers)),
		sublayers: make(map[windows.GUID]uint16, len(s.sublayers)),
		filters:   make(map[uint64]wfpFilterSpec, len(s.filters)),
	}
	for k, v := range s.providers {
		out.providers[k] = v
	}
	for k, v := range s.sublayers {
		out.sublayers[k] = v
	}
	for k, v := range s.filters {
		out.filters[k] = v
	}
	return out
}

type mockWfpSession struct {
	id          wfpHandle
	dynamic     bool
	open        bool
	inTx        bool
	staged      *mockWfpState
	ownedFilter map[uint64]bool
	ownedProv   map[windows.GUID]bool
	ownedSub    map[windows.GUID]bool
}

type mockWfpBackend struct {
	disabledFilterID uint64
	nextHandle       wfpHandle
	nextFilterID     uint64
	committed        *mockWfpState
	sessions         map[wfpHandle]*mockWfpSession
	interfaceLuids   map[string]uint64
	openCount        int
	dynamicOpens     int
	txBeginCount     int
	txCommitCount    int
	txAbortCount     int
	failBeginTxOnce  bool
	failAddFilterAt  int // 1-based filter add call index to fail; 0 = disabled
	addFilterCalls   int
}

func newMockWfpBackend() *mockWfpBackend {
	return &mockWfpBackend{
		committed: &mockWfpState{
			providers: make(map[windows.GUID]string),
			sublayers: make(map[windows.GUID]uint16),
			filters:   make(map[uint64]wfpFilterSpec),
		},
		sessions:       make(map[wfpHandle]*mockWfpSession),
		interfaceLuids: make(map[string]uint64),
	}
}

func (m *mockWfpBackend) IsRealWin32() bool { return false }

func (m *mockWfpBackend) OpenSession(dynamic bool) (wfpHandle, error) {
	m.nextHandle++
	m.openCount++
	if dynamic {
		m.dynamicOpens++
	}
	s := &mockWfpSession{
		id:          m.nextHandle,
		dynamic:     dynamic,
		open:        true,
		ownedFilter: make(map[uint64]bool),
		ownedProv:   make(map[windows.GUID]bool),
		ownedSub:    make(map[windows.GUID]bool),
	}
	m.sessions[s.id] = s
	return s.id, nil
}

func (m *mockWfpBackend) CloseSession(h wfpHandle) error {
	s, ok := m.sessions[h]
	if !ok || !s.open {
		return nil
	}
	s.open = false
	s.inTx = false
	s.staged = nil
	// Simulate Windows BFE automatic cleanup of dynamic session objects!
	if s.dynamic {
		for fid := range s.ownedFilter {
			delete(m.committed.filters, fid)
		}
		for sk := range s.ownedSub {
			delete(m.committed.sublayers, sk)
		}
		for pk := range s.ownedProv {
			delete(m.committed.providers, pk)
		}
	}
	return nil
}

func (m *mockWfpBackend) getSession(h wfpHandle) (*mockWfpSession, error) {
	s, ok := m.sessions[h]
	if !ok || !s.open {
		return nil, errors.New("invalid or closed WFP session handle")
	}
	return s, nil
}

func (m *mockWfpBackend) BeginTx(h wfpHandle) error {
	s, err := m.getSession(h)
	if err != nil {
		return err
	}
	if m.failBeginTxOnce {
		m.failBeginTxOnce = false
		return errors.New("simulated stale BFE session handle")
	}
	if s.inTx {
		return errors.New("nested transaction not supported")
	}
	m.txBeginCount++
	s.inTx = true
	s.staged = cloneMockWfpState(m.committed)
	return nil
}

func (m *mockWfpBackend) CommitTx(h wfpHandle) error {
	s, err := m.getSession(h)
	if err != nil {
		return err
	}
	if !s.inTx || s.staged == nil {
		return errors.New("no active transaction")
	}
	m.txCommitCount++
	m.committed = s.staged
	s.staged = nil
	s.inTx = false
	return nil
}

func (m *mockWfpBackend) AbortTx(h wfpHandle) error {
	s, err := m.getSession(h)
	if err != nil {
		return err
	}
	if !s.inTx {
		return nil
	}
	m.txAbortCount++
	s.staged = nil
	s.inTx = false
	return nil
}

func (m *mockWfpBackend) activeState(s *mockWfpSession) *mockWfpState {
	if s.inTx && s.staged != nil {
		return s.staged
	}
	return m.committed
}

func (m *mockWfpBackend) AddProvider(h wfpHandle, key windows.GUID, name, desc string) error {
	s, err := m.getSession(h)
	if err != nil {
		return err
	}
	m.activeState(s).providers[key] = name
	if s.dynamic {
		s.ownedProv[key] = true
	}
	return nil
}

func (m *mockWfpBackend) DeleteProvider(h wfpHandle, key windows.GUID) error {
	s, err := m.getSession(h)
	if err != nil {
		return err
	}
	delete(m.activeState(s).providers, key)
	delete(s.ownedProv, key)
	return nil
}

func (m *mockWfpBackend) AddSubLayer(h wfpHandle, key, providerKey windows.GUID, name, desc string, weight uint16) error {
	s, err := m.getSession(h)
	if err != nil {
		return err
	}
	m.activeState(s).sublayers[key] = weight
	if s.dynamic {
		s.ownedSub[key] = true
	}
	return nil
}

func (m *mockWfpBackend) DeleteSubLayer(h wfpHandle, key windows.GUID) error {
	s, err := m.getSession(h)
	if err != nil {
		return err
	}
	delete(m.activeState(s).sublayers, key)
	delete(s.ownedSub, key)
	return nil
}

func (m *mockWfpBackend) AddFilter(h wfpHandle, spec wfpFilterSpec) (uint64, error) {
	s, err := m.getSession(h)
	if err != nil {
		return 0, err
	}
	m.addFilterCalls++
	if m.failAddFilterAt > 0 && m.addFilterCalls == m.failAddFilterAt {
		return 0, errors.New("simulated FwpmFilterAdd0 failure")
	}
	m.nextFilterID++
	id := m.nextFilterID
	m.activeState(s).filters[id] = spec
	if s.dynamic {
		s.ownedFilter[id] = true
	}
	return id, nil
}

func (m *mockWfpBackend) DeleteFilterByID(h wfpHandle, id uint64) error {
	s, err := m.getSession(h)
	if err != nil {
		return err
	}
	delete(m.activeState(s).filters, id)
	delete(s.ownedFilter, id)
	return nil
}

func (m *mockWfpBackend) ListProviderFilterIDs(h wfpHandle, providerKey windows.GUID, layers []windows.GUID, includeInactive bool) ([]uint64, error) {
	s, err := m.getSession(h)
	if err != nil {
		return nil, err
	}
	layerSet := make(map[windows.GUID]bool, len(layers))
	for _, l := range layers {
		layerSet[l] = true
	}
	var ids []uint64
	for id, spec := range m.activeState(s).filters {
		if (includeInactive || id != m.disabledFilterID) && spec.Provider == providerKey && layerSet[spec.Layer] {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

func (m *mockWfpBackend) ResolveInterfaceLuid(alias string) (uint64, error) {
	for k, v := range m.interfaceLuids {
		if strings.EqualFold(k, alias) {
			return v, nil
		}
	}
	return 0, windows.ERROR_FILE_NOT_FOUND
}

// ---- Tests ----

func TestWfpWin32StructLayoutsAMD64(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("amd64 layout assertions apply to 64-bit Windows")
	}

	assertSize := func(name string, got, want uintptr) {
		t.Helper()
		if got != want {
			t.Errorf("sizeof(%s) = %d, want %d", name, got, want)
		}
	}
	assertOffset := func(name string, got, want uintptr) {
		t.Helper()
		if got != want {
			t.Errorf("offsetof(%s) = %d, want %d", name, got, want)
		}
	}

	assertSize("fwpByteBlob", unsafe.Sizeof(fwpByteBlob{}), 16)
	assertSize("fwpmDisplayData0", unsafe.Sizeof(fwpmDisplayData0{}), 16)
	assertSize("fwpValue0", unsafe.Sizeof(fwpValue0{}), 16)
	assertSize("fwpConditionValue0", unsafe.Sizeof(fwpConditionValue0{}), 16)
	assertSize("fwpV4AddrAndMask", unsafe.Sizeof(fwpV4AddrAndMask{}), 8)
	assertSize("fwpV6AddrAndMask", unsafe.Sizeof(fwpV6AddrAndMask{}), 17)
	assertSize("fwpmFilterCondition0", unsafe.Sizeof(fwpmFilterCondition0{}), 40)
	assertSize("fwpmAction0", unsafe.Sizeof(fwpmAction0{}), 20)
	assertSize("fwpmSession0", unsafe.Sizeof(fwpmSession0{}), 72)
	assertSize("fwpmProvider0", unsafe.Sizeof(fwpmProvider0{}), 64)
	assertSize("fwpmSubLayer0", unsafe.Sizeof(fwpmSubLayer0{}), 72)
	assertSize("fwpmFilter0", unsafe.Sizeof(fwpmFilter0{}), 200)
	assertSize("fwpmFilterEnumTemplate0", unsafe.Sizeof(fwpmFilterEnumTemplate0{}), 72)

	var f fwpmFilter0
	assertOffset("fwpmFilter0.Flags", unsafe.Offsetof(f.Flags), 32)
	assertOffset("fwpmFilter0.ProviderKey", unsafe.Offsetof(f.ProviderKey), 40)
	assertOffset("fwpmFilter0.LayerKey", unsafe.Offsetof(f.LayerKey), 64)
	assertOffset("fwpmFilter0.SubLayerKey", unsafe.Offsetof(f.SubLayerKey), 80)
	assertOffset("fwpmFilter0.Weight", unsafe.Offsetof(f.Weight), 96)
	assertOffset("fwpmFilter0.NumFilterConditions", unsafe.Offsetof(f.NumFilterConditions), 112)
	assertOffset("fwpmFilter0.FilterCondition", unsafe.Offsetof(f.FilterCondition), 120)
	assertOffset("fwpmFilter0.Action", unsafe.Offsetof(f.Action), 128)
	assertOffset("fwpmFilter0.ProviderContextKey", unsafe.Offsetof(f.ProviderContextKey), 152)
	assertOffset("fwpmFilter0.Reserved", unsafe.Offsetof(f.Reserved), 168)
	assertOffset("fwpmFilter0.FilterId", unsafe.Offsetof(f.FilterId), 176)
	assertOffset("fwpmFilter0.EffectiveWeight", unsafe.Offsetof(f.EffectiveWeight), 184)

	var c fwpmFilterCondition0
	assertOffset("fwpmFilterCondition0.MatchType", unsafe.Offsetof(c.MatchType), 16)
	assertOffset("fwpmFilterCondition0.ConditionValue", unsafe.Offsetof(c.ConditionValue), 24)

	var sl fwpmSubLayer0
	assertOffset("fwpmSubLayer0.ProviderKey", unsafe.Offsetof(sl.ProviderKey), 40)
	assertOffset("fwpmSubLayer0.Weight", unsafe.Offsetof(sl.Weight), 64)

	var et fwpmFilterEnumTemplate0
	assertOffset("fwpmFilterEnumTemplate0.LayerKey", unsafe.Offsetof(et.LayerKey), 8)
	assertOffset("fwpmFilterEnumTemplate0.EnumType", unsafe.Offsetof(et.EnumType), 24)
	assertOffset("fwpmFilterEnumTemplate0.ActionMask", unsafe.Offsetof(et.ActionMask), 56)
	assertOffset("fwpmFilterEnumTemplate0.CalloutKey", unsafe.Offsetof(et.CalloutKey), 64)
}

func TestWfpLiveGetAppIdFromFileNameAndCidrConversion(t *testing.T) {
	// Live Win32 fwpuclnt.dll FwpmGetAppIdFromFileName0 works without admin rights!
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	blob, err := getAppIDFromFileName(exe)
	if err != nil {
		t.Fatalf("FwpmGetAppIdFromFileName0(%q) failed: %v", exe, err)
	}
	defer wfpFreeMemory(unsafe.Pointer(&blob))
	if blob.Size < 16 || blob.Data == nil {
		t.Fatalf("unexpected AppID blob: size=%d data=%v", blob.Size, blob.Data)
	}
	u16 := unsafe.Slice((*uint16)(unsafe.Pointer(blob.Data)), blob.Size/2)
	ntPath := strings.ToLower(windows.UTF16ToString(u16))
	if !strings.HasPrefix(ntPath, `\device\`) {
		t.Fatalf("expected NT device path starting with \\device\\, got %q", ntPath)
	}

	// Verify IPv4 host-order addr/mask conversion.
	v4Loop, err := cidrToV4AddrMask("127.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	if v4Loop.Addr != 0x7f000000 || v4Loop.Mask != 0xff000000 {
		t.Fatalf("127.0.0.0/8 got addr=0x%08x mask=0x%08x", v4Loop.Addr, v4Loop.Mask)
	}
	v4Lan, err := cidrToV4AddrMask("192.168.42.99/16")
	if err != nil {
		t.Fatal(err)
	}
	if v4Lan.Addr != 0xc0a80000 || v4Lan.Mask != 0xffff0000 {
		t.Fatalf("192.168.42.99/16 got addr=0x%08x mask=0x%08x", v4Lan.Addr, v4Lan.Mask)
	}

	// Verify IPv6 prefix conversion.
	v6Loop, err := cidrToV6AddrMask("::1/128")
	if err != nil {
		t.Fatal(err)
	}
	if v6Loop.PrefixLength != 128 || v6Loop.Addr[15] != 1 {
		t.Fatalf("::1/128 unexpected result: %+v", v6Loop)
	}
}

func TestWfpFilterSpecGenerationAndPriorities(t *testing.T) {
	planNoLan := resolvedKillSwitchPlan{
		AllowLan:      false,
		TunInterfaces: []string{"tros-tun"},
		TunLuids:      []uint64{0x0035000000010000},
		AllowedApps:   []string{`C:\ProgramData\tros\cores\sing-box.exe`, `C:\ProgramData\tros\service\tros-service.exe`},
		Endpoints: []ksEndpoint{
			{IP: net.ParseIP("198.51.100.10").To4(), Port: 51820},
			{IP: net.ParseIP("2001:db8::42"), Port: 443},
		},
	}

	specs := buildWfpFilterSpecs(planNoLan)

	var (
		hasBlockV4, hasBlockV6       bool
		hasLoopFlagV4, hasLoopFlagV6 bool
		hasLoopV4, hasLoopV6         bool
		hasDhcpV4, hasDhcpV6         bool
		hasTunV4, hasTunV6           bool
		hasAppV4, hasAppV6           bool
		hasEpV4, hasEpV6             bool
		lanRuleCount                 int
	)

	for _, s := range specs {
		if s.Provider != trosWfpProviderKey || s.SubLayer != trosWfpSubLayerKey {
			t.Fatalf("filter %q has wrong provider/sublayer GUID", s.Name)
		}
		if s.Action == fwpActionBlock {
			if s.Weight != wfpWeightBlockAll {
				t.Fatalf("block filter %q weight=%d, want %d", s.Name, s.Weight, wfpWeightBlockAll)
			}
			if (s.Flags & fwpmFilterFlagClearActionRight) == 0 {
				t.Fatalf("block filter %q must set FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT", s.Name)
			}
			if len(s.Conditions) != 0 {
				t.Fatalf("catch-all block filter %q must have 0 conditions", s.Name)
			}
			if s.Layer == fwpmLayerAleAuthConnectV4 {
				hasBlockV4 = true
			} else if s.Layer == fwpmLayerAleAuthConnectV6 {
				hasBlockV6 = true
			}
			continue
		}

		// Every PERMIT rule must have strictly higher weight than catch-all BLOCK!
		if s.Weight <= wfpWeightBlockAll {
			t.Fatalf("permit filter %q weight=%d must exceed block weight %d", s.Name, s.Weight, wfpWeightBlockAll)
		}
		if strings.Contains(s.Name, "permit-lan-") {
			lanRuleCount++
		}
		switch s.Name {
		case "tros-ks-permit-loopback-flag-v4":
			hasLoopFlagV4 = true
		case "tros-ks-permit-loopback-flag-v6":
			hasLoopFlagV6 = true
		case "tros-ks-permit-loopback-v4":
			hasLoopV4 = true
		case "tros-ks-permit-loopback-v6":
			hasLoopV6 = true
		case "tros-ks-permit-dhcp-v4":
			hasDhcpV4 = true
		case "tros-ks-permit-dhcp-v6":
			hasDhcpV6 = true
		case "tros-ks-permit-tun-v4-0":
			hasTunV4 = true
			if len(s.Conditions) != 1 || s.Conditions[0].Kind != wfpCondLocalInterfaceLuid || s.Conditions[0].Luid != 0x0035000000010000 {
				t.Fatalf("unexpected TUN v4 LUID condition: %+v", s.Conditions)
			}
		case "tros-ks-permit-tun-v6-0":
			hasTunV6 = true
		case "tros-ks-permit-app-v4-0":
			hasAppV4 = true
		case "tros-ks-permit-app-v6-0":
			hasAppV6 = true
		case "tros-ks-permit-endpoint-v4-0":
			hasEpV4 = true
			if len(s.Conditions) != 3 || s.Conditions[2].Proto != ipProtoUDP || s.Conditions[1].Port != 51820 {
				t.Fatalf("unexpected IPv4 endpoint conditions: %+v", s.Conditions)
			}
		case "tros-ks-permit-endpoint-v6-1":
			hasEpV6 = true
			if len(s.Conditions) != 3 || s.Conditions[2].Proto != ipProtoUDP || s.Conditions[1].Port != 443 {
				t.Fatalf("unexpected IPv6 endpoint conditions: %+v", s.Conditions)
			}
		}
	}

	if !hasBlockV4 || !hasBlockV6 || !hasLoopFlagV4 || !hasLoopFlagV6 || !hasLoopV4 || !hasLoopV6 ||
		!hasDhcpV4 || !hasDhcpV6 || !hasTunV4 || !hasTunV6 || !hasAppV4 || !hasAppV6 || !hasEpV4 || !hasEpV6 {
		t.Fatalf("missing expected WFP rules: block=(%v,%v) loop=(%v,%v,%v,%v) dhcp=(%v,%v) tun=(%v,%v) app=(%v,%v) ep=(%v,%v)",
			hasBlockV4, hasBlockV6, hasLoopFlagV4, hasLoopFlagV6, hasLoopV4, hasLoopV6,
			hasDhcpV4, hasDhcpV6, hasTunV4, hasTunV6, hasAppV4, hasAppV6, hasEpV4, hasEpV6)
	}
	if lanRuleCount != 0 {
		t.Fatalf("expected 0 LAN rules when AllowLan=false, got %d", lanRuleCount)
	}

	// Now with AllowLan=true -> all IPv4 + IPv6 LAN subnets must be emitted.
	planWithLan := planNoLan
	planWithLan.AllowLan = true
	specsLan := buildWfpFilterSpecs(planWithLan)
	for _, s := range specsLan {
		if strings.Contains(s.Name, "permit-lan-") {
			lanRuleCount++
		}
	}
	wantLan := len(lanSubnetsV4) + len(lanSubnetsV6)
	if lanRuleCount != wantLan {
		t.Fatalf("expected %d LAN rules when AllowLan=true, got %d", wantLan, lanRuleCount)
	}
}

func TestWfpKillSwitchIdempotentEnableRefreshDisableAndDynamicSession(t *testing.T) {
	mock := newMockWfpBackend()
	mock.interfaceLuids["tros-tun"] = 0x1122334455667788

	ks := &KillSwitch{
		backend:         mock,
		serviceExeFn:    func() string { return `C:\ProgramData\tros\service\tros-service.exe` },
		legacyStatePath: filepath.Join(t.TempDir(), "nonexistent.active"),
	}

	// 1. Initial Enable -> opens dynamic session & commits atomically.
	if err := ks.Enable(KillSwitchConfig{
		AllowLan:        false,
		TunInterface:    "tros-tun",
		ServerEndpoints: []string{"198.51.100.7:443"},
	}, nil); err != nil {
		t.Fatalf("initial Enable failed: %v", err)
	}
	if !ks.IsEnabled() {
		t.Fatalf("expected KillSwitch enabled")
	}
	if mock.dynamicOpens != 1 {
		t.Fatalf("expected 1 dynamic WFP session open, got %d", mock.dynamicOpens)
	}
	if mock.committed.sublayers[trosWfpSubLayerKey] != trosWfpSubLayerWeight {
		t.Fatalf("expected sublayer weight 0x%x, got 0x%x", trosWfpSubLayerWeight, mock.committed.sublayers[trosWfpSubLayerKey])
	}
	initialFilterCount := len(mock.committed.filters)
	if initialFilterCount == 0 || ks.Status().FilterCount != initialFilterCount {
		t.Fatalf("filter count mismatch: committed=%d status=%d", initialFilterCount, ks.Status().FilterCount)
	}

	// 2. Idempotent live refresh (AllowLan false -> true) MUST reuse the SAME dynamic session!
	if err := ks.Enable(KillSwitchConfig{
		AllowLan:        true,
		TunInterface:    "tros-tun",
		ServerEndpoints: []string{"198.51.100.7:443"},
	}, nil); err != nil {
		t.Fatalf("refresh Enable failed: %v", err)
	}
	if mock.dynamicOpens != 1 {
		t.Fatalf("live refresh should reuse dynamic session without opening a second one (opens=%d)", mock.dynamicOpens)
	}
	wantAfterLan := initialFilterCount + len(lanSubnetsV4) + len(lanSubnetsV6)
	if got := len(mock.committed.filters); got != wantAfterLan {
		t.Fatalf("after AllowLan=true refresh, committed filters = %d, want %d (no duplicates!)", got, wantAfterLan)
	}

	// 3. Disable -> removes every filter, sublayer & provider, closes dynamic session.
	ks.Disable(nil)
	if ks.IsEnabled() {
		t.Fatalf("expected KillSwitch disabled after Disable()")
	}
	if len(mock.committed.filters) != 0 || len(mock.committed.sublayers) != 0 || len(mock.committed.providers) != 0 {
		t.Fatalf("WFP objects leaked after Disable(): filters=%d sublayers=%d providers=%d",
			len(mock.committed.filters), len(mock.committed.sublayers), len(mock.committed.providers))
	}

	// 4. Second Disable() is a clean idempotent no-op.
	ks.Disable(nil)
	if ks.IsEnabled() || len(mock.committed.filters) != 0 {
		t.Fatalf("second Disable() corrupted state")
	}
}

func TestWfpKillSwitchTransactionalRollbackAndFailClosed(t *testing.T) {
	t.Run("initial enable rolls back completely on AddFilter error", func(t *testing.T) {
		mock := newMockWfpBackend()
		mock.failAddFilterAt = 4

		ks := &KillSwitch{
			backend:         mock,
			serviceExeFn:    func() string { return `C:\ProgramData\tros\service\tros-service.exe` },
			legacyStatePath: filepath.Join(t.TempDir(), "none.active"),
		}

		err := ks.Enable(KillSwitchConfig{AllowLan: true}, nil)
		if err == nil {
			t.Fatalf("expected error from simulated AddFilter failure")
		}
		if ks.IsEnabled() {
			t.Fatalf("KillSwitch must remain disabled after aborted initial tx")
		}
		if mock.txAbortCount != 1 {
			t.Fatalf("expected 1 AbortTx call, got %d", mock.txAbortCount)
		}
		if len(mock.committed.filters) != 0 || len(mock.committed.sublayers) != 0 || len(mock.committed.providers) != 0 {
			t.Fatalf("aborted tx left partial WFP objects behind: filters=%d", len(mock.committed.filters))
		}
	})

	t.Run("live refresh rollback keeps existing Kill Switch active (fail-closed)", func(t *testing.T) {
		mock := newMockWfpBackend()
		ks := &KillSwitch{
			backend:         mock,
			serviceExeFn:    func() string { return `C:\ProgramData\tros\service\tros-service.exe` },
			legacyStatePath: filepath.Join(t.TempDir(), "none.active"),
		}

		if err := ks.Enable(KillSwitchConfig{AllowLan: false}, nil); err != nil {
			t.Fatalf("initial enable failed: %v", err)
		}
		origCount := len(mock.committed.filters)

		// Fail midway through the refresh transaction.
		mock.failAddFilterAt = mock.addFilterCalls + 3
		if err := ks.Enable(KillSwitchConfig{AllowLan: true}, nil); err == nil {
			t.Fatalf("expected refresh error")
		}
		if !ks.IsEnabled() {
			t.Fatalf("existing active Kill Switch must remain enabled after aborted refresh!")
		}
		if len(mock.committed.filters) != origCount {
			t.Fatalf("original active filters altered after rollback: got %d, want %d", len(mock.committed.filters), origCount)
		}
	})

	t.Run("stale session handle transparently recovers with fresh dynamic session", func(t *testing.T) {
		mock := newMockWfpBackend()
		ks := &KillSwitch{
			backend:         mock,
			serviceExeFn:    func() string { return `C:\ProgramData\tros\service\tros-service.exe` },
			legacyStatePath: filepath.Join(t.TempDir(), "none.active"),
		}

		if err := ks.Enable(KillSwitchConfig{AllowLan: false}, nil); err != nil {
			t.Fatalf("initial enable failed: %v", err)
		}
		mock.failBeginTxOnce = true
		if err := ks.Enable(KillSwitchConfig{AllowLan: true}, nil); err == nil || !ks.verified("") || mock.dynamicOpens != 1 {
			t.Fatal("transaction contention closed a live session")
		}
		if err := mock.CloseSession(ks.session); err != nil {
			t.Fatal(err)
		}
		if err := ks.Enable(KillSwitchConfig{AllowLan: true}, nil); err != nil {
			t.Fatalf("expected transparent recovery on stale session, got: %v", err)
		}
		if !ks.IsEnabled() || mock.dynamicOpens != 2 {
			t.Fatalf("expected recovery via 2nd dynamic session (enabled=%v, dynamicOpens=%d)", ks.IsEnabled(), mock.dynamicOpens)
		}
	})
}

func TestWfpKillSwitchRecoverIfDirtyOrphanSweepAndLegacyMigration(t *testing.T) {
	mock := newMockWfpBackend()
	// Plant orphan persistent/boot-time WFP filters belonging to trosWfpProviderKey
	// AND an unrelated third-party provider filter that MUST NOT be touched!
	otherProvider := windows.GUID{Data1: 0xdeadbeef}
	mock.committed.providers[trosWfpProviderKey] = wfpProviderName
	mock.committed.providers[otherProvider] = "Other Firewall"
	mock.committed.sublayers[trosWfpSubLayerKey] = trosWfpSubLayerWeight
	mock.committed.filters[101] = wfpFilterSpec{Name: "orphan-v4", Provider: trosWfpProviderKey, Layer: fwpmLayerAleAuthConnectV4}
	mock.committed.filters[102] = wfpFilterSpec{Name: "orphan-v6", Provider: trosWfpProviderKey, Layer: fwpmLayerAleAuthConnectV6}
	mock.committed.filters[999] = wfpFilterSpec{Name: "third-party", Provider: otherProvider, Layer: fwpmLayerAleAuthConnectV4}

	tmp := t.TempDir()
	legacyMarker := filepath.Join(tmp, "killswitch.active")
	if err := os.WriteFile(legacyMarker, []byte("active\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	legacyRuns := 0
	var logs []string
	ks := &KillSwitch{
		backend:         mock,
		legacyStatePath: legacyMarker,
		legacyCleanupFn: func() { legacyRuns++ },
	}

	ks.RecoverIfDirty(func(msg string) { logs = append(logs, msg) })

	if _, exists := mock.committed.filters[101]; exists {
		t.Fatalf("orphan tros IPv4 filter 101 was not deleted")
	}
	if _, exists := mock.committed.filters[102]; exists {
		t.Fatalf("orphan tros IPv6 filter 102 was not deleted")
	}
	if _, exists := mock.committed.filters[999]; !exists {
		t.Fatalf("unrelated third-party WFP filter 999 was accidentally deleted!")
	}
	if _, exists := mock.committed.sublayers[trosWfpSubLayerKey]; exists {
		t.Fatalf("orphan tros sublayer was not deleted")
	}
	if _, exists := mock.committed.providers[trosWfpProviderKey]; exists {
		t.Fatalf("orphan tros provider was not deleted")
	}
	if legacyRuns != 1 {
		t.Fatalf("expected legacy v1.4.0 netsh cleanup to run once, got %d", legacyRuns)
	}
	if _, err := os.Stat(legacyMarker); !os.IsNotExist(err) {
		t.Fatalf("legacy killswitch.active marker was not removed")
	}

	// Subsequent RecoverIfDirty() must NOT trigger legacy netsh cleanup again.
	ks.RecoverIfDirty(nil)
	if legacyRuns != 1 {
		t.Fatalf("legacy netsh cleanup must not run on subsequent startups (runs=%d)", legacyRuns)
	}
}

func TestWfpKillSwitchSanitizationAndHttpEndpoints(t *testing.T) {
	// 1. Server endpoint sanitization + bootstrap DNS domain resolution.
	dnsResolved := false
	eps := sanitizeServerEndpoints(
		[]string{
			"127.0.0.1:443",           // loopback -> rejected
			"0.0.0.0:80",              // unspecified -> rejected
			"198.51.100.5:99999",      // invalid port -> rejected
			"evil.example;calc.exe:1", // invalid hostname -> rejected
			"198.51.100.5:51820",      // valid IPv4:port
			"198.51.100.5:51820",      // duplicate
			"[2001:db8::9]:443",       // valid IPv6:port
			"hub.example.com:8443",    // domain -> resolved via bootstrapDns
		},
		[]string{"77.88.8.8"},
		func(ctx context.Context, host string, dnsServers []string) ([]net.IP, error) {
			dnsResolved = true
			if host == "hub.example.com" {
				return []net.IP{net.ParseIP("203.0.113.77")}, nil
			}
			return nil, errors.New("nxdomain")
		},
	)
	if !dnsResolved {
		t.Fatalf("expected domain endpoint to be resolved via bootstrap DNS hook")
	}
	if len(eps) != 3 {
		t.Fatalf("expected 3 sanitized endpoints, got %d: %+v", len(eps), eps)
	}

	// 2. AmneziaWG .conf Endpoint extraction.
	tmp := t.TempDir()
	awgConf := filepath.Join(tmp, "tros_awg.conf")
	if err := os.WriteFile(awgConf, []byte("[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\nEndpoint = 198.51.100.55:51820\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	extracted := extractAwgEndpointsFromConf(awgConf)
	if len(extracted) != 1 || extracted[0] != "198.51.100.55:51820" {
		t.Fatalf("extractAwgEndpointsFromConf got %+v", extracted)
	}

	// 3. HTTP endpoints: /killswitch, /killswitch/enable, /killswitch/disable, /killswitch/status.
	mock := newMockWfpBackend()
	mock.interfaceLuids["tros_awg"] = 0xAABBCCDDEEFF0011
	ks := &KillSwitch{
		backend:         mock,
		serviceExeFn:    func() string { return `C:\ProgramData\tros\service\tros-service.exe` },
		legacyStatePath: filepath.Join(tmp, "none.active"),
	}
	m := NewCoreManager(ks)
	handler := buildMux(m, ks, nil, "tok-150")

	// Unauthenticated /killswitch/status -> 401
	rec401 := httptest.NewRecorder()
	handler.ServeHTTP(rec401, httptest.NewRequest(http.MethodGet, "/killswitch/status", nil))
	if rec401.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /killswitch/status, got %d", rec401.Code)
	}

	// POST /killswitch/enable with untrusted AppData path (must be stripped!) + valid endpoint.
	body := `{"allowLan":false,"tunInterface":"tros_awg","corePaths":["C:\\Users\\Alice\\AppData\\Roaming\\evil.exe"],"serverEndpoints":["198.51.100.55:51820"],"bootstrapDns":["77.88.8.8"]}`
	reqEn := httptest.NewRequest(http.MethodPost, "/killswitch/enable", strings.NewReader(body))
	reqEn.Header.Set("X-Tros-Token", "tok-150")
	recEn := httptest.NewRecorder()
	handler.ServeHTTP(recEn, reqEn)
	if recEn.Code != http.StatusOK {
		t.Fatalf("POST /killswitch/enable got %d: %s", recEn.Code, recEn.Body.String())
	}
	var mgrSt ManagerStatus
	if err := json.Unmarshal(recEn.Body.Bytes(), &mgrSt); err != nil {
		t.Fatal(err)
	}
	if !mgrSt.KillSwitch || mgrSt.KillSwitchBackend != "wfp" || mgrSt.KillSwitchFilters == 0 || mgrSt.Version != ServiceVersion {
		t.Fatalf("unexpected ManagerStatus after enable: %+v", mgrSt)
	}

	// GET /killswitch/status verifies untrusted AppData binary was NOT whitelisted.
	reqSt := httptest.NewRequest(http.MethodGet, "/killswitch/status", nil)
	reqSt.Header.Set("X-Tros-Token", "tok-150")
	recSt := httptest.NewRecorder()
	handler.ServeHTTP(recSt, reqSt)
	if recSt.Code != http.StatusOK {
		t.Fatalf("GET /killswitch/status got %d", recSt.Code)
	}
	var ksSt KillSwitchStatus
	if err := json.Unmarshal(recSt.Body.Bytes(), &ksSt); err != nil {
		t.Fatal(err)
	}
	if !ksSt.Enabled || ksSt.Backend != "wfp" || len(ksSt.TunLuids) != 0 || len(ksSt.ServerEndpoints) != 0 {
		t.Fatalf("unexpected KillSwitchStatus: %+v", ksSt)
	}
	for _, app := range ksSt.AllowedCores {
		if strings.Contains(strings.ToLower(app), "appdata") {
			t.Fatalf("untrusted AppData binary leaked into WFP AllowedCores: %q", app)
		}
	}

	// POST /killswitch/disable -> removes everything.
	reqDis := httptest.NewRequest(http.MethodPost, "/killswitch/disable", nil)
	reqDis.Header.Set("X-Tros-Token", "tok-150")
	recDis := httptest.NewRecorder()
	handler.ServeHTTP(recDis, reqDis)
	if recDis.Code != http.StatusOK {
		t.Fatalf("POST /killswitch/disable got %d", recDis.Code)
	}
	if ks.IsEnabled() || len(mock.committed.filters) != 0 {
		t.Fatalf("KillSwitch must be disabled with 0 filters after /killswitch/disable")
	}
}
