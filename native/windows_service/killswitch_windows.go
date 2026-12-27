//go:build windows

package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	wfpProviderName        = "tros Kill Switch Provider"
	wfpProviderDescription = "Native Windows Filtering Platform (WFP) leak protection managed by TrosVpnService."
	wfpSubLayerName        = "tros Kill Switch Sublayer"
	wfpSubLayerDescription = "High-priority outbound block-and-permit sublayer for tros Kill Switch."

	// WFP filter weight bands inside trosWfpSubLayerKey (FWP_UINT8: 0..15, higher wins).
	wfpWeightLoopback uint8 = 15
	wfpWeightDHCP     uint8 = 14
	wfpWeightTunIface uint8 = 13
	wfpWeightAppID    uint8 = 12
	wfpWeightEndpoint uint8 = 11
	wfpWeightLAN      uint8 = 9
	wfpWeightBlockAll uint8 = 1

	maxKillSwitchCorePaths = 16
	maxKillSwitchEndpoints = 64
	maxKillSwitchDnsIPs    = 8
	endpointResolveTimeout = 2 * time.Second
)

var (
	lanSubnetsV4 = []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"169.254.0.0/16",
		"224.0.0.0/4",
		"255.255.255.255/32",
	}
	lanSubnetsV6 = []string{
		"fe80::/10",
		"fc00::/7",
		"ff02::/16",
	}
	defaultBootstrapDnsServers = []string{
		"77.88.8.8",
		"1.1.1.1",
	}
	// Legacy v1.4.0 Windows Defender Firewall rule names — cleaned ONLY during
	// one-time crash recovery when an old v1.4.0 `killswitch.active` marker exists.
	legacyKsRuleNames = []string{
		"tros-ks-allow-loopback-v4",
		"tros-ks-allow-loopback-v6",
		"tros-ks-allow-lan",
		"tros-ks-allow-tun",
		"tros-ks-allow-service",
	}
)

// KillSwitchConfig captures all parameters used to construct the native WFP
// Kill Switch policy. New fields are optional for backward compatibility.
type KillSwitchConfig struct {
	StrictServer *ksEndpoint // only the native Xray process may dial this IPv4 TCP endpoint
	AllowLan     bool
	CorePaths    []string

	TunInterface string

	ServerEndpoints []string
	BootstrapDns    []string
}

// KillSwitchStatus is returned by GET /killswitch/status and surfaced in ManagerStatus.
type KillSwitchStatus struct {
	Enabled         bool     `json:"enabled"`
	Backend         string   `json:"backend"`
	FilterCount     int      `json:"filterCount"`
	AllowLan        bool     `json:"allowLan"`
	TunInterfaces   []string `json:"tunInterfaces,omitempty"`
	TunLuids        []uint64 `json:"tunLuids,omitempty"`
	AllowedCores    []string `json:"allowedCores,omitempty"`
	ServerEndpoints []string `json:"serverEndpoints,omitempty"`
}

type ksEndpoint struct {
	IP   net.IP
	Port uint16 // 0 means any port to that exact IP
}

func (e ksEndpoint) String() string {
	if e.Port > 0 {
		return net.JoinHostPort(e.IP.String(), strconv.Itoa(int(e.Port)))
	}
	return e.IP.String()
}

type resolvedKillSwitchPlan struct {
	AllowLan      bool
	TunInterfaces []string
	TunLuids      []uint64
	AllowedApps   []string // validated launch paths, never discovery results
	ServicePath   string
	StrictServer  *ksEndpoint
	Endpoints     []ksEndpoint
}

// KillSwitch manages native Windows Filtering Platform (WFP) rules inside a
// dedicated high-weight sublayer using a dynamic WFP session (FWPM_SESSION_FLAG_DYNAMIC).
//
// Crash / reboot safety:
//   - All runtime filters, sublayer, and provider are bound to the dynamic session,
//     so Windows BFE automatically deletes them if tros-service crashes, is killed,
//     or the machine loses power/reboots.
//   - RecoverIfDirty() unconditionally sweeps any orphan/boot-time/persistent WFP
//     filters under trosWfpProviderKey on startup, plus performs one-time recovery
//     of legacy v1.4.0 netsh markers without ever mutating Windows Defender Firewall
//     during normal v1.5.0 operation.
type KillSwitch struct {
	mu        sync.Mutex
	backend   wfpBackend
	enabled   bool
	session   wfpHandle
	filterIDs []uint64

	status KillSwitchStatus

	// Optional test hooks (nil in production).
	serviceExeFn    func() string
	resolveHostFn   func(ctx context.Context, host string, dnsServers []string) ([]net.IP, error)
	legacyStatePath string
	legacyCleanupFn func()
}

func (k *KillSwitch) effectiveBackend() wfpBackend {
	if k.backend != nil {
		return k.backend
	}
	return win32WfpBackend{}
}

func legacyKillSwitchStateFile() string {
	return filepath.Join(defaultTrosRootDir(), "killswitch.active")
}

func (k *KillSwitch) effectiveLegacyStatePath() string {
	if k.legacyStatePath != "" {
		return k.legacyStatePath
	}
	return legacyKillSwitchStateFile()
}

func (k *KillSwitch) IsEnabled() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.enabled
}

func (k *KillSwitch) Status() KillSwitchStatus {
	k.mu.Lock()
	defer k.mu.Unlock()
	st := k.status
	st.Enabled = k.enabled
	st.Backend = "wfp"
	if !k.enabled {
		st.FilterCount = 0
		st.TunInterfaces = nil
		st.TunLuids = nil
		st.AllowedCores = nil
		st.ServerEndpoints = nil
	} else {
		st.FilterCount = len(k.filterIDs)
	}
	return st
}

// RecoverIfDirty runs at service startup to guarantee the user is NEVER left
// without internet after an unclean crash, power loss, reboot, or upgrade from
// legacy v1.4.0 netsh Kill Switch.
func (k *KillSwitch) RecoverIfDirty(logFn func(string)) {
	k.mu.Lock()
	defer k.mu.Unlock()

	backend := k.effectiveBackend()

	// 1. Sweep any orphan/boot-time/persistent WFP objects owned by trosWfpProviderKey.
	if !backend.IsRealWin32() || isProcessElevated() {
		removed, err := k.cleanupOrphanWfpObjectsLocked(backend)
		if err != nil {
			if logFn != nil {
				logFn("Предупреждение при проверке сиротских WFP-фильтров: " + err.Error())
			}
		} else if removed > 0 && logFn != nil {
			logFn(fmt.Sprintf("Обнаружено и удалено %d сиротских WFP-фильтров Kill Switch — сеть восстановлена.", removed))
		}
	}

	// 2. One-time recovery for legacy v1.4.0 netsh marker (if upgrading after crash).
	k.cleanupLegacyNetshIfDirtyLocked(logFn)
}

// Enable atomically installs (or refreshes in-place with zero leak gap) the
// native WFP Kill Switch policy inside a single WFP transaction.
func (k *KillSwitch) Enable(cfg KillSwitchConfig, logFn func(string)) error {
	// Resolve hostnames and validate the approved paths BEFORE acquiring k.mu so
	// brief DNS lookups never block /health or /status.
	plan := k.buildPlan(cfg)
	if cfg.StrictServer != nil && (len(plan.AllowedApps) != 1 || cfg.AllowLan ||
		len(plan.Endpoints) != 0 || cfg.StrictServer.IP.To4() == nil || cfg.StrictServer.Port == 0) {
		return fmt.Errorf("invalid strict WFP scope")
	}
	specs := buildWfpFilterSpecs(plan)

	k.mu.Lock()
	defer k.mu.Unlock()

	backend := k.effectiveBackend()

	// Fast path: live dynamic session already open -> atomic zero-gap swap inside 1 tx!
	if k.session != 0 {
		newIDs, txOpened, err := k.replaceFiltersAtomicLocked(backend, k.session, k.filterIDs, specs)
		if err == nil {
			k.filterIDs = newIDs
			k.enabled = true

			k.status = makeKillSwitchStatus(true, len(newIDs), plan)
			if logFn != nil {
				logFn(formatKillSwitchEnabledLog(len(newIDs), plan, true))
			}
			return nil
		}
		// If BeginTx succeeded, AbortTx already rolled back cleanly and the
		// previous active Kill Switch filters remain 100% enforced (fail-closed!).
		if txOpened {
			return err
		}
		// A busy transaction is not evidence that BFE dropped the session.
		// Never close a live session on a transient BeginTx failure.
		if _, listErr := backend.ListProviderFilterIDs(k.session, trosWfpProviderKey, trosWfpRecoveryLayers, true); listErr == nil {
			return err
		}
		// An invalid handle after a BFE restart needs a new session.
		// Close stale handle and transparently re-open a fresh dynamic session.
		_ = backend.CloseSession(k.session)
		k.session = 0
		k.filterIDs = nil
		k.enabled = false
	}

	// Clean any stale/orphan tros WFP objects from prior unclean sessions first.
	_, _ = k.cleanupOrphanWfpObjectsLocked(backend)

	// Open a dynamic WFP session: Windows kernel BFE automatically tears down
	// all filters, sublayer, and provider if tros-service crashes or exits unexpectedly.
	sess, err := backend.OpenSession(true)
	if err != nil {
		return fmt.Errorf("open WFP dynamic session: %w", err)
	}

	ids, err := k.installSessionAtomicLocked(backend, sess, specs)
	if err != nil {
		_ = backend.CloseSession(sess)
		return err
	}

	k.session = sess
	k.filterIDs = ids
	k.enabled = true

	k.status = makeKillSwitchStatus(true, len(ids), plan)

	// Clean up any legacy v1.4.0 netsh marker if present.
	k.cleanupLegacyNetshIfDirtyLocked(nil)

	if logFn != nil {
		logFn(formatKillSwitchEnabledLog(len(ids), plan, false))
	}
	return nil
}

// Verify the installed IDs against BFE, not just the cached enabled flag.
func (k *KillSwitch) verified(tun string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.enabled || k.session == 0 || len(k.filterIDs) == 0 {
		return false
	}
	backend := k.effectiveBackend()
	if tun != "" {
		id, err := backend.ResolveInterfaceLuid(tun)
		if err != nil || id == 0 || len(k.status.TunLuids) != 1 || k.status.TunLuids[0] != id {
			return false
		}
	}
	ids, err := backend.ListProviderFilterIDs(k.session, trosWfpProviderKey, trosWfpRecoveryLayers, false)
	if err != nil || len(ids) != len(k.filterIDs) {
		return false
	}
	for _, id := range k.filterIDs {
		if !slices.Contains(ids, id) {
			return false
		}
	}
	return true
}

// Disable atomically removes all tros WFP filters, sublayer, and provider,
// closes the dynamic session, and guarantees complete restoration of connectivity.
// Idempotent: safe to call repeatedly or on a fresh KillSwitch instance.
func (k *KillSwitch) Disable(logFn func(string)) {
	k.mu.Lock()
	defer k.mu.Unlock()

	backend := k.effectiveBackend()
	wasEnabled := k.enabled

	if k.session != 0 {
		if err := backend.BeginTx(k.session); err == nil {
			for _, id := range k.filterIDs {
				_ = backend.DeleteFilterByID(k.session, id)
			}
			if extra, listErr := backend.ListProviderFilterIDs(k.session, trosWfpProviderKey, trosWfpRecoveryLayers, true); listErr == nil {
				for _, id := range extra {
					_ = backend.DeleteFilterByID(k.session, id)
				}
			}
			_ = backend.DeleteSubLayer(k.session, trosWfpSubLayerKey)
			_ = backend.DeleteProvider(k.session, trosWfpProviderKey)
			if commitErr := backend.CommitTx(k.session); commitErr != nil {
				_ = backend.AbortTx(k.session)
			}
		}
		// Closing a dynamic session guarantees BFE purges every remaining object.
		_ = backend.CloseSession(k.session)
		k.session = 0
		k.filterIDs = nil
	} else if !backend.IsRealWin32() || isProcessElevated() {
		// Cold disable (e.g., uninstallService or post-crash cleanup): sweep orphans.
		_, _ = k.cleanupOrphanWfpObjectsLocked(backend)
	}

	k.enabled = false
	k.status = KillSwitchStatus{
		Enabled: false,
		Backend: "wfp",
	}

	// Only touch legacy netsh rules if an old v1.4.0 marker is still on disk.
	k.cleanupLegacyNetshIfDirtyLocked(nil)

	if wasEnabled && logFn != nil {
		logFn("Kill Switch отключён (все фильтры Windows Filtering Platform удалены, сеть восстановлена)")
	}
}

// ---- Atomic WFP transaction helpers ----

func (k *KillSwitch) installSessionAtomicLocked(
	backend wfpBackend,
	sess wfpHandle,
	specs []wfpFilterSpec,
) ([]uint64, error) {
	if err := backend.BeginTx(sess); err != nil {
		return nil, fmt.Errorf("WFP begin transaction: %w", err)
	}

	abort := func(cause error) ([]uint64, error) {
		_ = backend.AbortTx(sess)
		return nil, cause
	}

	if err := backend.AddProvider(sess, trosWfpProviderKey, wfpProviderName, wfpProviderDescription); err != nil {
		return abort(fmt.Errorf("WFP add provider: %w", err))
	}
	if err := backend.AddSubLayer(sess, trosWfpSubLayerKey, trosWfpProviderKey, wfpSubLayerName, wfpSubLayerDescription, trosWfpSubLayerWeight); err != nil {
		return abort(fmt.Errorf("WFP add sublayer: %w", err))
	}

	ids := make([]uint64, 0, len(specs))
	for _, spec := range specs {
		id, err := backend.AddFilter(sess, spec)
		if err != nil {
			return abort(fmt.Errorf("WFP add filter %q: %w", spec.Name, err))
		}
		ids = append(ids, id)
	}

	if err := backend.CommitTx(sess); err != nil {
		return abort(fmt.Errorf("WFP commit transaction: %w", err))
	}
	return ids, nil
}

func (k *KillSwitch) replaceFiltersAtomicLocked(
	backend wfpBackend,
	sess wfpHandle,
	oldIDs []uint64,
	specs []wfpFilterSpec,
) ([]uint64, bool, error) {
	if err := backend.BeginTx(sess); err != nil {
		return nil, false, fmt.Errorf("WFP begin refresh transaction: %w", err)
	}

	abort := func(cause error) ([]uint64, bool, error) {
		_ = backend.AbortTx(sess)
		return nil, true, cause
	}

	for _, id := range oldIDs {
		if err := backend.DeleteFilterByID(sess, id); err != nil {
			return abort(fmt.Errorf("WFP delete old filter %d: %w", id, err))
		}
	}

	newIDs := make([]uint64, 0, len(specs))
	for _, spec := range specs {
		id, err := backend.AddFilter(sess, spec)
		if err != nil {
			return abort(fmt.Errorf("WFP add filter %q: %w", spec.Name, err))
		}
		newIDs = append(newIDs, id)
	}

	if err := backend.CommitTx(sess); err != nil {
		return abort(fmt.Errorf("WFP commit refresh transaction: %w", err))
	}
	return newIDs, true, nil
}

func (k *KillSwitch) cleanupOrphanWfpObjectsLocked(backend wfpBackend) (int, error) {
	sess, err := backend.OpenSession(false)
	if err != nil {
		return 0, err
	}
	defer backend.CloseSession(sess)

	ids, listErr := backend.ListProviderFilterIDs(sess, trosWfpProviderKey, trosWfpRecoveryLayers, true)
	if listErr != nil {
		return 0, listErr
	}

	if err := backend.BeginTx(sess); err != nil {
		return 0, err
	}

	removed := 0
	for _, id := range ids {
		if err := backend.DeleteFilterByID(sess, id); err == nil {
			removed++
		}
	}
	_ = backend.DeleteSubLayer(sess, trosWfpSubLayerKey)
	_ = backend.DeleteProvider(sess, trosWfpProviderKey)

	if err := backend.CommitTx(sess); err != nil {
		_ = backend.AbortTx(sess)
		return removed, err
	}
	return removed, nil
}

// ---- Plan resolution & pure WFP filter builder ----

func (k *KillSwitch) buildPlan(cfg KillSwitchConfig) resolvedKillSwitchPlan {
	backend := k.effectiveBackend()

	// Only the interface validated and owned by this launch may be allowed.
	var tunNames []string
	var tunLuids []uint64
	if alias := strings.TrimSpace(cfg.TunInterface); validTunnelNameRe.MatchString(alias) && alias != "" {
		if luid, err := backend.ResolveInterfaceLuid(alias); err == nil && luid != 0 {
			tunNames = []string{alias}
			tunLuids = []uint64{luid}
		}
	}

	// 2. Only the manager supplies the active, already validated launch paths.
	safeCores := sanitizeKillSwitchPaths(cfg.CorePaths)
	if len(safeCores) > maxKillSwitchCorePaths {
		safeCores = safeCores[:maxKillSwitchCorePaths]
	}

	allowedApps := make([]string, 0, len(safeCores)+1)
	seenApp := make(map[string]bool)
	addApp := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		low := strings.ToLower(p)
		if !seenApp[low] {
			seenApp[low] = true
			allowedApps = append(allowedApps, p)
		}
	}
	var svcExe string
	if k.serviceExeFn != nil {
		svcExe = k.serviceExeFn()
	} else if exe, err := os.Executable(); err == nil {
		if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil {
			exe = resolved
		}
		svcExe = filepath.Clean(exe)
	}
	if cfg.StrictServer != nil {
		svcExe = ""
	}
	for _, corePath := range safeCores {
		addApp(corePath)
	}

	// 3. Sanitize bootstrap DNS IPs & resolve/validate remote server endpoints.
	dnsServers := sanitizeBootstrapDnsIPs(cfg.BootstrapDns)
	resolver := k.resolveHostFn
	if resolver == nil {
		resolver = resolveHostViaBootstrapDNS
	}
	endpoints := sanitizeServerEndpoints(cfg.ServerEndpoints, dnsServers, resolver)

	return resolvedKillSwitchPlan{
		StrictServer:  cfg.StrictServer,
		AllowLan:      cfg.AllowLan,
		TunInterfaces: tunNames,
		TunLuids:      tunLuids,
		AllowedApps:   allowedApps,
		ServicePath:   svcExe,
		Endpoints:     endpoints,
	}
}

// buildWfpFilterSpecs compiles a resolved Kill Switch plan into the exact set
// of IPv4 & IPv6 WFP filter rules evaluated inside trosWfpSubLayerKey.
func buildWfpFilterSpecs(plan resolvedKillSwitchPlan) []wfpFilterSpec {
	specs := make([]wfpFilterSpec, 0, 32+len(plan.TunLuids)*2+len(plan.AllowedApps)*2+len(plan.Endpoints))

	addSpec := func(s wfpFilterSpec) {
		s.Provider = trosWfpProviderKey
		s.SubLayer = trosWfpSubLayerKey
		specs = append(specs, s)
	}

	// 1. Weight 15 — Loopback (flag + explicit 127.0.0.0/8 & ::1/128) on V4 & V6.
	addSpec(wfpFilterSpec{
		Name:        "tros-ks-permit-loopback-flag-v4",
		Description: "Permit IPv4 loopback traffic (IPC, local proxy, Clash API)",
		Layer:       fwpmLayerAleAuthConnectV4,
		Weight:      wfpWeightLoopback,
		Action:      fwpActionPermit,
		Flags:       fwpmFilterFlagNone,
		Conditions: []wfpConditionSpec{
			{Kind: wfpCondFlagsAllSet, FlagsMask: fwpConditionFlagIsLoopback},
		},
	})
	addSpec(wfpFilterSpec{
		Name:        "tros-ks-permit-loopback-flag-v6",
		Description: "Permit IPv6 loopback traffic",
		Layer:       fwpmLayerAleAuthConnectV6,
		Weight:      wfpWeightLoopback,
		Action:      fwpActionPermit,
		Flags:       fwpmFilterFlagNone,
		Conditions: []wfpConditionSpec{
			{Kind: wfpCondFlagsAllSet, FlagsMask: fwpConditionFlagIsLoopback},
		},
	})
	if v4Loop, err := cidrToV4AddrMask("127.0.0.0/8"); err == nil {
		addSpec(wfpFilterSpec{
			Name:        "tros-ks-permit-loopback-v4",
			Description: "Permit 127.0.0.0/8 loopback",
			Layer:       fwpmLayerAleAuthConnectV4,
			Weight:      wfpWeightLoopback,
			Action:      fwpActionPermit,
			Flags:       fwpmFilterFlagNone,
			Conditions: []wfpConditionSpec{
				{Kind: wfpCondRemoteV4, V4: v4Loop},
			},
		})
	}
	if v6Loop, err := cidrToV6AddrMask("::1/128"); err == nil {
		addSpec(wfpFilterSpec{
			Name:        "tros-ks-permit-loopback-v6",
			Description: "Permit ::1/128 loopback",
			Layer:       fwpmLayerAleAuthConnectV6,
			Weight:      wfpWeightLoopback,
			Action:      fwpActionPermit,
			Flags:       fwpmFilterFlagNone,
			Conditions: []wfpConditionSpec{
				{Kind: wfpCondRemoteV6, V6: v6Loop},
			},
		})
	}

	// 2. Weight 14 — DHCPv4 (UDP 68 -> 67) and DHCPv6 (UDP 546 -> 547).
	addSpec(wfpFilterSpec{
		Name:        "tros-ks-permit-dhcp-v4",
		Description: "Permit outbound DHCPv4 (UDP 68 -> 67)",
		Layer:       fwpmLayerAleAuthConnectV4,
		Weight:      wfpWeightDHCP,
		Action:      fwpActionPermit,
		Flags:       fwpmFilterFlagNone,
		Conditions: []wfpConditionSpec{
			{Kind: wfpCondProtocol, Proto: ipProtoUDP},
			{Kind: wfpCondLocalPort, Port: 68},
			{Kind: wfpCondRemotePort, Port: 67},
		},
	})
	addSpec(wfpFilterSpec{
		Name:        "tros-ks-permit-dhcp-v6",
		Description: "Permit outbound DHCPv6 (UDP 546 -> 547)",
		Layer:       fwpmLayerAleAuthConnectV6,
		Weight:      wfpWeightDHCP,
		Action:      fwpActionPermit,
		Flags:       fwpmFilterFlagNone,
		Conditions: []wfpConditionSpec{
			{Kind: wfpCondProtocol, Proto: ipProtoUDP},
			{Kind: wfpCondLocalPort, Port: 546},
			{Kind: wfpCondRemotePort, Port: 547},
		},
	})

	// 3. Weight 13 — Active virtual TUN / WinTUN / AmneziaWG adapter(s) by exact NET_LUID.
	for idx, luid := range plan.TunLuids {
		addSpec(wfpFilterSpec{
			Name:        fmt.Sprintf("tros-ks-permit-tun-v4-%d", idx),
			Description: fmt.Sprintf("Permit IPv4 traffic via tunnel LUID 0x%x", luid),
			Layer:       fwpmLayerAleAuthConnectV4,
			Weight:      wfpWeightTunIface,
			Action:      fwpActionPermit,
			Flags:       fwpmFilterFlagNone,
			Conditions: []wfpConditionSpec{
				{Kind: wfpCondLocalInterfaceLuid, Luid: luid},
			},
		})
		addSpec(wfpFilterSpec{
			Name:        fmt.Sprintf("tros-ks-permit-tun-v6-%d", idx),
			Description: fmt.Sprintf("Permit IPv6 traffic via tunnel LUID 0x%x", luid),
			Layer:       fwpmLayerAleAuthConnectV6,
			Weight:      wfpWeightTunIface,
			Action:      fwpActionPermit,
			Flags:       fwpmFilterFlagNone,
			Conditions: []wfpConditionSpec{
				{Kind: wfpCondLocalInterfaceLuid, Luid: luid},
			},
		})
	}

	// The service needs HTTPS for approved installs and DNS to bootstrap
	// WireGuard endpoints. Strict sessions have neither exception.
	if plan.ServicePath != "" && plan.StrictServer == nil {
		for _, outbound := range []struct {
			proto uint8
			port  uint16
		}{{ipProtoTCP, 443}, {ipProtoUDP, 53}, {ipProtoTCP, 53}} {
			for _, layer := range trosWfpRecoveryLayers {
				if layer != fwpmLayerAleAuthConnectV4 && layer != fwpmLayerAleAuthConnectV6 {
					continue
				}
				addSpec(wfpFilterSpec{
					Name:        fmt.Sprintf("tros-ks-service-%d-%d", outbound.proto, outbound.port),
					Description: "Service setup and bootstrap", Layer: layer, Weight: wfpWeightAppID, Action: fwpActionPermit,
					Conditions: []wfpConditionSpec{
						{Kind: wfpCondAppPath, AppPath: plan.ServicePath},
						{Kind: wfpCondProtocol, Proto: outbound.proto},
						{Kind: wfpCondRemotePort, Port: outbound.port},
					},
				})
			}
		}
	}
	// 4. Only the binaries belonging to this launch.
	for idx, appPath := range plan.AllowedApps {
		base := filepath.Base(appPath)
		if ep := plan.StrictServer; ep != nil {
			mask, err := ipToV4HostMask(ep.IP.To4())
			if err != nil || ep.Port == 0 {
				continue
			}
			addSpec(wfpFilterSpec{
				Name: "tros-ks-xray-server", Description: "Xray transport to selected server only",
				Layer: fwpmLayerAleAuthConnectV4, Weight: wfpWeightAppID, Action: fwpActionPermit,
				Conditions: []wfpConditionSpec{
					{Kind: wfpCondAppPath, AppPath: appPath},
					{Kind: wfpCondProtocol, Proto: ipProtoTCP},
					{Kind: wfpCondRemoteV4, V4: mask},
					{Kind: wfpCondRemotePort, Port: ep.Port},
				},
			})
			continue
		}
		addSpec(wfpFilterSpec{
			Name:        fmt.Sprintf("tros-ks-permit-app-v4-%d", idx),
			Description: "Permit IPv4 for trusted routing engine: " + base,
			Layer:       fwpmLayerAleAuthConnectV4,
			Weight:      wfpWeightAppID,
			Action:      fwpActionPermit,
			Flags:       fwpmFilterFlagNone,
			Conditions: []wfpConditionSpec{
				{Kind: wfpCondAppPath, AppPath: appPath},
			},
		})
		addSpec(wfpFilterSpec{
			Name:        fmt.Sprintf("tros-ks-permit-app-v6-%d", idx),
			Description: "Permit IPv6 for trusted routing engine: " + base,
			Layer:       fwpmLayerAleAuthConnectV6,
			Weight:      wfpWeightAppID,
			Action:      fwpActionPermit,
			Flags:       fwpmFilterFlagNone,
			Conditions: []wfpConditionSpec{
				{Kind: wfpCondAppPath, AppPath: appPath},
			},
		})
	}

	// 5. Weight 11 — Explicit remote server endpoints (enables kernel-mode WireGuardNT /
	// AmneziaWG running under System PID 4 without whitelisting all of System).
	for idx, ep := range plan.Endpoints {
		if ip4 := ep.IP.To4(); ip4 != nil {
			v4, err := ipToV4HostMask(ip4)
			if err != nil {
				continue
			}
			conds := []wfpConditionSpec{
				{Kind: wfpCondRemoteV4, V4: v4},
			}
			if ep.Port == 0 {
				continue
			}
			conds = append(conds, wfpConditionSpec{Kind: wfpCondRemotePort, Port: ep.Port},
				wfpConditionSpec{Kind: wfpCondProtocol, Proto: ipProtoUDP})
			addSpec(wfpFilterSpec{
				Name:        fmt.Sprintf("tros-ks-permit-endpoint-v4-%d", idx),
				Description: "Permit remote server endpoint IPv4",
				Layer:       fwpmLayerAleAuthConnectV4,
				Weight:      wfpWeightEndpoint,
				Action:      fwpActionPermit,
				Flags:       fwpmFilterFlagNone,
				Conditions:  conds,
			})
		} else if ep.IP != nil {
			v6, err := ipToV6HostMask(ep.IP)
			if err != nil {
				continue
			}
			conds := []wfpConditionSpec{
				{Kind: wfpCondRemoteV6, V6: v6},
			}
			if ep.Port == 0 {
				continue
			}
			conds = append(conds, wfpConditionSpec{Kind: wfpCondRemotePort, Port: ep.Port},
				wfpConditionSpec{Kind: wfpCondProtocol, Proto: ipProtoUDP})
			addSpec(wfpFilterSpec{
				Name:        fmt.Sprintf("tros-ks-permit-endpoint-v6-%d", idx),
				Description: "Permit remote server endpoint IPv6",
				Layer:       fwpmLayerAleAuthConnectV6,
				Weight:      wfpWeightEndpoint,
				Action:      fwpActionPermit,
				Flags:       fwpmFilterFlagNone,
				Conditions:  conds,
			})
		}
	}

	// 6. Weight 9 — LAN subnets (ONLY when AllowLan == true).
	if plan.AllowLan {
		for idx, cidr := range lanSubnetsV4 {
			v4, err := cidrToV4AddrMask(cidr)
			if err != nil {
				continue
			}
			addSpec(wfpFilterSpec{
				Name:        fmt.Sprintf("tros-ks-permit-lan-v4-%d", idx),
				Description: "Permit IPv4 LAN subnet " + cidr,
				Layer:       fwpmLayerAleAuthConnectV4,
				Weight:      wfpWeightLAN,
				Action:      fwpActionPermit,
				Flags:       fwpmFilterFlagNone,
				Conditions: []wfpConditionSpec{
					{Kind: wfpCondRemoteV4, V4: v4},
				},
			})
		}
		for idx, cidr := range lanSubnetsV6 {
			v6, err := cidrToV6AddrMask(cidr)
			if err != nil {
				continue
			}
			addSpec(wfpFilterSpec{
				Name:        fmt.Sprintf("tros-ks-permit-lan-v6-%d", idx),
				Description: "Permit IPv6 LAN subnet " + cidr,
				Layer:       fwpmLayerAleAuthConnectV6,
				Weight:      wfpWeightLAN,
				Action:      fwpActionPermit,
				Flags:       fwpmFilterFlagNone,
				Conditions: []wfpConditionSpec{
					{Kind: wfpCondRemoteV6, V6: v6},
				},
			})
		}
	}

	// 7. Weight 1 — Hard outbound BLOCK-ALL catch-all on IPv4 & IPv6.
	// FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT + max-weight sublayer (0xFFFF) ensures
	// Windows Defender Firewall allow rules do not override these filters.
	addSpec(wfpFilterSpec{
		Name:        "tros-ks-block-all-v4",
		Description: "Hard block all remaining outbound IPv4 connections",
		Layer:       fwpmLayerAleAuthConnectV4,
		Weight:      wfpWeightBlockAll,
		Action:      fwpActionBlock,
		Flags:       fwpmFilterFlagClearActionRight,
	})
	addSpec(wfpFilterSpec{
		Name:        "tros-ks-block-all-v6",
		Description: "Hard block all remaining outbound IPv6 connections",
		Layer:       fwpmLayerAleAuthConnectV6,
		Weight:      wfpWeightBlockAll,
		Action:      fwpActionBlock,
		Flags:       fwpmFilterFlagClearActionRight,
	})

	return specs
}

func sanitizeBootstrapDnsIPs(raw []string) []string {
	out := make([]string, 0, len(raw)+len(defaultBootstrapDnsServers))
	seen := make(map[string]bool)
	addIP := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		// Strip optional scheme / port (e.g., "udp://77.88.8.8:53" -> "77.88.8.8")
		if idx := strings.Index(s, "://"); idx >= 0 {
			s = s[idx+3:]
		}
		if slash := strings.IndexByte(s, '/'); slash >= 0 {
			s = s[:slash]
		}
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		}
		s = strings.Trim(s, "[]")
		ip := net.ParseIP(s)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
			return
		}
		norm := ip.String()
		if !seen[norm] && len(out) < maxKillSwitchDnsIPs {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	for _, r := range raw {
		addIP(r)
	}
	for _, def := range defaultBootstrapDnsServers {
		addIP(def)
	}
	return out
}

func isValidEndpointHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	if strings.Contains(host, "..") {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func sanitizeServerEndpoints(
	raw []string,
	bootstrapDns []string,
	resolveFn func(ctx context.Context, host string, dnsServers []string) ([]net.IP, error),
) []ksEndpoint {
	out := make([]ksEndpoint, 0, len(raw))
	seen := make(map[string]bool)

	addEP := func(ip net.IP, port uint16) {
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
			return
		}
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
		ep := ksEndpoint{IP: ip, Port: port}
		key := ep.String()
		if !seen[key] && len(out) < maxKillSwitchEndpoints {
			seen[key] = true
			out = append(out, ep)
		}
	}

	resolvedHosts := make(map[string][]net.IP)

	for _, item := range raw {
		if len(out) >= maxKillSwitchEndpoints {
			break
		}
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}

		var host string
		var port uint16

		if h, pStr, err := net.SplitHostPort(s); err == nil {
			pNum, pErr := strconv.Atoi(pStr)
			if pErr != nil || pNum < 0 || pNum > 65535 {
				continue
			}
			host = strings.Trim(strings.TrimSpace(h), "[]")
			port = uint16(pNum)
		} else {
			// Bare IPv4, bare IPv6 (optionally bracketed), or bare hostname
			host = strings.Trim(s, "[]")
			port = 0
		}

		if host == "" {
			continue
		}

		if ip := net.ParseIP(host); ip != nil {
			addEP(ip, port)
			continue
		}

		if !isValidEndpointHostname(host) || resolveFn == nil {
			continue
		}

		hostKey := strings.ToLower(host)
		ips, cached := resolvedHosts[hostKey]
		if !cached {
			ctx, cancel := context.WithTimeout(context.Background(), endpointResolveTimeout)
			resolved, err := resolveFn(ctx, hostKey, bootstrapDns)
			cancel()
			if err == nil {
				ips = resolved
			}
			resolvedHosts[hostKey] = ips
		}
		for _, ip := range ips {
			addEP(ip, port)
		}
	}

	return out
}

// resolveHostViaBootstrapDNS resolves a remote server hostname directly over UDP
// to the configured IP-bootstrap DNS servers using Go's pure-Go resolver
// (bypassing Windows dnscache/svchost.exe, which may be blocked by Kill Switch,
// while tros-service.exe itself is permitted via ALE_APP_ID).
func resolveHostViaBootstrapDNS(ctx context.Context, host string, dnsServers []string) ([]net.IP, error) {
	if len(dnsServers) == 0 {
		dnsServers = defaultBootstrapDnsServers
	}
	for _, dnsIP := range dnsServers {
		serverAddr := net.JoinHostPort(dnsIP, "53")
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 1200 * time.Millisecond}
				return d.DialContext(dialCtx, "udp", serverAddr)
			},
		}
		addrs, err := r.LookupIPAddr(ctx, host)
		if err == nil && len(addrs) > 0 {
			ips := make([]net.IP, 0, len(addrs))
			for _, a := range addrs {
				if a.IP != nil {
					ips = append(ips, a.IP)
				}
			}
			if len(ips) > 0 {
				return ips, nil
			}
		}
	}
	return nil, fmt.Errorf("failed to resolve %s via bootstrap DNS", host)
}

// extractAwgEndpointsFromConf reads `Endpoint = ...` entries from a sanitized
// AmneziaWG INI file so WireGuardNT's kernel handshake is permitted immediately.
func extractAwgEndpointsFromConf(confPath string) []string {
	f, err := os.Open(confPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	var out []string
	seen := make(map[string]bool)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		if key != "endpoint" {
			continue
		}
		val := strings.TrimSpace(line[eq+1:])
		if val != "" && !seen[val] {
			seen[val] = true
			out = append(out, val)
		}
	}
	return out
}

// ---- Legacy v1.4.0 netsh one-time crash recovery (never called during normal WFP operation) ----

func (k *KillSwitch) cleanupLegacyNetshIfDirtyLocked(logFn func(string)) {
	statePath := k.effectiveLegacyStatePath()
	if _, err := os.Stat(statePath); err != nil {
		return
	}
	if logFn != nil {
		logFn("Обнаружен устаревший маркер Kill Switch (v1.4.0 netsh) — восстанавливаю Windows Defender Firewall и перехожу на WFP.")
	}
	if k.legacyCleanupFn != nil {
		k.legacyCleanupFn()
	} else {
		_ = runNetsh("advfirewall", "set", "allprofiles",
			"firewallpolicy", "blockinbound,allowoutbound")
		for _, name := range legacyKsRuleNames {
			_ = runNetsh("advfirewall", "firewall", "delete", "rule", "name="+name)
		}
		for i := 0; i < 8; i++ {
			_ = runNetsh("advfirewall", "firewall", "delete", "rule",
				fmt.Sprintf("name=tros-ks-allow-core-%d", i))
		}
	}
	_ = os.Remove(statePath)
}

func runNetsh(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "netsh", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("netsh %v failed: %w (%s)", args, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ---- Helpers ----

func makeKillSwitchStatus(enabled bool, filterCount int, plan resolvedKillSwitchPlan) KillSwitchStatus {
	eps := make([]string, 0, len(plan.Endpoints))
	for _, ep := range plan.Endpoints {
		eps = append(eps, ep.String())
	}
	return KillSwitchStatus{
		Enabled:         enabled,
		Backend:         "wfp",
		FilterCount:     filterCount,
		AllowLan:        plan.AllowLan,
		TunInterfaces:   append([]string(nil), plan.TunInterfaces...),
		TunLuids:        append([]uint64(nil), plan.TunLuids...),
		AllowedCores:    append([]string(nil), plan.AllowedApps...),
		ServerEndpoints: eps,
	}
}

func formatKillSwitchEnabledLog(filterCount int, plan resolvedKillSwitchPlan, refreshed bool) string {
	verb := "активирован"
	if refreshed {
		verb = "обновлён атомарно"
	}
	lanStr := "заблокирован"
	if plan.AllowLan {
		lanStr = "разрешён"
	}
	return fmt.Sprintf(
		"Kill Switch %s (WFP dynamic session: %d фильтров, LAN=%s, %d TUN LUID, %d доверенных бинарников, %d endpoint-ов)",
		verb,
		filterCount,
		lanStr,
		len(plan.TunLuids),
		len(plan.AllowedApps),
		len(plan.Endpoints),
	)
}
