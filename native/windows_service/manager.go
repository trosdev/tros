//go:build windows

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type StartCoreRequest struct {
	CoreType   string            `json:"coreType"`
	BinaryPath string            `json:"binaryPath"`
	Args       []string          `json:"args"`
	WorkingDir string            `json:"workingDir"`
	Env        map[string]string `json:"env,omitempty"`
	ReadyPort  int               `json:"readyPort,omitempty"`

	// Optional pre-core for chained TUN (e.g. sing-box TUN -> Xray SOCKS outbound)
	PreCoreBinary    string   `json:"preCoreBinary,omitempty"`
	PreCoreArgs      []string `json:"preCoreArgs,omitempty"`
	PreCoreDir       string   `json:"preCoreDir,omitempty"`
	PreCoreReadyPort int      `json:"preCoreReadyPort,omitempty"`

	// Optional WinTUN adapter name (defaults to "tros-tun" when TUN is used)
	TunInterface      string `json:"tunInterface,omitempty"`
	NativeSession     string `json:"nativeSession,omitempty"`
	RunToken          string `json:"runToken,omitempty"` // 1.6.2 ownership for bridge, direct and AWG
	StrictPrivacy     bool   `json:"strictPrivacy,omitempty"`
	RequireKillSwitch bool   `json:"requireKillSwitch,omitempty"`
	dualStack         bool
	fakeDNS           bool

	// AmneziaWG native tunnel service mode
	AwgTunnelName string `json:"awgTunnelName,omitempty"`
	AwgConfigPath string `json:"awgConfigPath,omitempty"`
}

const (
	defaultTunInterfaceName = "tros-tun"
	defaultTunIPv4Address   = "172.19.0.1"
	awgInstallTimeout       = 15 * time.Second
	awgUninstallTimeout     = 12 * time.Second
	awgTransferTimeout      = 5 * time.Second
	defaultGracefulStopWait = 1000 * time.Millisecond
)

type awgTunnelState struct {
	TunnelName   string `json:"tunnelName"`
	BinaryPath   string `json:"binaryPath"`
	SafeConfPath string `json:"safeConfPath"`
}

type managedProc struct {
	jobAssigned bool
	cmd         *exec.Cmd
	tag         string
	pid         int
	done        chan struct{}
	pipesDone   chan struct{}

	outMu       sync.Mutex
	recentLines []string
}

func (p *managedProc) recordLine(line string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	p.outMu.Lock()
	defer p.outMu.Unlock()
	p.recentLines = append(p.recentLines, line)
	if len(p.recentLines) > 40 {
		p.recentLines = p.recentLines[len(p.recentLines)-40:]
	}
}

func (p *managedProc) recentOutput() string {
	p.outMu.Lock()
	defer p.outMu.Unlock()
	return strings.Join(p.recentLines, "\n")
}

func (p *managedProc) lastLine() string {
	p.outMu.Lock()
	defer p.outMu.Unlock()
	if len(p.recentLines) == 0 {
		return ""
	}
	return p.recentLines[len(p.recentLines)-1]
}

func (p *managedProc) hasExited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func (p *managedProc) waitPipes(timeout time.Duration) {
	if p == nil || p.pipesDone == nil {
		return
	}
	select {
	case <-p.pipesDone:
	case <-time.After(timeout):
	}
}

type LogItem struct {
	Seq     int64  `json:"seq"`
	Time    string `json:"time"`
	Source  string `json:"source"`
	Message string `json:"message"`
}

type ManagerStatus struct {
	StrictPrivacy      bool   `json:"strictPrivacy"`
	ProtectionVerified bool   `json:"protectionVerified"`
	NativeXrayTun      bool   `json:"nativeXrayTun,omitempty"`
	NativeSession      string `json:"nativeSession,omitempty"`
	NetworkEpoch       uint32 `json:"networkEpoch,omitempty"`
	RecoverableSession string `json:"recoverableSession,omitempty"`
	RunToken           string `json:"runToken,omitempty"`
	Running            bool   `json:"running"`
	CoreType           string `json:"coreType,omitempty"`
	PIDs               []int  `json:"pids,omitempty"`
	AwgTunnel          string `json:"awgTunnel,omitempty"`
	KillSwitch         bool   `json:"killSwitch"`
	KillSwitchBackend  string `json:"killSwitchBackend,omitempty"`
	KillSwitchFilters  int    `json:"killSwitchFilters,omitempty"`
	Elevated           bool   `json:"elevated"`
	Version            string `json:"version"`
	LastError          string `json:"lastError,omitempty"`
}

type AwgTransferStats struct {
	Active      bool  `json:"active"`
	Unavailable bool  `json:"unavailable,omitempty"`
	RxBytes     int64 `json:"rxBytes"`
	TxBytes     int64 `json:"txBytes"`
}

type CoreManager struct {
	mu                 sync.Mutex
	runID              uint64
	activeRunID        atomic.Uint64
	activeCore         string
	activeTunName      string
	nativeSession      string
	recoverableSession string
	runToken           string
	bootstrapDNS       []string
	scope              KillSwitchConfig
	protectionVerified bool
	flushNativeDNS     func() bool
	job                *JobObject
	procs              []*managedProc
	awgBinary          string
	awgTunnel          string
	awgSafeConf        string
	awgTransition      bool
	lastError          string
	lastStopTime       time.Time
	lastStoppedHadTun  bool
	killSwitch         *KillSwitch

	// Overridable timing & OS network hooks for deterministic unit tests.
	tunExistsFn         func(name string) bool
	ipv4ConflictFn      func(ipv4 string, ignoreIface string) string
	tunSettleWait       time.Duration
	tunRetryDelays      []time.Duration
	tunStableWindow     time.Duration
	gracefulStopTimeout time.Duration
	awgStateFilePath    string
	removeAwgServiceFn  func(string)
	awgCmdRunnerFn      func(ctx context.Context, binary string, args ...string) ([]byte, error)

	logMu   sync.Mutex
	logs    []LogItem
	nextSeq int64
}

func NewCoreManager(ks *KillSwitch) *CoreManager {
	return &CoreManager{
		killSwitch:          ks,
		logs:                make([]LogItem, 0, 512),
		removeAwgServiceFn:  removeOrphanAwgWindowsService,
		tunExistsFn:         hasNetworkInterface,
		ipv4ConflictFn:      findConflictingIPv4Interface,
		tunSettleWait:       400 * time.Millisecond,
		tunRetryDelays:      []time.Duration{500 * time.Millisecond, 900 * time.Millisecond},
		tunStableWindow:     300 * time.Millisecond,
		gracefulStopTimeout: defaultGracefulStopWait,
	}
}

func (m *CoreManager) AddLog(source, msg string) {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return
	}
	m.logMu.Lock()
	defer m.logMu.Unlock()
	m.appendLogLocked(source, msg)
}

func (m *CoreManager) appendLogLocked(source, msg string) {
	m.nextSeq++
	m.logs = append(m.logs, LogItem{
		Seq:     m.nextSeq,
		Time:    time.Now().Format("15:04:05"),
		Source:  source,
		Message: msg,
	})
	if len(m.logs) > 500 {
		m.logs = m.logs[len(m.logs)-500:]
	}
}

// ClearLogs drops buffered log entries from previous sessions while preserving
// the monotonically increasing nextSeq cursor so already-running UI clients
// polling with `since=<lastSeq>` seamlessly receive new entries.
func (m *CoreManager) ClearLogs() {
	m.logMu.Lock()
	defer m.logMu.Unlock()
	m.logs = m.logs[:0]
}

func (m *CoreManager) addLogForRun(runID uint64, source, msg string) {
	// Validate the producer inside the same critical section as the append.
	// A Stop/ClearLogs between a precheck and AddLog used to leak old lines.
	m.logMu.Lock()
	defer m.logMu.Unlock()
	if msg = strings.TrimSpace(msg); m.activeRunID.Load() == runID && msg != "" {
		m.appendLogLocked(source, msg)
	}
}

func (m *CoreManager) LogsSince(since int64) []LogItem {
	m.logMu.Lock()
	defer m.logMu.Unlock()
	out := make([]LogItem, 0)
	for _, l := range m.logs {
		if l.Seq > since {
			out = append(out, l)
		}
	}
	return out
}

func (m *CoreManager) Status() ManagerStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.verifiedStatusLocked()
}

// Keep a single owner across both halves of a /logs response.
func (m *CoreManager) poll(since int64) ([]LogItem, ManagerStatus) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.LogsSince(since), m.verifiedStatusLocked()
}

func (m *CoreManager) verifiedStatusLocked() ManagerStatus {
	st := m.statusLocked()
	if st.KillSwitch && !m.killSwitch.verified(m.scope.TunInterface) {
		// Keep the enabled flag so recovery can still disable an inconsistent
		// session. Never report stale cached filters as verified protection.
		st.KillSwitchFilters = 0
		st.ProtectionVerified = false
	}
	return st
}

func (m *CoreManager) Start(req StartCoreRequest) (ManagerStatus, error) {
	if err := validateStartRequest(&req); err != nil {
		return ManagerStatus{}, err
	}
	if err := checkNativeXrayRequest(req); err != nil {
		return ManagerStatus{}, err
	}
	var strictServer *ksEndpoint
	if req.nativeXray() {
		// validateStartRequest already enforced [run, -c, path].
		config, err := lockNativeXrayConfig(req.Args[2], req.ReadyPort)
		if err != nil {
			return ManagerStatus{}, err
		}
		defer config.Close()
		if _, err = config.Seek(0, 0); err != nil {
			return ManagerStatus{}, err
		}
		req.dualStack, req.fakeDNS, strictServer, err = nativeScope(config, req.StrictPrivacy)
		if err != nil {
			return ManagerStatus{}, err
		}
	}

	m.mu.Lock()
	locked := true
	defer func() {
		if locked {
			m.mu.Unlock()
		}
	}()

	// Driver commands must release mu for status/cancellation. The old
	// install or rollback still owns the shared tunnel name and .conf file.
	if m.awgTransition {
		return ManagerStatus{}, errors.New("AmneziaWG transition in progress")
	}
	if req.CoreType == "amneziawg" || m.awgTunnel != "" {
		m.awgTransition = true
		defer func() {
			if !locked {
				m.mu.Lock()
				defer m.mu.Unlock()
			}
			m.awgTransition = false
		}()
	}

	// Never replace a different session that appeared during preparation.
	if req.RunToken != "" && (req.nativeXray() || !nativeSessionID.MatchString(req.RunToken)) {
		return ManagerStatus{}, forbiddenf("invalid service run token")
	}
	if (req.nativeXray() || req.RunToken != "") && (m.statusLocked().Running || m.runToken != "") {
		return ManagerStatus{}, errors.New("another session is already running")
	}

	if m.scope.StrictServer != nil {
		return ManagerStatus{}, errors.New("stop the strict session before starting another core")
	}
	if req.RequireKillSwitch && (m.killSwitch == nil || !m.killSwitch.IsEnabled()) {
		return ManagerStatus{}, errors.New("Windows Kill Switch is not armed")
	}
	// Detach any previous AmneziaWG tunnel and uninstall it OUTSIDE m.mu with a
	// bounded timeout so a slow WireGuardNT driver never blocks /health or /status.
	prevAwg := m.detachAwgLocked()
	stoppedPrevProcs := m.stopProcessesLocked()
	m.runID++
	myRunID := m.runID
	m.runToken = req.RunToken
	m.activeRunID.Store(myRunID)
	m.lastError = ""
	// Clear stale buffered logs so a fresh session never inherits hours-old
	// logs from a previous core run.
	m.ClearLogs()

	stoppedPrev := stoppedPrevProcs
	if prevAwg.TunnelName != "" {
		stoppedPrev = true
		m.mu.Unlock()
		locked = false
		m.uninstallAwgTunnel(prevAwg)
		m.waitForTunReleased(prevAwg.TunnelName, 2*time.Second)
		m.mu.Lock()
		locked = true
		m.lastStopTime = time.Now()
		m.lastStoppedHadTun = true
		if m.runID != myRunID {
			return ManagerStatus{}, errors.New("start cancelled by concurrent stop/start")
		}
	}

	// Scope exceptions to this run. On failed or superseded starts, revoke
	// only this run's permissions, never a newer session's.
	defer func() {
		if !locked {
			m.mu.Lock()
			defer m.mu.Unlock()
		}
		if m.runID == myRunID && len(m.procs) == 0 && m.awgTunnel == "" {
			m.runToken = ""
			m.clearScopeLocked()
			m.resetNativeDNSLocked()
		}
	}()

	// Mode A: AmneziaWG native tunnel service (`amneziawg.exe /installtunnelservice <safe_conf>`)
	if req.CoreType == "amneziawg" && req.AwgConfigPath != "" {
		tunnelName := strings.TrimSuffix(filepath.Base(req.AwgConfigPath), filepath.Ext(req.AwgConfigPath))
		if req.AwgTunnelName != "" {
			tunnelName = req.AwgTunnelName
		}

		// Copy & sanitize config to admin-protected ASCII-safe ProgramData\tros\tunnels
		// so SYSTEM never fails on Cyrillic/AppData paths and dangerous hooks are stripped.
		safeConfPath, err := copyAwgConfigToProgramData(req.AwgConfigPath, tunnelName)
		if err != nil {
			return ManagerStatus{}, fmt.Errorf("stage amneziawg config: %w", err)
		}

		// Persist recovery state marker BEFORE installing the permanent Windows tunnel
		// service so RecoverStaleAwgTunnel() can clean it up after power loss/crash.
		pendingState := awgTunnelState{
			TunnelName:   tunnelName,
			BinaryPath:   req.BinaryPath,
			SafeConfPath: safeConfPath,
		}
		if err := m.saveAwgState(pendingState); err != nil {
			m.AddLog("SERVICE", "Предупреждение: не удалось сохранить маркер состояния AmneziaWG: "+err.Error())
		}

		// Run potentially slow WireGuardNT install/uninstall calls OUTSIDE m.mu with strict timeouts.
		m.scope = KillSwitchConfig{ServerEndpoints: extractAwgEndpointsFromConf(safeConfPath), BootstrapDns: m.bootstrapDNS}
		if err := m.bindScopeLocked(""); err != nil {
			_ = os.Remove(safeConfPath)
			m.clearAwgState()
			return ManagerStatus{}, err
		}
		m.mu.Unlock()
		locked = false

		_, _ = m.runAwgCommand(awgUninstallTimeout, req.BinaryPath, "/uninstalltunnelservice", tunnelName)
		time.Sleep(350 * time.Millisecond)

		if m.activeRunID.Load() != myRunID {
			_ = os.Remove(safeConfPath)
			m.clearAwgState()
			return ManagerStatus{}, errors.New("amneziawg start cancelled by concurrent stop/start")
		}

		out, err := m.runAwgCommand(awgInstallTimeout, req.BinaryPath, "/installtunnelservice", safeConfPath)

		m.mu.Lock()
		locked = true

		if err != nil {
			_ = os.Remove(safeConfPath)
			m.clearAwgState()
			return ManagerStatus{}, fmt.Errorf("amneziawg installtunnelservice failed: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		if m.runID != myRunID {
			// Concurrent Stop()/Start() occurred while /installtunnelservice was finishing; roll back!
			m.mu.Unlock()
			locked = false
			m.uninstallAwgTunnel(pendingState)
			return ManagerStatus{}, errors.New("amneziawg start superseded by concurrent stop/start")
		}

		m.activeCore = "amneziawg"
		m.activeTunName = tunnelName
		m.awgBinary = req.BinaryPath
		m.awgTunnel = tunnelName
		m.awgSafeConf = safeConfPath
		m.AddLog("SERVICE", fmt.Sprintf("AmneziaWG туннель '%s' запущен (%s)", tunnelName, safeConfPath))
		if err := m.bindScopeLocked(tunnelName); err != nil {
			m.stopLocked()
			return ManagerStatus{}, err
		}
		return m.statusLocked(), nil
	}

	// Mode B: Single core or Chained Xray + sing-box TUN pre-core inside one Job Object.
	if req.BinaryPath == "" {
		return ManagerStatus{}, errors.New("binaryPath is required")
	}

	tunName := req.TunInterface
	if tunName == "" && (req.PreCoreBinary != "" || req.CoreType == "sing-box" || req.CoreType == "mihomo") {
		tunName = defaultTunInterfaceName
	}

	m.scope = KillSwitchConfig{CorePaths: []string{req.BinaryPath}, StrictServer: strictServer}
	if req.PreCoreBinary != "" {
		m.scope.CorePaths = append(m.scope.CorePaths, req.PreCoreBinary)
	}
	if err := m.bindScopeLocked(""); err != nil {
		return ManagerStatus{}, err
	}

	// Mode B1: Chained Xray + sing-box TUN pre-core.
	if req.PreCoreBinary != "" {
		job, err := NewJobObject()
		if err != nil {
			m.AddLog("SERVICE", "Предупреждение: не удалось создать Job Object: "+err.Error())
		}

		primary, err := m.spawnCoreProcess(myRunID, req.CoreType, req.BinaryPath, req.Args, req.WorkingDir, req.Env, job)
		if err != nil {
			if job != nil {
				job.TerminateAndClose()
			}
			return ManagerStatus{}, err
		}
		m.job = job
		m.procs = []*managedProc{primary}
		m.activeCore = req.CoreType

		if req.ReadyPort > 0 {
			if err := m.waitForProcessReady(primary, req.ReadyPort, 4*time.Second, 0); err != nil {
				m.stopLocked()
				return ManagerStatus{}, fmt.Errorf("ядро %s не запустилось: %w", req.CoreType, err)
			}
		}

		// Ensure any previous WinTUN adapter has been released by Windows before
		// spawning TUN-PRECORE so we never hit `set ipv4 address: The object already exists`.
		m.ensureTunReadyForStart(tunName, stoppedPrev)

		m.AddLog("SERVICE", "Запуск TUN pre-core связки для "+req.CoreType+"...")
		pre, err := m.startTunProcessWithRetry(
			myRunID,
			"TUN-PRECORE",
			req.PreCoreBinary,
			req.PreCoreArgs,
			req.PreCoreDir,
			nil,
			job,
			req.PreCoreReadyPort,
			tunName,
			primary,
		)
		if err != nil {
			m.stopLocked()
			return ManagerStatus{}, err
		}
		m.procs = append(m.procs, pre)
		m.activeTunName = tunName
		if err := m.bindScopeLocked(tunName); err != nil {
			m.stopLocked()
			return ManagerStatus{}, err
		}
		return m.statusLocked(), nil
	}

	// Mode B2: Direct TUN core (sing-box / Mihomo / native Xray).
	if tunName != "" {
		m.ensureTunReadyForStart(tunName, stoppedPrev)
		if req.nativeXray() {
			adapters, err := readTunAdapters()
			if err != nil {
				return ManagerStatus{}, err
			}
			if err := checkXrayVacant(adapters, checkXrayUplink); err != nil {
				return ManagerStatus{}, err
			}
			if req.fakeDNS {
				if err := checkFakePool(adapters, "198.18.0.0/15"); err != nil {
					return ManagerStatus{}, err
				}
			}
			m.flushNativeDNS = flushWindowsDns
			if !m.flushNativeDNS() {
				m.flushNativeDNS = nil
				return ManagerStatus{}, errors.New("Xray Native TUN: failed to clear Windows DNS cache")
			}
			if req.dualStack {
				if err := checkDualVacant(req.fakeDNS); err != nil {
					return ManagerStatus{}, err
				}
			}
		}
		_, err := m.startDirectTunCoreLocked(myRunID, req, tunName)
		if err != nil {
			return ManagerStatus{}, err
		}
		if err := m.bindScopeLocked(tunName); err != nil {
			m.stopLocked()
			return ManagerStatus{}, err
		}
		if req.nativeXray() {
			go m.watchNative(myRunID, m.procs[0].done, req.dualStack, req.RequireKillSwitch)
		}
		return m.statusLocked(), nil
	}

	job, err := NewJobObject()
	if err != nil {
		m.AddLog("SERVICE", "Предупреждение: не удалось создать Job Object: "+err.Error())
	}
	primary, err := m.spawnCoreProcess(myRunID, req.CoreType, req.BinaryPath, req.Args, req.WorkingDir, req.Env, job)
	if err != nil {
		if job != nil {
			job.TerminateAndClose()
		}
		return ManagerStatus{}, err
	}
	m.job = job
	m.procs = []*managedProc{primary}
	m.activeCore = req.CoreType

	if req.ReadyPort > 0 {
		if err := m.waitForProcessReady(primary, req.ReadyPort, 4*time.Second, 0); err != nil {
			m.stopLocked()
			return ManagerStatus{}, fmt.Errorf("ядро %s не запустилось: %w", req.CoreType, err)
		}
	}
	return m.statusLocked(), nil
}

func (m *CoreManager) startDirectTunCoreLocked(
	myRunID uint64,
	req StartCoreRequest,
	tunName string,
) (ManagerStatus, error) {
	retryDelays := m.effectiveRetryDelays()
	maxAttempts := 1 + len(retryDelays)
	if req.nativeXray() {
		// Never retry into a colliding adapter: Xray can reuse an existing
		// adapter with the same name. The user must resolve that conflict.
		maxAttempts = 1
	}

	for attempt := 0; attempt < maxAttempts; attempt++ {
		job, err := NewJobObject()
		if err != nil {
			if req.nativeXray() {
				return ManagerStatus{}, fmt.Errorf("Xray Native TUN Job Object: %w", err)
			}
			m.AddLog("SERVICE", "Предупреждение: не удалось создать Job Object: "+err.Error())
		}

		primary, err := m.spawnCoreProcess(myRunID, req.CoreType, req.BinaryPath, req.Args, req.WorkingDir, req.Env, job)
		if err != nil {
			if job != nil {
				job.TerminateAndClose()
			}
			return ManagerStatus{}, err
		}

		var readyErr error
		if req.nativeXray() && !primary.jobAssigned {
			readyErr = errors.New("Xray Native TUN could not join the Job Object")
		} else {
			readyErr = m.waitForProcessReady(primary, req.ReadyPort, 4*time.Second, m.effectiveStableWindow())
		}
		if readyErr == nil && req.nativeXray() {
			readyErr = waitForXrayRoutes(primary, func() error { return verifyNativeRouteFamily(req.dualStack) }, 3*time.Second)
		}
		if readyErr == nil {
			m.job = job
			m.procs = []*managedProc{primary}
			m.activeCore = req.CoreType
			m.activeTunName = tunName
			m.nativeSession = req.NativeSession
			return m.statusLocked(), nil
		}

		// Cleanly kill & wait for failed attempt before inspecting stderr or retrying.
		if req.nativeXray() {
			m.job, m.procs = job, []*managedProc{primary}
			m.activeCore, m.activeTunName = req.CoreType, tunName
			m.stopProcessesLocked()
			return ManagerStatus{}, fmt.Errorf("Xray Native TUN: %w", readyErr)
		}
		if job != nil {
			job.TerminateAndClose()
		}
		if primary.cmd != nil && primary.cmd.Process != nil && !primary.hasExited() {
			_ = primary.cmd.Process.Kill()
		}
		m.waitForProcsExit([]*managedProc{primary}, 2*time.Second)
		primary.waitPipes(150 * time.Millisecond)

		out := primary.recentOutput()
		if isWinTunAlreadyExistsError(out) {
			if attempt+1 < maxAttempts {
				delay := retryDelays[attempt]
				m.AddLog("SERVICE", fmt.Sprintf(
					"WinTUN интерфейс '%s' ещё освобождается (The object already exists) — повторная попытка запуска %s (%d/%d) через %dms...",
					tunName, strings.ToUpper(req.CoreType), attempt+2, maxAttempts, delay.Milliseconds(),
				))
				time.Sleep(delay)
				m.waitForTunReleased(tunName, 2*time.Second)
				continue
			}
			return ManagerStatus{}, m.formatWinTunConflictError(tunName)
		}

		if detail := primary.lastLine(); detail != "" {
			return ManagerStatus{}, fmt.Errorf("ядро %s завершилось при старте: %s", req.CoreType, detail)
		}
		return ManagerStatus{}, fmt.Errorf("ядро %s не запустилось: %w", req.CoreType, readyErr)
	}

	return ManagerStatus{}, m.formatWinTunConflictError(tunName)
}

func (m *CoreManager) startTunProcessWithRetry(
	myRunID uint64,
	label string,
	binaryPath string,
	args []string,
	workDir string,
	extraEnv map[string]string,
	job *JobObject,
	readyPort int,
	tunName string,
	sibling *managedProc,
) (*managedProc, error) {
	retryDelays := m.effectiveRetryDelays()
	maxAttempts := 1 + len(retryDelays)

	for attempt := 0; attempt < maxAttempts; attempt++ {
		if sibling != nil && sibling.hasExited() {
			sibling.waitPipes(100 * time.Millisecond)
			return nil, fmt.Errorf("основное ядро %s завершилось до запуска %s", sibling.tag, label)
		}

		proc, err := m.spawnCoreProcess(myRunID, label, binaryPath, args, workDir, extraEnv, job)
		if err != nil {
			return nil, fmt.Errorf("ошибка запуска %s: %w", label, err)
		}

		readyErr := m.waitForProcessReady(proc, readyPort, 4*time.Second, m.effectiveStableWindow())
		if readyErr == nil {
			return proc, nil
		}

		// Ensure this failed attempt is fully terminated & reaped before retrying
		// (do NOT terminate `job` here because `sibling` Xray is healthy inside it!).
		if proc.cmd != nil && proc.cmd.Process != nil && !proc.hasExited() {
			_ = proc.cmd.Process.Kill()
		}
		m.waitForProcsExit([]*managedProc{proc}, 2*time.Second)
		proc.waitPipes(150 * time.Millisecond)

		out := proc.recentOutput()
		if isWinTunAlreadyExistsError(out) {
			if attempt+1 < maxAttempts {
				delay := retryDelays[attempt]
				m.AddLog("SERVICE", fmt.Sprintf(
					"WinTUN интерфейс '%s' ещё освобождается (The object already exists) — повторная попытка запуска %s (%d/%d) через %dms...",
					tunName, label, attempt+2, maxAttempts, delay.Milliseconds(),
				))
				time.Sleep(delay)
				m.waitForTunReleased(tunName, 2*time.Second)
				continue
			}
			return nil, m.formatWinTunConflictError(tunName)
		}

		if detail := proc.lastLine(); detail != "" {
			return nil, fmt.Errorf("процесс %s завершился при старте: %s", label, detail)
		}
		return nil, fmt.Errorf("ошибка запуска %s: %w", label, readyErr)
	}

	return nil, m.formatWinTunConflictError(tunName)
}

func (m *CoreManager) spawnCoreProcess(
	myRunID uint64,
	label string,
	binaryPath string,
	args []string,
	workDir string,
	extraEnv map[string]string,
	job *JobObject,
) (*managedProc, error) {
	cmd := exec.Command(binaryPath, args...)
	// Create a new process group with a hidden console window (NOT CREATE_NO_WINDOW)
	// so graceful GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) can reach the core
	// to cleanly release WinTUN handles and flush bbolt cache.db before fallback kill.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP,
		HideWindow:    true,
	}
	if workDir != "" {
		cmd.Dir = workDir
	}
	if len(extraEnv) > 0 {
		env := os.Environ()
		for k, v := range extraEnv {
			env = append(env, fmt.Sprintf("%s=%s", k, v))
		}
		cmd.Env = env
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", label, err)
	}

	assigned := false
	if job != nil {
		if err := job.AssignPID(cmd.Process.Pid); err != nil {
			m.AddLog("SERVICE", fmt.Sprintf("JobObject assign warning (%d): %v", cmd.Process.Pid, err))
		} else {
			assigned = true
		}
	}

	tag := strings.ToUpper(label)
	mp := &managedProc{
		jobAssigned: assigned,
		cmd:         cmd,
		tag:         tag,
		pid:         cmd.Process.Pid,
		done:        make(chan struct{}),
		pipesDone:   make(chan struct{}),
	}
	m.AddLog("SERVICE", fmt.Sprintf("Запущен %s PID=%d", tag, mp.pid))

	var pipeWg sync.WaitGroup
	pipeWg.Add(2)
	go func() {
		defer pipeWg.Done()
		m.pipeStreamToProc(myRunID, tag, stdout, mp)
	}()
	go func() {
		defer pipeWg.Done()
		m.pipeStreamToProc(myRunID, tag, stderr, mp)
	}()
	go func() {
		pipeWg.Wait()
		close(mp.pipesDone)
	}()

	go func(p *managedProc, runID uint64) {
		err := p.cmd.Wait()
		// Signal OS process exit BEFORE acquiring m.mu so stopLocked() and
		// startup retry loops can safely wait on <-p.done without deadlocking.
		close(p.done)

		m.mu.Lock()
		unexpected := m.runID == runID && m.containsProcLocked(p)
		var crashMsg string
		if unexpected {
			if err != nil {
				crashMsg = fmt.Sprintf("Процесс %s (PID=%d) аварийно завершился: %v", p.tag, p.pid, err)
			} else {
				crashMsg = fmt.Sprintf("Процесс %s (PID=%d) завершился неожиданно.", p.tag, p.pid)
			}
			m.lastError = crashMsg
			// Only the owner of the last unexpected exit may recover. Never
			// infer a crash just because the service looks idle after a restart.
			m.recoverableSession = m.nativeSession
			hadTun := m.activeTunName != ""
			// Tear down entire JobObject (kills sibling chained pre-core too) and clear state!
			if m.job != nil {
				m.job.TerminateAndClose()
				m.job = nil
			}
			for _, other := range m.procs {
				if other != nil && other != p && other.cmd != nil && other.cmd.Process != nil && !other.hasExited() {
					_ = other.cmd.Process.Kill()
				}
			}
			m.clearScopeLocked()
			m.resetNativeDNSLocked()
			m.procs = nil
			m.activeCore = ""
			m.activeTunName = ""
			m.nativeSession = ""
			m.runToken = ""
			m.lastStopTime = time.Now()
			m.lastStoppedHadTun = hadTun
		}
		m.mu.Unlock()

		if unexpected {
			m.addLogForRun(runID, "SERVICE", crashMsg)
		}
	}(mp, myRunID)

	return mp, nil
}

func (m *CoreManager) containsProcLocked(target *managedProc) bool {
	for _, p := range m.procs {
		if p == target {
			return true
		}
	}
	return false
}

// AwgTransfer queries live cumulative rx/tx byte counters from `awg.exe show <tunnel> transfer`.
func (m *CoreManager) AwgTransfer() AwgTransferStats {
	m.mu.Lock()
	run, tunnel, awgBin := m.runID, m.awgTunnel, m.awgBinary
	m.mu.Unlock()

	if tunnel == "" || awgBin == "" {
		return AwgTransferStats{Active: false}
	}

	awgCli := filepath.Join(filepath.Dir(awgBin), "awg.exe")
	if _, err := os.Stat(awgCli); err != nil {
		return AwgTransferStats{Active: true, Unavailable: true}
	}

	out, err := m.runAwgCommand(awgTransferTimeout, awgCli, "show", tunnel, "transfer")
	if err != nil {
		return AwgTransferStats{Active: true, Unavailable: true}
	}

	m.mu.Lock()
	current := run == m.runID && tunnel == m.awgTunnel
	m.mu.Unlock()
	if !current {
		return AwgTransferStats{}
	}
	var rxTotal, txTotal int64
	var peers int
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 3 {
			return AwgTransferStats{Active: true, Unavailable: true}
		}
		rx, rxErr := strconv.ParseInt(fields[1], 10, 64)
		tx, txErr := strconv.ParseInt(fields[2], 10, 64)
		if rxErr != nil || txErr != nil || rx < 0 || tx < 0 {
			return AwgTransferStats{Active: true, Unavailable: true}
		}
		peers++
		rxTotal += rx
		txTotal += tx
	}
	if scanner.Err() != nil || peers == 0 {
		return AwgTransferStats{Active: true, Unavailable: true}
	}
	return AwgTransferStats{
		Active:  true,
		RxBytes: rxTotal,
		TxBytes: txTotal,
	}
}

func (m *CoreManager) pipeStreamToProc(runID uint64, source string, r io.Reader, mp *managedProc) {
	scanner := bufio.NewScanner(r)
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 512*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if mp != nil {
			mp.recordLine(line)
		}
		if m.activeRunID.Load() != runID {
			return
		}
		m.addLogForRun(runID, source, line)
	}
}

func (m *CoreManager) Stop() { m.stopRun("") }

// Compare and detach under one lock, including the AWG service case. Empty
// tokens are reserved for legacy clients and the service's own shutdown.
func (m *CoreManager) stopRun(token string) {
	m.mu.Lock()
	if token != "" && m.runToken != token {
		m.mu.Unlock()
		return
	}
	prevAwg := m.detachAwgLocked()
	if prevAwg.TunnelName != "" {
		m.awgTransition = true
	}
	m.stopProcessesLocked()
	m.mu.Unlock()

	if prevAwg.TunnelName != "" {
		m.uninstallAwgTunnel(prevAwg)
		m.waitForTunReleased(prevAwg.TunnelName, 2*time.Second)
		m.mu.Lock()
		m.lastStopTime = time.Now()
		m.lastStoppedHadTun = true
		m.awgTransition = false
		m.mu.Unlock()
	}
}

func (m *CoreManager) detachAwgLocked() awgTunnelState {
	st := awgTunnelState{
		TunnelName:   m.awgTunnel,
		BinaryPath:   m.awgBinary,
		SafeConfPath: m.awgSafeConf,
	}
	m.awgTunnel = ""
	m.awgBinary = ""
	m.awgSafeConf = ""
	if st.TunnelName != "" && m.activeCore == "amneziawg" {
		m.activeCore = ""
		m.activeTunName = ""
	}
	return st
}

func (m *CoreManager) stopLocked() bool {
	prevAwg := m.detachAwgLocked()
	stoppedProcs := m.stopProcessesLocked()
	if prevAwg.TunnelName != "" {
		m.uninstallAwgTunnel(prevAwg)
		m.waitForTunReleased(prevAwg.TunnelName, 2*time.Second)
		m.lastStopTime = time.Now()
		m.lastStoppedHadTun = true
		return true
	}
	return stoppedProcs
}

func (m *CoreManager) stopProcessesLocked() bool {
	m.recoverableSession = ""
	// Advance runID BEFORE terminating processes so pipeStream & watcher goroutines
	// know this stop is intentional and never write stale lines into the next session.
	m.runID++
	m.activeRunID.Store(m.runID)

	stoppedAnything := false
	tunName := m.activeTunName
	hadTun := tunName != ""
	if tunName == "" {
		tunName = defaultTunInterfaceName
	}

	m.clearScopeLocked()
	procsToWait := m.procs
	m.procs = nil
	m.nativeSession = ""
	m.runToken = ""
	if m.activeCore != "amneziawg" {
		m.activeCore = ""
		m.activeTunName = ""
	}

	if len(procsToWait) > 0 {
		stoppedAnything = true
	}

	// P1.8: Attempt graceful CTRL_BREAK_EVENT shutdown first so sing-box / Xray / Mihomo
	// can close WinTUN handles and flush bbolt cache.db cleanly before fallback hard kill.
	allExitedGracefully := false
	if len(procsToWait) > 0 {
		signaledAny := false
		for _, p := range procsToWait {
			if p != nil && p.pid > 0 && !p.hasExited() {
				if sendGracefulCtrlBreak(p.pid) {
					signaledAny = true
				}
			}
		}
		if signaledAny {
			allExitedGracefully = m.waitForProcsExitGraceful(procsToWait, m.effectiveGracefulStopTimeout())
		}
	}

	if allExitedGracefully {
		if m.job != nil {
			m.job.Close()
			m.job = nil
		}
	} else {
		if m.job != nil {
			m.job.TerminateAndClose()
			m.job = nil
		}
		// Belt-and-suspenders kill for any tracked process not bound to JobObject.
		for _, p := range procsToWait {
			if p != nil && p.cmd != nil && p.cmd.Process != nil && !p.hasExited() {
				_ = p.cmd.Process.Kill()
			}
		}
		// Synchronously wait for ALL stopped processes (xray, tun-precore, sing-box, mihomo)
		// to fully exit so no orphan process can keep holding WinTUN handles or ports.
		if len(procsToWait) > 0 {
			m.waitForProcsExit(procsToWait, 3*time.Second)
		}
	}

	m.resetNativeDNSLocked()
	// If a TUN process was stopped, wait until Windows removes the WinTUN adapter
	// and settles the IP Helper unicast IPv4 table.
	if hadTun {
		m.waitForTunReleased(tunName, 2*time.Second)
		m.lastStopTime = time.Now()
		m.lastStoppedHadTun = true
	} else if stoppedAnything {
		m.lastStopTime = time.Now()
		m.lastStoppedHadTun = false
	}

	// Flush buffered process logs once the stopped session is torn down.
	m.ClearLogs()
	return stoppedAnything
}

func sendGracefulCtrlBreak(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(pid))
	return err == nil
}

func (m *CoreManager) effectiveGracefulStopTimeout() time.Duration {
	if m.gracefulStopTimeout > 0 {
		return m.gracefulStopTimeout
	}
	return defaultGracefulStopWait
}

func (m *CoreManager) waitForProcsExitGraceful(procs []*managedProc, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for _, p := range procs {
		if p == nil || p.done == nil {
			continue
		}
		for !p.hasExited() {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return false
			}
			select {
			case <-p.done:
			case <-time.After(remaining):
				return p.hasExited()
			}
		}
	}
	return true
}

func (m *CoreManager) effectiveAwgStateFile() string {
	if m.awgStateFilePath != "" {
		return m.awgStateFilePath
	}
	return filepath.Join(trustedStateDir(), "awg_tunnel.state")
}

func (m *CoreManager) saveAwgState(st awgTunnelState) error {
	statePath := m.effectiveAwgStateFile()
	if err := ensureSecureDir(filepath.Dir(statePath), sddlAdminOnlyDir); err != nil {
		return err
	}
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFileWithSDDL(statePath, data, sddlAdminOnlyDir)
}

func (m *CoreManager) clearAwgState() {
	_ = os.Remove(m.effectiveAwgStateFile())
}

func (m *CoreManager) runAwgCommand(timeout time.Duration, binary string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if m.awgCmdRunnerFn != nil {
		return m.awgCmdRunnerFn(ctx, binary, args...)
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.CombinedOutput()
}

func (m *CoreManager) uninstallAwgTunnel(st awgTunnelState) {
	if st.TunnelName != "" && st.BinaryPath != "" {
		if _, err := m.runAwgCommand(awgUninstallTimeout, st.BinaryPath, "/uninstalltunnelservice", st.TunnelName); err != nil {
			// Fallback: remove Windows tunnel service directly via SCM if binary timed out/failed.
			m.removeAwgServiceFn(st.TunnelName)
		}
	} else if st.TunnelName != "" {
		m.removeAwgServiceFn(st.TunnelName)
	}
	if st.SafeConfPath != "" {
		_ = os.Remove(st.SafeConfPath)
	}
	m.clearAwgState()
}

// RecoverStaleAwgTunnel checks whether a previous unclean crash/reboot left an
// orphan automatic Windows service (`AmneziaWGTunnel$<name>`) active and removes it.
func (m *CoreManager) RecoverStaleAwgTunnel(logFn func(string)) {
	statePath := m.effectiveAwgStateFile()
	data, err := os.ReadFile(statePath)
	if err != nil {
		return
	}
	var st awgTunnelState
	if err := json.Unmarshal(data, &st); err != nil || !validTunnelNameRe.MatchString(st.TunnelName) {
		_ = os.Remove(statePath)
		return
	}
	if logFn != nil {
		logFn(fmt.Sprintf("Обнаружен сиротский туннель AmneziaWG '%s' после аварийного завершения — удаляю сервис.", st.TunnelName))
	}
	// Only invoke binaryPath if it still passes trusted binary checks; otherwise fall back to SCM delete.
	if st.BinaryPath != "" {
		if trusted, tErr := isTrustedCoreBinary("amneziawg", st.BinaryPath); tErr == nil {
			st.BinaryPath = trusted
		} else {
			st.BinaryPath = ""
		}
	}
	m.uninstallAwgTunnel(st)
}

func removeOrphanAwgWindowsService(tunnelName string) {
	if !validTunnelNameRe.MatchString(tunnelName) {
		return
	}
	scm, err := mgr.Connect()
	if err != nil {
		return
	}
	defer scm.Disconnect()

	svcName := "AmneziaWGTunnel$" + tunnelName
	s, err := scm.OpenService(svcName)
	if err != nil {
		return
	}
	defer s.Close()
	_, _ = s.Control(svc.Stop)
	waitForServiceStopped(s, 4*time.Second)
	_ = s.Delete()
}

func (m *CoreManager) waitForProcsExit(procs []*managedProc, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	reKillAt := time.Now().Add(400 * time.Millisecond)
	reKilled := false

	for _, p := range procs {
		if p == nil || p.done == nil {
			continue
		}
		for !p.hasExited() {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return
			}
			if !reKilled && time.Now().After(reKillAt) {
				reKilled = true
				for _, q := range procs {
					if q != nil && q.cmd != nil && q.cmd.Process != nil && !q.hasExited() {
						_ = q.cmd.Process.Kill()
					}
				}
			}
			waitStep := 100 * time.Millisecond
			if remaining < waitStep {
				waitStep = remaining
			}
			select {
			case <-p.done:
			case <-time.After(waitStep):
			}
		}
	}
}

func (m *CoreManager) effectiveSettleWait() time.Duration {
	if m.tunSettleWait > 0 {
		return m.tunSettleWait
	}
	return 400 * time.Millisecond
}

func (m *CoreManager) effectiveStableWindow() time.Duration {
	if m.tunStableWindow >= 0 {
		return m.tunStableWindow
	}
	return 300 * time.Millisecond
}

func (m *CoreManager) effectiveRetryDelays() []time.Duration {
	if m.tunRetryDelays != nil {
		return m.tunRetryDelays
	}
	return []time.Duration{500 * time.Millisecond, 900 * time.Millisecond}
}

func (m *CoreManager) waitForTunReleased(tunName string, timeout time.Duration) bool {
	if tunName == "" {
		return true
	}
	existsFn := m.tunExistsFn
	if existsFn == nil {
		existsFn = hasNetworkInterface
	}
	wasPresent := existsFn(tunName)
	deadline := time.Now().Add(timeout)
	for existsFn(tunName) {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(75 * time.Millisecond)
	}
	if wasPresent {
		// Brief grace after the interface disappears from GetAdaptersAddresses so
		// Windows NDIS / IP Helper finishes releasing the unicast IPv4 address object.
		grace := m.effectiveSettleWait()
		if grace > 250*time.Millisecond {
			grace = 250 * time.Millisecond
		}
		time.Sleep(grace)
	}
	return true
}

func (m *CoreManager) ensureTunReadyForStart(tunName string, stoppedPrev bool) {
	if tunName == "" {
		return
	}
	m.waitForTunReleased(tunName, 2*time.Second)

	// If a TUN process was stopped right before this Start() call (either inside
	// Start() itself or milliseconds ago via /core/stop), ensure Windows gets
	// a full settle window (~400ms) to finish releasing WinTUN kernel objects.
	if stoppedPrev || m.lastStoppedHadTun {
		settle := m.effectiveSettleWait()
		if elapsed := time.Since(m.lastStopTime); elapsed >= 0 && elapsed < settle {
			time.Sleep(settle - elapsed)
		}
	}
}

func (m *CoreManager) waitForProcessReady(
	mp *managedProc,
	readyPort int,
	portTimeout time.Duration,
	stableWindow time.Duration,
) error {
	if readyPort > 0 {
		ok, exited := waitForPortOrExit(readyPort, mp.done, portTimeout)
		if exited {
			return fmt.Errorf("процесс %s завершился до открытия порта %d", mp.tag, readyPort)
		}
		if !ok {
			return fmt.Errorf("не открыт локальный порт %d за %v", readyPort, portTimeout)
		}
	}
	if stableWindow > 0 {
		select {
		case <-mp.done:
			return fmt.Errorf("процесс %s завершился сразу после запуска", mp.tag)
		case <-time.After(stableWindow):
		}
	}
	return nil
}

func (m *CoreManager) formatWinTunConflictError(tunName string) error {
	conflictFn := m.ipv4ConflictFn
	if conflictFn == nil {
		conflictFn = findConflictingIPv4Interface
	}
	if conflict := conflictFn(defaultTunIPv4Address, tunName); conflict != "" {
		return fmt.Errorf(
			"Конфликт WinTUN: адрес %s уже занят адаптером '%s'. Проверьте подключения в других сетевых клиентах и повторите попытку.",
			defaultTunIPv4Address,
			conflict,
		)
	}
	return fmt.Errorf(
		"WinTUN интерфейс '%s' не успел освободиться (set ipv4 address: The object already exists). Повторите подключение через пару секунд.",
		tunName,
	)
}

func isWinTunAlreadyExistsError(output string) bool {
	low := strings.ToLower(output)
	return strings.Contains(low, "object already exists") ||
		strings.Contains(low, "file already exists") ||
		(strings.Contains(low, "configure tun interface") && strings.Contains(low, "already exists"))
}

func hasNetworkInterface(name string) bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if strings.EqualFold(iface.Name, name) {
			return true
		}
	}
	return false
}

func findConflictingIPv4Interface(ipv4 string, ignoreIface string) string {
	targetIP := net.ParseIP(ipv4)
	if targetIP == nil {
		return ""
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if ignoreIface != "" && strings.EqualFold(iface.Name, ignoreIface) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && ip.Equal(targetIP) {
				return iface.Name
			}
		}
	}
	return ""
}

func (m *CoreManager) statusLocked() ManagerStatus {
	pids := make([]int, 0, len(m.procs))
	for _, p := range m.procs {
		if p != nil && p.pid > 0 && !p.hasExited() {
			pids = append(pids, p.pid)
		}
	}
	var ksEnabled bool
	var ksBackend string
	var ksFilters int
	if m.killSwitch != nil {
		ksSt := m.killSwitch.Status()
		ksEnabled = ksSt.Enabled
		ksBackend = ksSt.Backend
		ksFilters = ksSt.FilterCount
	}
	return ManagerStatus{
		StrictPrivacy:      m.scope.StrictServer != nil,
		ProtectionVerified: ksEnabled && m.protectionVerified,
		NativeXrayTun:      m.activeCore == "xray" && m.activeTunName == nativeXrayName && len(m.procs) == 1 && len(pids) == 1,
		NativeSession:      m.nativeSession,
		NetworkEpoch:       networkEpoch.Load(),
		RecoverableSession: m.recoverableSession,
		RunToken:           m.runToken,
		Running:            len(pids) > 0 || m.awgTunnel != "",
		CoreType:           m.activeCore,
		PIDs:               pids,
		AwgTunnel:          m.awgTunnel,
		KillSwitch:         ksEnabled,
		KillSwitchBackend:  ksBackend,
		KillSwitchFilters:  ksFilters,
		Elevated:           isProcessElevated(),
		Version:            ServiceVersion,
		LastError:          m.lastError,
	}
}

func copyAwgConfigToProgramData(srcPath string, tunnelName string) (string, error) {
	tunnelsDir := trustedTunnelsDir()
	if err := ensureSecureDir(tunnelsDir, sddlAdminOnlyDir); err != nil {
		return "", err
	}
	data, err := os.ReadFile(srcPath)
	if err != nil {
		return "", err
	}
	sanitized, err := sanitizeAwgConfigContent(string(data))
	if err != nil {
		return "", err
	}
	dstPath := filepath.Join(tunnelsDir, tunnelName+".conf")
	if err := writeFileWithSDDL(dstPath, []byte(sanitized), sddlAdminOnlyDir); err != nil {
		return "", err
	}
	return dstPath, nil
}

func waitForPortOrExit(port int, done <-chan struct{}, timeout time.Duration) (ready bool, exited bool) {
	deadline := time.Now().Add(timeout)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for {
		select {
		case <-done:
			return false, true
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return true, false
		}
		if time.Now().After(deadline) {
			return false, false
		}
		select {
		case <-done:
			return false, true
		case <-time.After(100 * time.Millisecond):
		}
	}
}
