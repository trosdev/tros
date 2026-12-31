//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	ServiceName        = "TrosVpnService"
	ServiceDisplayName = "tros Traffic Routing Service"
	ServiceDescription = "Manages routing engines, network tunnels and Kill Switch filters for the tros network client on Windows."
	ServiceVersion     = "1.7.0"
	DefaultPort        = 20899
)

var (
	kernel32ServiceDLL = windows.NewLazySystemDLL("kernel32.dll")
	procGetConsoleWnd  = kernel32ServiceDLL.NewProc("GetConsoleWindow")
	procAllocConsole   = kernel32ServiceDLL.NewProc("AllocConsole")
)

// ensureServiceConsole allocates a hidden Session 0 console when running as a
// Windows Service without one so GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid)
// can gracefully signal routing engine process groups before fallback JobObject kill.
func ensureServiceConsole() {
	wnd, _, _ := procGetConsoleWnd.Call()
	if wnd == 0 {
		_, _, _ = procAllocConsole.Call()
	}
}

type killSwitchRequest struct {
	Enabled      bool     `json:"enabled"`
	AllowLan     bool     `json:"allowLan"`
	BootstrapDns []string `json:"bootstrapDns,omitempty"`
}

func defaultTokenPath() string {
	programData := os.Getenv("ProgramData")
	if programData == "" {
		programData = `C:\ProgramData`
	}
	return filepath.Join(programData, "tros", "service.token")
}

func initToken(tokenPath string) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := hex.EncodeToString(buf)
	if err := writeTokenWithACL(tokenPath, token); err != nil {
		return "", err
	}
	return token, nil
}

func buildMux(manager *CoreManager, ks *KillSwitch, installer *CoreInstaller, token string) http.Handler {
	mux := http.NewServeMux()

	requireAuth := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			got := r.Header.Get("X-Tros-Token")
			if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			next(w, r)
		}
	}

	diagnostics := new(diagnosticSampler)
	mux.HandleFunc("POST /diagnostics/sample", requireAuth(diagnostics.handler(manager)))
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, manager.Status())
	})

	mux.HandleFunc("POST /core/start", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		var req StartCoreRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
			return
		}
		st, err := manager.Start(req)
		if err != nil {
			manager.AddLog("SERVICE", "Ошибка запуска ядра: "+err.Error())
			code := http.StatusInternalServerError
			if errors.Is(err, ErrForbiddenRequest) {
				code = http.StatusForbidden
			}
			writeJSON(w, code, map[string]string{"error": err.Error()})
			return
		}
		if r.Context().Err() != nil {
			if req.nativeXray() {
				manager.stopNativeXray(req.NativeSession, 0)
			} else if req.RunToken != "" {
				manager.stopRun(req.RunToken)
			}
			return
		}
		writeJSON(w, http.StatusOK, st)
	}))

	mux.HandleFunc("POST /core/stop-native-xray", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Session string `json:"nativeSession"`
			PID     int    `json:"pid"`
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil || !nativeSessionID.MatchString(req.Session) || req.PID < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid native session"})
			return
		}
		writeJSON(w, http.StatusOK, manager.stopNativeXray(req.Session, req.PID))
	}))

	mux.HandleFunc("POST /core/stop", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			RunToken string `json:"runToken"`
		}
		if r.ContentLength != 0 && json.NewDecoder(r.Body).Decode(&req) != nil ||
			req.RunToken != "" && !nativeSessionID.MatchString(req.RunToken) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid stop request"})
			return
		}
		manager.stopRun(req.RunToken)
		writeJSON(w, http.StatusOK, manager.Status())
	}))

	mux.HandleFunc("POST /core/install", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		var req InstallCoreRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
			return
		}
		if installer == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "installer unavailable"})
			return
		}
		res, err := installer.Install(r.Context(), req.CoreType)
		if err != nil {
			manager.AddLog("INSTALLER", "Ошибка установки доверенного ядра: "+err.Error())
			code := http.StatusInternalServerError
			if errors.Is(err, context.DeadlineExceeded) {
				code = http.StatusGatewayTimeout
			} else if errors.Is(err, ErrForbiddenRequest) {
				code = http.StatusForbidden
			}
			writeJSON(w, code, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, res)
	}))

	mux.HandleFunc("POST /killswitch", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		var req killSwitchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
			return
		}
		if req.Enabled {
			if err := manager.applyKillSwitch(req, true); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
		} else {
			if err := manager.applyKillSwitch(req, false); err != nil {
				writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
				return
			}
		}
		writeJSON(w, http.StatusOK, manager.Status())
	}))

	mux.HandleFunc("POST /killswitch/enable", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		var req killSwitchRequest
		if r.Body != nil && r.ContentLength != 0 {
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
				return
			}
		}
		if err := manager.applyKillSwitch(req, true); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, manager.Status())
	}))

	mux.HandleFunc("POST /killswitch/disable", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if err := manager.applyKillSwitch(killSwitchRequest{}, false); err != nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, manager.Status())
	}))

	mux.HandleFunc("GET /killswitch/status", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, ks.Status())
	}))

	mux.HandleFunc("GET /awg/transfer", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, manager.AwgTransfer())
	}))

	mux.HandleFunc("GET /logs", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
		logs, status := manager.poll(since)
		writeJSON(w, http.StatusOK, map[string]any{"logs": logs, "status": status})
	}))

	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func runServer(ctx context.Context, port int, tokenPath string, readyCh chan<- struct{}) error {
	if isProcessElevated() {
		if err := ensureAllTrustedDirs(); err != nil {
			return fmt.Errorf("harden trusted dirs: %w", err)
		}
	}

	token, err := initToken(tokenPath)
	if err != nil {
		return fmt.Errorf("init token: %w", err)
	}

	ks := &KillSwitch{}
	manager := NewCoreManager(ks)
	installer := NewCoreInstaller(manager)
	// Boot-time crash recovery: heal any stale Kill Switch firewall block and
	// remove any orphan AmneziaWG tunnel service left behind by a crash/reboot.
	ks.RecoverIfDirty(func(m string) { manager.AddLog("RECOVERY", m) })
	manager.RecoverStaleAwgTunnel(func(m string) { manager.AddLog("RECOVERY", m) })
	manager.AddLog("SERVICE", fmt.Sprintf("tros-service v%s запущен на 127.0.0.1:%d (elevated=%v)", ServiceVersion, port, isProcessElevated()))

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return fmt.Errorf("listen 127.0.0.1:%d: %w", port, err)
	}

	srv := &http.Server{
		Handler:           buildMux(manager, ks, installer, token),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	if readyCh != nil {
		close(readyCh)
	}

	select {
	case <-ctx.Done():
	case err := <-errCh:
		if err != nil {
			manager.Stop()
			ks.Disable(nil)
			return err
		}
	}

	// Guaranteed clean teardown: stop active cores & restore Windows Firewall.
	manager.Stop()
	ks.Disable(nil)
	shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
	return nil
}

type windowsSvcHandler struct {
	port      int
	tokenPath string
	runFn     func(ctx context.Context, port int, tokenPath string, readyCh chan<- struct{}) error
}

func (h *windowsSvcHandler) Execute(args []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPowerEvent
	s <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runner := h.runFn
	if runner == nil {
		runner = runServer
	}

	readyCh := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- runner(ctx, h.port, h.tokenPath, readyCh)
	}()

	started := false
	for !started {
		select {
		case <-readyCh:
			started = true
		case err := <-done:
			s <- svc.Status{State: svc.StopPending}
			if err != nil {
				return true, 1
			}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				s <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending}
				cancel()
				err := <-done
				if err != nil {
					return true, 1
				}
				return false, 0
			}
		}
	}

	s <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	for {
		select {
		case err := <-done:
			s <- svc.Status{State: svc.StopPending}
			if err != nil {
				return true, 1
			}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.PowerEvent:
				// PBT_APMRESUMEAUTOMATIC and PBT_APMRESUMESUSPEND.
				if c.EventType == 18 || c.EventType == 7 {
					networkEpoch.Add(1)
				}
			case svc.Interrogate:
				s <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending}
				cancel()
				err := <-done
				if err != nil {
					return true, 1
				}
				return false, 0
			}
		}
	}
}

func copyFileOverwrite(srcPath, dstPath string) error {
	if err := ensureSecureDir(filepath.Dir(dstPath), sddlTrustedCoresDir); err != nil {
		return err
	}
	data, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	var lastErr error
	for attempt := 0; attempt < 15; attempt++ {
		if err := writeFileWithSDDL(dstPath, data, sddlTrustedCoresDir); err == nil {
			return nil
		} else {
			lastErr = err
		}
		time.Sleep(150 * time.Millisecond)
	}
	return lastErr
}

func waitForServiceStopped(s *mgr.Service, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil || st.State == svc.Stopped {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func installService(targetPath string) error {
	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	exePath, err = filepath.Abs(exePath)
	if err != nil {
		return err
	}

	if err := ensureAllTrustedDirs(); err != nil {
		return fmt.Errorf("harden ProgramData\\tros directories: %w", err)
	}

	// Always stage tros-service.exe into admin-protected C:\ProgramData\tros\service
	// unless an explicit non-AppData target path was requested.
	installPath := filepath.Join(trustedServiceDir(), "tros-service.exe")
	if targetPath != "" {
		absTarget, err := filepath.Abs(filepath.Clean(targetPath))
		if err != nil {
			return fmt.Errorf("invalid target path: %w", err)
		}
		if !isUserProfileAppDataPath(strings.ToLower(absTarget)) {
			installPath = absTarget
		}
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM (run as admin): %w", err)
	}
	defer m.Disconnect()

	if existing, err := m.OpenService(ServiceName); err == nil {
		_, _ = existing.Control(svc.Stop)
		waitForServiceStopped(existing, 5*time.Second)
		_ = existing.Delete()
		_ = existing.Close()
		time.Sleep(400 * time.Millisecond)
	}

	if filepath.Clean(installPath) != filepath.Clean(exePath) {
		if err := copyFileOverwrite(exePath, installPath); err != nil {
			return fmt.Errorf("stage service binary to %s: %w", installPath, err)
		}
	}

	s, err := m.CreateService(ServiceName, installPath, mgr.Config{
		DisplayName: ServiceDisplayName,
		Description: ServiceDescription,
		StartType:   mgr.StartAutomatic,
	})
	if err != nil {
		return fmt.Errorf("CreateService: %w", err)
	}
	defer s.Close()

	// Recover from a crash only. Dynamic WFP filters expire when the
	// service dies; the GUI must re-verify before starting any session.
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.NoAction},
	}, 3600); err != nil {
		fmt.Printf("Service recovery unavailable: %v\n", err)
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("Start service: %w", err)
	}
	fmt.Printf("TrosVpnService v%s installed and started (%s).\n", ServiceVersion, installPath)
	return nil
}

func uninstallService() error {
	// Always ensure firewall rules are restored even if service was stopped.
	ks := &KillSwitch{}
	ks.Disable(nil)

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM (run as admin): %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		fmt.Println("TrosVpnService is not installed.")
		return nil
	}
	defer s.Close()

	_, _ = s.Control(svc.Stop)
	waitForServiceStopped(s, 5*time.Second)
	if err := s.Delete(); err != nil {
		return fmt.Errorf("DeleteService: %w", err)
	}
	fmt.Println("TrosVpnService stopped and removed.")
	return nil
}

func main() {
	port := flag.Int("port", DefaultPort, "IPC loopback TCP port")
	tokenFile := flag.String("token-file", defaultTokenPath(), "Path to IPC auth token file")
	targetPath := flag.String("target", "", "Optional target path to stage tros-service.exe during install")
	flag.Parse()

	sub := ""
	if flag.NArg() > 0 {
		sub = flag.Arg(0)
	}

	switch sub {
	case "install":
		if err := installService(*targetPath); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	case "uninstall":
		if err := uninstallService(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	case "run":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := runServer(ctx, *port, *tokenFile, nil); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	inService, err := svc.IsWindowsService()
	if err == nil && inService {
		ensureServiceConsole()
		if err := svc.Run(ServiceName, &windowsSvcHandler{
			port:      *port,
			tokenPath: *tokenFile,
		}); err != nil {
			os.Exit(1)
		}
		return
	}

	// Default interactive fallback when double-clicked or run directly.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runServer(ctx, *port, *tokenFile, nil); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
