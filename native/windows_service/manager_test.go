//go:build windows

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
)

func TestCoreManagerLogsPreserveCursorAndRejectStaleProducers(t *testing.T) {
	m := NewCoreManager(&KillSwitch{})
	m.runID = 1
	m.activeRunID.Store(m.runID)
	m.AddLog("SING-BOX", "old session line 1")
	m.AddLog("SING-BOX", "old session line 2")

	before := m.LogsSince(0)
	if len(before) != 2 {
		t.Fatalf("expected 2 buffered logs before clear, got %d", len(before))
	}
	lastOldSeq := before[len(before)-1].Seq

	// Stop clears buffered logs from previous sessions while preserving nextSeq.
	m.Stop()
	if got := m.LogsSince(0); len(got) != 0 {
		t.Fatalf("expected 0 buffered logs after Stop(), got %d", len(got))
	}

	// New session logs must keep strictly higher Seq so running UI clients
	// polling with since=lastOldSeq still receive every new entry.
	m.pipeStreamToProc(1, "SING-BOX", strings.NewReader("stale line A\nstale line B\n"), nil)
	m.addLogForRun(1, "SING-BOX", "late crash from previous run")
	m.pipeStreamToProc(2, "XRAY", strings.NewReader("new session line 1\n"), nil)
	afterFromZero := m.LogsSince(0)
	if len(afterFromZero) != 1 {
		t.Fatalf("expected 1 log for fresh client (since=0), got %d", len(afterFromZero))
	}
	if afterFromZero[0].Source != "XRAY" || afterFromZero[0].Seq <= lastOldSeq {
		t.Fatalf("unexpected log after clear: %+v (lastOldSeq=%d)", afterFromZero[0], lastOldSeq)
	}

	m.runToken = testNativeSession
	afterFromCursor, st := m.poll(lastOldSeq)
	if st.RunToken != testNativeSession {
		t.Fatal("log cursor lost the current run")
	}
	if len(afterFromCursor) != 1 || afterFromCursor[0].Message != "new session line 1" {
		t.Fatalf("running client polling since=%d missed new entry: %+v", lastOldSeq, afterFromCursor)
	}
}

func TestIsWinTunAlreadyExistsError(t *testing.T) {
	cases := []struct {
		text string
		want bool
	}{
		{
			text: `FATAL[0000] start service: start inbound: start inbound/tun[tun-in]: configure tun interface: set ipv4 address: The object already exists.`,
			want: true,
		},
		{
			text: `configure tun interface: Cannot create a file when that file already exists.`,
			want: true,
		},
		{
			text: `FATAL[0000] invalid config: missing outbound`,
			want: false,
		},
	}
	for _, tc := range cases {
		if got := isWinTunAlreadyExistsError(tc.text); got != tc.want {
			t.Fatalf("isWinTunAlreadyExistsError(%q) = %v, want %v", tc.text, got, tc.want)
		}
	}
}

func TestWaitForPortOrExitFailsFastOnProcessExit(t *testing.T) {
	done := make(chan struct{})
	go func() {
		time.Sleep(40 * time.Millisecond)
		close(done)
	}()

	start := time.Now()
	ready, exited := waitForPortOrExit(65431, done, 3*time.Second)
	elapsed := time.Since(start)
	if ready || !exited {
		t.Fatalf("expected ready=false, exited=true; got ready=%v exited=%v", ready, exited)
	}
	if elapsed > 600*time.Millisecond {
		t.Fatalf("waitForPortOrExit did not wake up quickly on process exit (%v)", elapsed)
	}
}

func TestStopSynchronouslyWaitsForProcessesAndTunRelease(t *testing.T) {
	m := NewCoreManager(&KillSwitch{})
	var tunChecks atomic.Int32
	m.tunExistsFn = func(name string) bool {
		// Simulate WinTUN adapter staying visible for the first 2 checks (~150ms)
		// before disappearing from Windows IP Helper.
		return tunChecks.Add(1) <= 2
	}
	m.tunSettleWait = 40 * time.Millisecond

	job, err := NewJobObject()
	if err != nil {
		t.Fatalf("NewJobObject failed: %v", err)
	}

	m.mu.Lock()
	m.runID = 1
	m.activeRunID.Store(1)
	proc, err := m.spawnCoreProcess(1, "TUN-PRECORE", "cmd.exe", []string{"/c", "ping", "-n", "15", "127.0.0.1"}, "", nil, job)
	if err != nil {
		m.mu.Unlock()
		job.TerminateAndClose()
		t.Fatalf("spawnCoreProcess failed: %v", err)
	}
	m.job = job
	m.procs = []*managedProc{proc}
	m.activeCore = "xray"
	m.activeTunName = "tros-tun"
	m.mu.Unlock()

	// Stop() MUST wait until child has truly exited AND WinTUN adapter is gone.
	m.Stop()

	if !proc.hasExited() {
		t.Fatalf("Stop() returned before child process exited")
	}
	if checks := tunChecks.Load(); checks < 3 {
		t.Fatalf("Stop() did not wait for WinTUN interface release (checks=%d)", checks)
	}
	st := m.Status()
	if st.Running || len(st.PIDs) != 0 {
		t.Fatalf("expected stopped status after Stop(), got %+v", st)
	}
}

func TestStartTunProcessRetriesOnObjectAlreadyExists(t *testing.T) {
	tmpDir := t.TempDir()
	marker := filepath.Join(tmpDir, "attempt1.done")
	script := filepath.Join(tmpDir, "fake_precore.cmd")
	// Attempt 1 prints the exact sing-box WinTUN collision fatal and exits 1;
	// Attempt 2 stays alive long enough to pass the stability window.
	batch := "@echo off\r\n" +
		"if not exist \"" + marker + "\" (\r\n" +
		"  echo 1 > \"" + marker + "\"\r\n" +
		"  echo FATAL[0000] start service: start inbound: start inbound/tun[tun-in]: configure tun interface: set ipv4 address: The object already exists. 1>&2\r\n" +
		"  exit /b 1\r\n" +
		")\r\n" +
		"ping -n 10 127.0.0.1 >nul\r\n"
	if err := os.WriteFile(script, []byte(batch), 0o755); err != nil {
		t.Fatalf("write batch: %v", err)
	}

	m := NewCoreManager(&KillSwitch{})
	m.tunExistsFn = func(name string) bool { return false }
	m.tunSettleWait = 20 * time.Millisecond
	m.tunRetryDelays = []time.Duration{50 * time.Millisecond, 80 * time.Millisecond}
	m.tunStableWindow = 180 * time.Millisecond

	job, err := NewJobObject()
	if err != nil {
		t.Fatalf("NewJobObject: %v", err)
	}
	defer m.Stop()

	m.mu.Lock()
	m.runID = 1
	m.activeRunID.Store(1)
	m.job = job
	proc, err := m.startTunProcessWithRetry(
		1,
		"TUN-PRECORE",
		"cmd.exe",
		[]string{"/c", script},
		tmpDir,
		nil,
		job,
		0,
		"tros-tun",
		nil,
	)
	if err == nil {
		m.procs = []*managedProc{proc}
		m.activeTunName = "tros-tun"
	}
	m.mu.Unlock()

	if err != nil {
		t.Fatalf("expected retry to recover on attempt 2, got error: %v", err)
	}
	if proc == nil || proc.hasExited() {
		t.Fatalf("expected healthy pre-core process after retry")
	}

	logs := m.LogsSince(0)
	sawRetry := false
	for _, l := range logs {
		if strings.Contains(l.Message, "повторная попытка запуска TUN-PRECORE (2/3)") {
			sawRetry = true
			break
		}
	}
	if !sawRetry {
		t.Fatalf("expected retry log entry, got logs: %+v", logs)
	}
}

func TestStartTunProcessReportsConflictingAdapterAfterRetries(t *testing.T) {
	tmpDir := t.TempDir()
	script := filepath.Join(tmpDir, "always_conflict.cmd")
	batch := "@echo off\r\n" +
		"echo FATAL[0000] start service: start inbound: start inbound/tun[tun-in]: configure tun interface: set ipv4 address: The object already exists. 1>&2\r\n" +
		"exit /b 1\r\n"
	if err := os.WriteFile(script, []byte(batch), 0o755); err != nil {
		t.Fatalf("write batch: %v", err)
	}

	m := NewCoreManager(&KillSwitch{})
	m.tunExistsFn = func(name string) bool { return false }
	m.ipv4ConflictFn = func(ipv4 string, ignoreIface string) string {
		if ipv4 == defaultTunIPv4Address {
			return "tun0"
		}
		return ""
	}
	m.tunSettleWait = 10 * time.Millisecond
	m.tunRetryDelays = []time.Duration{20 * time.Millisecond}
	m.tunStableWindow = 100 * time.Millisecond

	m.mu.Lock()
	m.runID = 1
	m.activeRunID.Store(1)
	_, err := m.startTunProcessWithRetry(
		1,
		"TUN-PRECORE",
		"cmd.exe",
		[]string{"/c", script},
		tmpDir,
		nil,
		nil,
		0,
		"tros-tun",
		nil,
	)
	m.mu.Unlock()

	if err == nil {
		t.Fatalf("expected error after exhausting retries")
	}
	if !strings.Contains(err.Error(), "tun0") || !strings.Contains(err.Error(), "172.19.0.1") {
		t.Fatalf("expected conflict message naming 'tun0' and '172.19.0.1', got: %v", err)
	}
}

func TestUnexpectedCrashLastErrorNoDataRace(t *testing.T) {
	m := NewCoreManager(&KillSwitch{})
	m.tunExistsFn = func(name string) bool { return false }
	m.tunSettleWait = 5 * time.Millisecond

	m.mu.Lock()
	m.runID = 1
	m.activeRunID.Store(1)
	proc, err := m.spawnCoreProcess(1, "XRAY", "cmd.exe", []string{"/c", "exit", "/b", "7"}, "", nil, nil)
	if err != nil {
		m.mu.Unlock()
		t.Fatalf("spawnCoreProcess failed: %v", err)
	}
	m.procs = []*managedProc{proc}
	m.activeCore = "xray"
	m.nativeSession = "crashed-native"
	m.mu.Unlock()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			_ = m.Status()
			time.Sleep(time.Millisecond)
		}
	}()

	select {
	case <-proc.done:
	case <-time.After(3 * time.Second):
		t.Fatalf("child process did not exit in time")
	}
	wg.Wait()

	// Wait briefly for crash handler goroutine to record log & clear state.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := m.Status()
		if !st.Running && strings.Contains(st.LastError, "аварийно завершился") {
			if st.RecoverableSession != "crashed-native" {
				t.Fatal("crash lost the owning native session")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected unexpected crash error in status, got: %+v", m.Status())
}

func TestWindowsSvcHandlerWaitsForReadyBeforeRunning(t *testing.T) {
	allowReady := make(chan struct{})
	ctxCancelled := make(chan struct{})
	h := &windowsSvcHandler{
		port: 20899,
		runFn: func(ctx context.Context, port int, tokenPath string, readyCh chan<- struct{}) error {
			<-allowReady
			close(readyCh)
			<-ctx.Done()
			close(ctxCancelled)
			return nil
		},
	}

	reqCh := make(chan svc.ChangeRequest, 2)
	statusCh := make(chan svc.Status, 8)
	type execResult struct {
		ssec  bool
		errno uint32
	}
	resCh := make(chan execResult, 1)
	go func() {
		ssec, errno := h.Execute(nil, reqCh, statusCh)
		resCh <- execResult{ssec: ssec, errno: errno}
	}()

	first := <-statusCh
	if first.State != svc.StartPending {
		t.Fatalf("expected initial StartPending, got %v", first.State)
	}

	// svc.Running MUST NOT be reported before readyCh is closed.
	select {
	case st := <-statusCh:
		t.Fatalf("reported state %v before server signaled ready", st.State)
	case <-time.After(40 * time.Millisecond):
	}

	close(allowReady)
	second := <-statusCh
	if second.State != svc.Running || second.Accepts&svc.AcceptPowerEvent == 0 {
		t.Fatalf("expected Running with power notifications after ready, got %v", second)
	}
	epoch := networkEpoch.Load()
	reqCh <- svc.ChangeRequest{Cmd: svc.PowerEvent, EventType: 4}
	reqCh <- svc.ChangeRequest{Cmd: svc.PowerEvent, EventType: 18}
	reqCh <- svc.ChangeRequest{Cmd: svc.PowerEvent, EventType: 7}
	reqCh <- svc.ChangeRequest{Cmd: svc.Stop}
	third := <-statusCh
	if third.State != svc.StopPending {
		t.Fatalf("expected StopPending after Stop, got %v", third.State)
	}
	<-ctxCancelled
	if networkEpoch.Load()-epoch != 2 {
		t.Fatal("resume notification was lost or suspend treated as resume")
	}
	res := <-resCh
	if res.ssec || res.errno != 0 {
		t.Fatalf("expected clean exit (false, 0), got (%v, %d)", res.ssec, res.errno)
	}
}

func TestWindowsSvcHandlerReturnsNonZeroOnServerError(t *testing.T) {
	t.Run("startup error before ready", func(t *testing.T) {
		h := &windowsSvcHandler{
			port: 20899,
			runFn: func(ctx context.Context, port int, tokenPath string, readyCh chan<- struct{}) error {
				return errors.New("listen failed: address in use")
			},
		}
		reqCh := make(chan svc.ChangeRequest, 1)
		statusCh := make(chan svc.Status, 8)
		ssec, errno := h.Execute(nil, reqCh, statusCh)
		if !ssec || errno == 0 {
			t.Fatalf("expected non-zero service-specific exit code on startup error, got (%v, %d)", ssec, errno)
		}
		close(statusCh)
		for st := range statusCh {
			if st.State == svc.Running {
				t.Fatalf("must not report svc.Running when startup fails")
			}
		}
	})

	t.Run("runtime error after ready", func(t *testing.T) {
		h := &windowsSvcHandler{
			port: 20899,
			runFn: func(ctx context.Context, port int, tokenPath string, readyCh chan<- struct{}) error {
				close(readyCh)
				return errors.New("unexpected listener failure")
			},
		}
		reqCh := make(chan svc.ChangeRequest, 1)
		statusCh := make(chan svc.Status, 8)
		ssec, errno := h.Execute(nil, reqCh, statusCh)
		if !ssec || errno == 0 {
			t.Fatalf("expected non-zero exit code on runtime error, got (%v, %d)", ssec, errno)
		}
	})
}

func TestSecurityRejectsAppDataAndUntrustedCoreDirectories(t *testing.T) {
	// %APPDATA% MUST NEVER be trusted for SYSTEM execution (P0.1 LPE fix).
	if isTrustedCoreDirectory(`c:\users\alice\appdata\roaming\com.tros\tros\cores`, "sing-box") {
		t.Fatalf("AppData cores directory must NEVER be trusted")
	}
	if isTrustedCoreDirectory(`c:\users\alice\appdata\local\temp\tros\cores`, "xray") {
		t.Fatalf("Temp/AppData directory must NEVER be trusted")
	}
	if !isTrustedCoreDirectory(strings.ToLower(trustedCoresDir()), "sing-box") {
		t.Fatalf("ProgramData\\tros\\cores must be trusted")
	}

	// Verify real Win32 NTFS ACL inspector rejects a user-writable directory.
	userTempDir := t.TempDir()
	err := verifyAdminOnlyACL(userTempDir)
	if !errors.Is(err, ErrForbiddenRequest) {
		t.Fatalf("expected verifyAdminOnlyACL(%q) to reject user-writable dir with ErrForbiddenRequest, got: %v", userTempDir, err)
	}
}

func TestValidateConfigContentAndAwgSanitization(t *testing.T) {
	tmp := t.TempDir()

	// Invalid JSON rejected for sing-box/xray.
	badJSON := filepath.Join(tmp, "bad.json")
	if err := os.WriteFile(badJSON, []byte(`not valid json`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateConfigContent("sing-box", badJSON); !errors.Is(err, ErrForbiddenRequest) {
		t.Fatalf("expected ErrForbiddenRequest for invalid sing-box JSON, got: %v", err)
	}

	// Valid JSON accepted.
	goodJSON := filepath.Join(tmp, "good.json")
	if err := os.WriteFile(goodJSON, []byte(`{"inbounds":[],"outbounds":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateConfigContent("xray", goodJSON); err != nil {
		t.Fatalf("expected valid xray JSON to pass, got: %v", err)
	}

	// Dangerous AmneziaWG directives (PreUp/PostUp/SaveConfig/Table) MUST be rejected.
	for _, directive := range []string{"PreUp = calc.exe", "PostUp = cmd /c whoami", "PreDown = echo 1", "PostDown = echo 2", "SaveConfig = true", "Table = off"} {
		cfg := "[Interface]\nPrivateKey = AAAA\n" + directive + "\n[Peer]\nPublicKey = BBBB\nEndpoint = 1.2.3.4:51820\n"
		if _, err := sanitizeAwgConfigContent(cfg); !errors.Is(err, ErrForbiddenRequest) {
			t.Fatalf("expected %q to be rejected with ErrForbiddenRequest, got: %v", directive, err)
		}
	}

	// Clean AmneziaWG config passes sanitization.
	cleanCfg := "[Interface]\nPrivateKey = AAAA\nAddress = 10.8.0.2/32\nJc = 4\n[Peer]\nPublicKey = BBBB\nEndpoint = 198.51.100.1:51820\nAllowedIPs = 0.0.0.0/0\n"
	out, err := sanitizeAwgConfigContent(cleanCfg)
	if err != nil {
		t.Fatalf("expected clean AWG config to pass, got: %v", err)
	}
	if !strings.Contains(out, "[Interface]") || !strings.Contains(out, "[Peer]") {
		t.Fatalf("sanitized AWG config missing sections: %q", out)
	}
}

func TestInstallerStalledServer(t *testing.T) {
	for _, step := range []string{"headers", "body", "cancel"} {
		t.Run(step, func(t *testing.T) {
			// A local server deliberately stops responding. No request goes to
			// GitHub, Wintun or the user's running Windows service.
			started := make(chan struct{})
			disconnected := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if step == "body" {
					_, _ = w.Write([]byte("partial"))
					w.(http.Flusher).Flush()
				}
				close(started)
				<-r.Context().Done()
				close(disconnected)
			}))
			defer server.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			installer := NewCoreInstaller(nil)
			installer.idleTimeout = 150 * time.Millisecond
			if step == "cancel" {
				installer.idleTimeout = time.Minute
				go func() {
					select {
					case <-started:
						cancel()
					case <-ctx.Done():
					}
				}()
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := installer.fetch(req)
			if err == nil {
				_, err = io.ReadAll(resp.Body)
				resp.Body.Close()
			}
			if err == nil || errors.Is(ctx.Err(), context.DeadlineExceeded) {
				t.Fatalf("Expected prompt interruption, got %v (parent %v)", err, ctx.Err())
			}
			if step != "cancel" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Stalled %s was not identified as a timeout: %v", step, err)
			}
			select {
			case <-disconnected:
			case <-time.After(time.Second):
				t.Fatal("Install left an active download behind")
			}
		})
	}
}

func TestInstallerSecurityGuards(t *testing.T) {
	// URL allowlist check.
	goodURL, _ := url.Parse("https://objects.githubusercontent.com/release/sing-box.zip")
	if !isAllowedDownloadURL(goodURL) {
		t.Fatalf("expected objects.githubusercontent.com HTTPS URL to be allowed")
	}
	badHTTP, _ := url.Parse("http://github.com/SagerNet/sing-box")
	if isAllowedDownloadURL(badHTTP) {
		t.Fatalf("plaintext HTTP download URL must be rejected")
	}
	badHost, _ := url.Parse("https://evil.example.com/sing-box.zip")
	if isAllowedDownloadURL(badHost) {
		t.Fatalf("untrusted download host must be rejected")
	}

	// Checksum parsing for Xray .dgst and GNU sha256sum.
	const sampleHash = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
	if got := parseChecksumText("MD5= 1234\nSHA2-256= "+sampleHash+"\n", "Xray-windows-64.zip"); got != sampleHash {
		t.Fatalf("parseChecksumText(.dgst) = %q, want %q", got, sampleHash)
	}
	if got := parseChecksumText(sampleHash+"  sing-box-1.14.0-windows-amd64.zip\n", "sing-box-1.14.0-windows-amd64.zip"); got != sampleHash {
		t.Fatalf("parseChecksumText(checksums.txt) = %q, want %q", got, sampleHash)
	}

	// Zip-Slip rejection test.
	tmp := t.TempDir()
	evilZip := filepath.Join(tmp, "evil.zip")
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("../pwned.exe")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("MZevil"))
	_ = zw.Close()
	if err := os.WriteFile(evilZip, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := extractAllowedFromZip(evilZip, tmp, func(string) (string, bool) { return "sing-box.exe", true }); !errors.Is(err, ErrForbiddenRequest) {
		t.Fatalf("expected Zip-Slip archive to fail with ErrForbiddenRequest, got: %v", err)
	}

	// HTTP /core/install auth & coreType allowlist check.
	ks := &KillSwitch{}
	m := NewCoreManager(ks)
	inst := NewCoreInstaller(m)
	handler := buildMux(m, ks, inst, "secret-token")

	// Missing token -> 401
	reqUnauth := httptest.NewRequest(http.MethodPost, "/core/install", strings.NewReader(`{"coreType":"sing-box"}`))
	recUnauth := httptest.NewRecorder()
	handler.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", recUnauth.Code)
	}

	// Unknown coreType with valid token -> 403
	reqBad := httptest.NewRequest(http.MethodPost, "/core/install", strings.NewReader(`{"coreType":"cmd.exe"}`))
	reqBad.Header.Set("X-Tros-Token", "secret-token")
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unsupported coreType, got %d (%s)", recBad.Code, recBad.Body.String())
	}
}

func TestAwgTransferAndStaleTunnelCleanup(t *testing.T) {
	tmp := t.TempDir()
	stateFile := filepath.Join(tmp, "awg_tunnel.state")
	confFile := filepath.Join(tmp, "tros_awg.conf")
	if err := os.WriteFile(confFile, []byte("[Interface]\n[Peer]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := awgTunnelState{
		TunnelName:   "tros_awg",
		BinaryPath:   filepath.Join(tmp, "untrusted_amneziawg.exe"), // untrusted -> should NOT execute
		SafeConfPath: confFile,
	}
	raw, _ := json.Marshal(st)
	if err := os.WriteFile(stateFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	m := NewCoreManager(&KillSwitch{})
	m.awgStateFilePath = stateFile
	var removed []string
	m.removeAwgServiceFn = func(tunnel string) { removed = append(removed, tunnel) }
	invokedUntrusted := false
	m.awgCmdRunnerFn = func(ctx context.Context, binary string, args ...string) ([]byte, error) {
		invokedUntrusted = true
		return nil, nil
	}

	var logged string
	m.RecoverStaleAwgTunnel(func(msg string) { logged = msg })

	if len(removed) != 1 || removed[0] != st.TunnelName {
		t.Fatalf("unexpected recovery request: %v", removed)
	}
	if invokedUntrusted {
		t.Fatalf("RecoverStaleAwgTunnel must not execute an untrusted binary path")
	}
	if !strings.Contains(logged, "tros_awg") {
		t.Fatalf("expected recovery log naming tros_awg, got %q", logged)
	}
	if _, err := os.Stat(stateFile); !os.IsNotExist(err) {
		t.Fatalf("expected stale awg_tunnel.state to be deleted")
	}
	if _, err := os.Stat(confFile); !os.IsNotExist(err) {
		t.Fatalf("expected stale conf file to be deleted")
	}

	// All traffic readings are synthetic. A failed query must not look like
	// a fresh session with zero counters and double-count the next sample.
	m.awgTunnel, m.awgBinary = st.TunnelName, filepath.Join(tmp, "amneziawg.exe")
	if err := os.WriteFile(filepath.Join(tmp, "awg.exe"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		reply     string
		switchRun bool
		want      AwgTransferStats
	}{
		{"peer\t2\t4\nother\t3\t5\n", false, AwgTransferStats{Active: true, RxBytes: 5, TxBytes: 9}},
		{"peer\t2\t4\nother\t3\t?\n", false, AwgTransferStats{Active: true, Unavailable: true}},
		{"", false, AwgTransferStats{Active: true, Unavailable: true}},
		{"peer\t2\t4\n", true, AwgTransferStats{}},
	} {
		m.awgCmdRunnerFn = func(context.Context, string, ...string) ([]byte, error) {
			if tc.switchRun {
				m.runID++
			}
			return []byte(tc.reply), nil
		}
		if got := m.AwgTransfer(); got != tc.want {
			t.Fatalf("unexpected transfer sample: got %+v, want %+v", got, tc.want)
		}
	}
	m.tunExistsFn = func(string) bool { return false }
	m.awgCmdRunnerFn = func(context.Context, string, ...string) ([]byte, error) {
		if !m.awgTransition || m.Status().Running {
			t.Fatal("uninstall not isolated")
		}
		return nil, nil
	}
	m.Stop()
	if m.awgTransition {
		t.Fatal("transition not released after AWG stop")
	}
}

func TestWriteTokenWithACLCleanAtomicWrite(t *testing.T) {
	tmp := t.TempDir()
	tokPath := filepath.Join(tmp, "service.token")
	const expected = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := writeTokenWithACL(tokPath, expected); err != nil {
		t.Fatalf("writeTokenWithACL failed: %v", err)
	}
	got, err := os.ReadFile(tokPath)
	if err != nil {
		t.Fatalf("read token: %v", err)
	}
	if string(got) != expected {
		t.Fatalf("token mismatch: got %q, want %q", string(got), expected)
	}
}
