//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// Strict protected NTFS DACLs (D:PAI disables weak inherited ProgramData ACEs):
	// - SY = NT AUTHORITY\SYSTEM (Full Access)
	// - BA = BUILTIN\Administrators (Full Access)
	// - BU = BUILTIN\Users (Read & Execute ONLY where desktop tros.exe needs read access)
	// - IU = Interactive Users (Read-only for IPC token)
	sddlTrosRootDir     = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FRFX;;;BU)"
	sddlTrustedCoresDir = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)"
	sddlAdminOnlyDir    = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	sddlServiceToken    = "D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;IU)"

	maxConfigFileBytes = 16 * 1024 * 1024 // 16 MiB safety bound

	fileDeleteChild   uint32 = 0x00000040
	aceTypeAllow      byte   = 0x00
	aceFlagInheritOnly byte  = 0x08

	dangerousWriteMask uint32 = windows.FILE_WRITE_DATA |
		windows.FILE_APPEND_DATA |
		windows.FILE_WRITE_EA |
		windows.FILE_WRITE_ATTRIBUTES |
		fileDeleteChild |
		windows.DELETE |
		windows.WRITE_DAC |
		windows.WRITE_OWNER |
		windows.GENERIC_WRITE |
		windows.GENERIC_ALL
)

var (
	advapi32DLL = windows.NewLazySystemDLL("advapi32.dll")
	procGetAce  = advapi32DLL.NewProc("GetAce")

	validTunnelNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

	allowedBinariesByCore = map[string]map[string]bool{
		"sing-box": {
			"sing-box.exe": true,
		},
		"xray": {
			"xray.exe": true,
		},
		"mihomo": {
			"mihomo.exe": true,
		},
		"amneziawg": {
			"amneziawg.exe":    true,
			"amneziawg-go.exe": true,
		},
	}

	allowedEnvKeys = map[string]bool{
		"XRAY_LOCATION_ASSET":  true,
		"XRAY_LOCATION_CONFIG": true,
	}

	dangerousAwgDirectives = map[string]bool{
		"preup":      true,
		"postup":     true,
		"predown":    true,
		"postdown":   true,
		"saveconfig": true,
		"table":      true,
	}

	// Privileged Windows SIDs permitted to hold write/owner rights on trusted core dirs/binaries.
	trustedAdminSIDs = map[string]bool{
		"S-1-5-18":     true, // NT AUTHORITY\SYSTEM
		"S-1-5-32-544": true, // BUILTIN\Administrators
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": true, // NT SERVICE\TrustedInstaller
	}

	// Optional hook used by unit tests to force ACL checks even when `go test` runs non-elevated.
	forceStrictACLCheckForTest bool
	aclCheckOverrideForTest    func(path string) error
)

// ErrForbiddenRequest indicates a security policy rejection (mapped to HTTP 403).
var ErrForbiddenRequest = errors.New("forbidden")

func forbiddenf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrForbiddenRequest, fmt.Sprintf(format, args...))
}

func defaultProgramDataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Clean(pd)
}

func defaultTrosRootDir() string {
	return filepath.Join(defaultProgramDataDir(), "tros")
}

func trustedCoresDir() string {
	return filepath.Join(defaultTrosRootDir(), "cores")
}

func trustedServiceDir() string {
	return filepath.Join(defaultTrosRootDir(), "service")
}

func trustedTunnelsDir() string {
	return filepath.Join(defaultTrosRootDir(), "tunnels")
}

func trustedStateDir() string {
	return filepath.Join(defaultTrosRootDir(), "state")
}

func isReparsePoint(path string) bool {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	attrs, err := windows.GetFileAttributes(p16)
	if err != nil {
		return false
	}
	return (attrs & windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

func applyProtectedSDDL(path string, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("parse SDDL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("extract DACL: %w", err)
	}
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}

// ensureSecureDir creates dir (rejecting symlinks/junctions) and locks down
// its NTFS DACL when running elevated (SYSTEM / Administrators).
func ensureSecureDir(dir string, sddl string) error {
	abs, err := filepath.Abs(filepath.Clean(dir))
	if err != nil {
		return err
	}
	if _, statErr := os.Lstat(abs); statErr == nil && isReparsePoint(abs) {
		return forbiddenf("directory %q is a symlink or junction", abs)
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return err
	}
	if isReparsePoint(abs) {
		return forbiddenf("directory %q resolved to a symlink or junction", abs)
	}
	if isProcessElevated() && sddl != "" {
		if err := applyProtectedSDDL(abs, sddl); err != nil {
			return fmt.Errorf("harden directory %s ACL: %w", abs, err)
		}
	}
	return nil
}

// ensureAllTrustedDirs creates and locks down all privileged C:\ProgramData\tros\*
// directories on service install/startup so non-admins can never plant symlinks or files.
func ensureAllTrustedDirs() error {
	if err := ensureSecureDir(defaultTrosRootDir(), sddlTrosRootDir); err != nil {
		return err
	}
	if err := ensureSecureDir(trustedCoresDir(), sddlTrustedCoresDir); err != nil {
		return err
	}
	if err := ensureSecureDir(trustedServiceDir(), sddlTrustedCoresDir); err != nil {
		return err
	}
	if err := ensureSecureDir(trustedTunnelsDir(), sddlAdminOnlyDir); err != nil {
		return err
	}
	if err := ensureSecureDir(trustedStateDir(), sddlAdminOnlyDir); err != nil {
		return err
	}
	return nil
}

// atomicReplaceFile moves srcPath onto dstPath atomically using Win32 MoveFileExW
// (MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) without a delete window.
func atomicReplaceFile(srcPath, dstPath string) error {
	src16, err := windows.UTF16PtrFromString(srcPath)
	if err != nil {
		return err
	}
	dst16, err := windows.UTF16PtrFromString(dstPath)
	if err != nil {
		return err
	}
	const flags = windows.MOVEFILE_REPLACE_EXISTING | windows.MOVEFILE_WRITE_THROUGH
	return windows.MoveFileEx(src16, dst16, flags)
}

// writeFileWithSDDL creates a file with the target SECURITY_DESCRIPTOR from the
// moment of creation (eliminating TOCTOU between CreateFile and SetNamedSecurityInfo),
// refusing to follow reparse points, and atomically moves it to dstPath.
func writeFileWithSDDL(dstPath string, data []byte, sddl string) error {
	dir := filepath.Dir(dstPath)
	if isReparsePoint(dir) {
		return forbiddenf("parent directory %q is a symlink/junction", dir)
	}
	if _, err := os.Lstat(dstPath); err == nil && isReparsePoint(dstPath) {
		return forbiddenf("target file %q is a symlink/junction", dstPath)
	}

	tmpPath := fmt.Sprintf("%s.%d.tmp", dstPath, os.Getpid())
	_ = os.Remove(tmpPath)

	var sa *windows.SecurityAttributes
	if isProcessElevated() && sddl != "" {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			return fmt.Errorf("parse SDDL: %w", err)
		}
		sa = &windows.SecurityAttributes{
			Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
			SecurityDescriptor: sd,
			InheritHandle:      0,
		}
	}

	tmp16, err := windows.UTF16PtrFromString(tmpPath)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(
		tmp16,
		windows.GENERIC_WRITE,
		0, // exclusive during write
		sa,
		windows.CREATE_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return fmt.Errorf("CreateFile(%s): %w", tmpPath, err)
	}

	writeErr := writeAllToHandle(h, data)
	closeErr := windows.CloseHandle(h)
	if writeErr != nil {
		_ = os.Remove(tmpPath)
		return writeErr
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return closeErr
	}

	if err := atomicReplaceFile(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}

	// Belt-and-suspenders: ensure protected DACL is applied on the final destination.
	if isProcessElevated() && sddl != "" {
		_ = applyProtectedSDDL(dstPath, sddl)
	}
	return nil
}

func writeAllToHandle(h windows.Handle, data []byte) error {
	for len(data) > 0 {
		var written uint32
		if err := windows.WriteFile(h, data, &written, nil); err != nil {
			return err
		}
		data = data[written:]
	}
	return nil
}

// writeTokenWithACL hardens the parent ProgramData\tros directory first, then
// creates the 256-bit IPC token with its protected NTFS DACL atomically from
// birth (zero TOCTOU window) so only SYSTEM, Administrators, and Interactive
// Users (read-only) can access it.
func writeTokenWithACL(tokenPath string, token string) error {
	absToken, err := filepath.Abs(filepath.Clean(tokenPath))
	if err != nil {
		return err
	}
	dir := filepath.Dir(absToken)

	// If writing inside C:\ProgramData\tros, lock down the directory BEFORE creating any file.
	rootLow := strings.ToLower(defaultTrosRootDir())
	dirLow := strings.ToLower(dir)
	if dirLow == rootLow || strings.HasPrefix(dirLow, rootLow+`\`) {
		if err := ensureSecureDir(defaultTrosRootDir(), sddlTrosRootDir); err != nil {
			return err
		}
		if dirLow != rootLow {
			if err := ensureSecureDir(dir, sddlTrosRootDir); err != nil {
				return err
			}
		}
	} else {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}

	return writeFileWithSDDL(absToken, []byte(token), sddlServiceToken)
}

type winAceHeader struct {
	AceType  byte
	AceFlags byte
	AceSize  uint16
}

// verifyAdminOnlyACL inspects the live Windows NTFS Security Descriptor (owner +
// DACL) of path and rejects any file or directory that is owned by or writable by
// non-administrative principals (e.g. Users, Everyone, Authenticated Users, or
// an unprivileged user account).
func verifyAdminOnlyACL(path string) error {
	if aclCheckOverrideForTest != nil {
		return aclCheckOverrideForTest(path)
	}

	sd, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return forbiddenf("cannot read NTFS ACL of %q: %v", path, err)
	}

	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return forbiddenf("cannot verify NTFS owner of %q", path)
	}
	ownerStr := owner.String()
	if !trustedAdminSIDs[ownerStr] {
		return forbiddenf("untrusted NTFS owner %s on %q (must be SYSTEM/Administrators/TrustedInstaller)", ownerStr, path)
	}

	dacl, defaulted, err := sd.DACL()
	if err != nil || dacl == nil {
		// A NULL DACL grants full access to Everyone!
		return forbiddenf("missing or NULL DACL on %q (defaulted=%v)", path, defaulted)
	}

	info, _ := os.Stat(path)
	isDir := info != nil && info.IsDir()

	for i := uint16(0); i < dacl.AceCount; i++ {
		var acePtr unsafe.Pointer
		r1, _, callErr := procGetAce.Call(
			uintptr(unsafe.Pointer(dacl)),
			uintptr(i),
			uintptr(unsafe.Pointer(&acePtr)),
		)
		if r1 == 0 || acePtr == nil {
			return forbiddenf("failed to inspect ACE #%d on %q: %v", i, path, callErr)
		}

		hdr := (*winAceHeader)(acePtr)
		if hdr.AceType != aceTypeAllow {
			continue
		}
		mask := *(*uint32)(unsafe.Add(acePtr, 4))
		if (mask & dangerousWriteMask) == 0 {
			continue
		}

		sid := (*windows.SID)(unsafe.Add(acePtr, 8))
		sidStr := sid.String()
		if trustedAdminSIDs[sidStr] {
			continue
		}
		// Standard Windows Program Files folders have an INHERIT_ONLY ACE for
		// CREATOR OWNER (S-1-3-0); on a dir where non-admins cannot create files,
		// only admins can ever trigger CREATOR OWNER. Reject it if NOT inherit-only.
		if isDir && sidStr == "S-1-3-0" && (hdr.AceFlags&aceFlagInheritOnly) != 0 {
			continue
		}
		return forbiddenf("non-admin SID %s has write permission (0x%08x) on %q", sidStr, mask, path)
	}

	return nil
}

// isUserProfileAppDataPath returns true for any path under a user's AppData or Temp folder.
func isUserProfileAppDataPath(dirLower string) bool {
	return strings.Contains(dirLower, `\appdata\`) ||
		strings.Contains(dirLower, `\windows\temp`) ||
		strings.Contains(dirLower, `\temp\`)
}

// isTrustedCoreBinary ensures a binary path:
//  1. Is an absolute clean path without traversal.
//  2. Resolves symlinks/junctions via filepath.EvalSymlinks so NTFS reparse points
//     cannot escape trusted directories.
//  3. Has an exact allowed executable filename for the given coreType.
//  4. Resides strictly in a trusted directory (ProgramData\tros\cores, Program Files\tros\cores,
//     Program Files\AmneziaWG for amneziawg, or exeDir when not inside AppData/Temp).
//     User-writable %APPDATA% is NEVER trusted.
//  5. When running elevated (SYSTEM / Admin), passes strict NTFS Owner + DACL verification
//     on both the parent directory and the executable binary itself.
func isTrustedCoreBinary(coreType string, binPath string) (string, error) {
	allowedNames, ok := allowedBinariesByCore[coreType]
	if !ok {
		return "", forbiddenf("unsupported coreType %q", coreType)
	}
	if strings.TrimSpace(binPath) == "" {
		return "", forbiddenf("empty binary path")
	}
	if strings.Contains(binPath, "..") {
		return "", forbiddenf("path traversal in binary path")
	}

	abs, err := filepath.Abs(filepath.Clean(binPath))
	if err != nil {
		return "", forbiddenf("invalid binary path: %v", err)
	}

	// Verify requested file exists before EvalSymlinks so missing binaries return
	// a clear not-found error instead of a generic symlink failure.
	if _, err := os.Lstat(abs); err != nil {
		return "", fmt.Errorf("binary not found: %s", abs)
	}

	// Resolve all NTFS symlinks and directory junctions to canonical target path.
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", forbiddenf("failed to resolve binary symlinks: %v", err)
	}
	resolved, err = filepath.Abs(filepath.Clean(resolved))
	if err != nil {
		return "", forbiddenf("invalid resolved binary path: %v", err)
	}

	base := strings.ToLower(filepath.Base(resolved))
	if !allowedNames[base] {
		return "", forbiddenf("binary %q is not allowed for core %q", base, coreType)
	}

	info, err := os.Stat(resolved)
	if err != nil || info.IsDir() {
		return "", fmt.Errorf("binary not found: %s", resolved)
	}

	resolvedDir := filepath.Clean(filepath.Dir(resolved))
	dirLower := strings.ToLower(resolvedDir)
	if !isTrustedCoreDirectory(dirLower, coreType) {
		return "", forbiddenf("binary directory %q is not trusted (expected %s)", resolvedDir, trustedCoresDir())
	}

	// When running elevated (NT AUTHORITY\SYSTEM / Admin), verify both directory
	// and executable have admin-only NTFS owner and write ACLs.
	if isProcessElevated() || forceStrictACLCheckForTest {
		if err := verifyAdminOnlyACL(resolvedDir); err != nil {
			return "", err
		}
		if err := verifyAdminOnlyACL(resolved); err != nil {
			return "", err
		}
	}

	return resolved, nil
}

func isTrustedCoreDirectory(dirLower string, coreType string) bool {
	// Never trust user-writable AppData or Temp folders under any circumstance.
	if isUserProfileAppDataPath(dirLower) {
		return false
	}

	// 1. Canonical admin-protected ProgramData\tros\cores
	if dirLower == strings.ToLower(trustedCoresDir()) {
		return true
	}

	// 2. Standard Program Files locations
	for _, envName := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
		pf := os.Getenv(envName)
		if pf == "" {
			continue
		}
		if dirLower == strings.ToLower(filepath.Join(pf, "tros", "cores")) {
			return true
		}
		if coreType == "amneziawg" && dirLower == strings.ToLower(filepath.Join(pf, "AmneziaWG")) {
			return true
		}
	}

	// 3. Same directory as tros-service.exe itself (e.g. Release\cores or native\cores
	//    or Program Files\tros\cores), strictly outside AppData/Temp (checked above)
	//    and still subject to verifyAdminOnlyACL when elevated.
	if exe, err := os.Executable(); err == nil {
		if resolvedExe, rErr := filepath.EvalSymlinks(exe); rErr == nil {
			exe = resolvedExe
		}
		exeDir := strings.ToLower(filepath.Clean(filepath.Dir(exe)))
		if !isUserProfileAppDataPath(exeDir) && dirLower == exeDir {
			return true
		}
	}

	return false
}

func validateConfigFile(path string, allowedExts ...string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", forbiddenf("empty config path")
	}
	if strings.Contains(path, "..") {
		return "", forbiddenf("path traversal in config path")
	}
	abs, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return "", forbiddenf("invalid config path: %v", err)
	}
	if _, err := os.Lstat(abs); err != nil {
		return "", fmt.Errorf("config file not found: %s", abs)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", forbiddenf("cannot resolve config path symlinks: %v", err)
	}
	resolved, err = filepath.Abs(filepath.Clean(resolved))
	if err != nil {
		return "", forbiddenf("invalid resolved config path: %v", err)
	}

	ext := strings.ToLower(filepath.Ext(resolved))
	extOK := false
	for _, allowed := range allowedExts {
		if ext == allowed {
			extOK = true
			break
		}
	}
	if !extOK {
		return "", forbiddenf("config extension %q is not allowed", ext)
	}
	info, err := os.Stat(resolved)
	if err != nil || info.IsDir() || !info.Mode().IsRegular() {
		return "", fmt.Errorf("config file not found: %s", resolved)
	}
	if info.Size() == 0 {
		return "", forbiddenf("config file is empty")
	}
	if info.Size() > maxConfigFileBytes {
		return "", forbiddenf("config file exceeds maximum allowed size (%d bytes)", maxConfigFileBytes)
	}
	return resolved, nil
}

// validateConfigContent performs structural safety checks on core configs before
// launching a privileged core process as SYSTEM.
func validateConfigContent(coreType string, cfgPath string) error {
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return fmt.Errorf("read config: %w", err)
	}
	switch coreType {
	case "sing-box", "xray":
		var obj map[string]any
		if err := json.Unmarshal(data, &obj); err != nil || obj == nil {
			return forbiddenf("invalid JSON config for %s", coreType)
		}
	case "mihomo":
		if !utf8.Valid(data) || strings.ContainsRune(string(data), '\x00') {
			return forbiddenf("invalid YAML config for mihomo")
		}
	case "amneziawg":
		if _, err := sanitizeAwgConfigContent(string(data)); err != nil {
			return err
		}
	}
	return nil
}

// sanitizeAwgConfigContent validates an AmneziaWG/WireGuard INI config and strips
// or rejects any shell-execution directives (PreUp/PostUp/PreDown/PostDown/SaveConfig/Table)
// so a compromised config can never trigger command execution as SYSTEM.
func sanitizeAwgConfigContent(raw string) (string, error) {
	if !utf8.ValidString(raw) || strings.ContainsRune(raw, '\x00') {
		return "", forbiddenf("invalid AmneziaWG config encoding")
	}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(lines))
	hasInterface := false
	hasPeer := false

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			out = append(out, line)
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			sec := strings.ToLower(strings.TrimSpace(trimmed[1 : len(trimmed)-1]))
			switch sec {
			case "interface":
				hasInterface = true
			case "peer":
				hasPeer = true
			default:
				return "", forbiddenf("unexpected INI section %q in AmneziaWG config", trimmed)
			}
			out = append(out, trimmed)
			continue
		}
		eq := strings.IndexByte(trimmed, '=')
		if eq <= 0 {
			return "", forbiddenf("malformed INI line in AmneziaWG config")
		}
		key := strings.ToLower(strings.TrimSpace(trimmed[:eq]))
		if dangerousAwgDirectives[key] {
			return "", forbiddenf("dangerous AmneziaWG directive %q is forbidden", key)
		}
		out = append(out, trimmed)
	}
	if !hasInterface || !hasPeer {
		return "", forbiddenf("AmneziaWG config must contain [Interface] and [Peer] sections")
	}
	return strings.Join(out, "\r\n") + "\r\n", nil
}

func resolveExistingDir(raw string, fieldName string) (string, error) {
	if strings.Contains(raw, "..") {
		return "", forbiddenf("path traversal in %s", fieldName)
	}
	absDir, err := filepath.Abs(filepath.Clean(raw))
	if err != nil {
		return "", forbiddenf("invalid %s", fieldName)
	}
	resolved, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return "", forbiddenf("%s cannot be resolved: %v", fieldName, err)
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return "", forbiddenf("%s does not exist", fieldName)
	}
	return filepath.Clean(resolved), nil
}

// validateStartRequest enforces strict allowlisting on core binaries, CLI flags,
// config structure, environment variables, and chained pre-core arguments before SYSTEM execution.
func validateStartRequest(req *StartCoreRequest) error {
	core := strings.ToLower(strings.TrimSpace(req.CoreType))
	req.CoreType = core

	binPath, err := isTrustedCoreBinary(core, req.BinaryPath)
	if err != nil {
		return err
	}
	req.BinaryPath = binPath

	// Validate working directory if provided.
	if req.WorkingDir != "" {
		absDir, err := resolveExistingDir(req.WorkingDir, "workingDir")
		if err != nil {
			return err
		}
		req.WorkingDir = absDir
	}

	// Validate environment variable allowlist.
	for k, v := range req.Env {
		if !allowedEnvKeys[k] {
			return forbiddenf("environment variable %q is not allowed", k)
		}
		resolvedEnvDir, err := resolveExistingDir(v, "env "+k)
		if err != nil {
			return err
		}
		req.Env[k] = resolvedEnvDir
	}

	// Validate CLI flags & config content strictly per core type.
	switch core {
	case "sing-box", "xray":
		if len(req.Args) != 3 || req.Args[0] != "run" || req.Args[1] != "-c" {
			return forbiddenf("invalid args for %s: expected [run -c <config.json>]", core)
		}
		cfg, err := validateConfigFile(req.Args[2], ".json")
		if err != nil {
			return err
		}
		if err := validateConfigContent(core, cfg); err != nil {
			return err
		}
		req.Args[2] = cfg

	case "mihomo":
		if len(req.Args) != 2 || req.Args[0] != "-f" {
			return forbiddenf("invalid args for mihomo: expected [-f <config.yaml>]")
		}
		cfg, err := validateConfigFile(req.Args[1], ".yaml", ".yml")
		if err != nil {
			return err
		}
		if err := validateConfigContent(core, cfg); err != nil {
			return err
		}
		req.Args[1] = cfg

	case "amneziawg":
		if len(req.Args) != 0 {
			return forbiddenf("amneziawg does not accept custom args")
		}
		cfg, err := validateConfigFile(req.AwgConfigPath, ".conf")
		if err != nil {
			return err
		}
		if err := validateConfigContent(core, cfg); err != nil {
			return err
		}
		req.AwgConfigPath = cfg
		if req.AwgTunnelName != "" && !validTunnelNameRe.MatchString(req.AwgTunnelName) {
			return forbiddenf("invalid awgTunnelName %q", req.AwgTunnelName)
		}
	}

	// Optional chained TUN pre-core (strictly sing-box.exe paired with xray).
	if req.PreCoreBinary != "" {
		if core != "xray" {
			return forbiddenf("preCore is only allowed for xray")
		}
		preBin, err := isTrustedCoreBinary("sing-box", req.PreCoreBinary)
		if err != nil {
			return err
		}
		req.PreCoreBinary = preBin
		if len(req.PreCoreArgs) != 3 || req.PreCoreArgs[0] != "run" || req.PreCoreArgs[1] != "-c" {
			return forbiddenf("invalid preCoreArgs: expected [run -c <tun_precore.json>]")
		}
		preCfg, err := validateConfigFile(req.PreCoreArgs[2], ".json")
		if err != nil {
			return err
		}
		if err := validateConfigContent("sing-box", preCfg); err != nil {
			return err
		}
		req.PreCoreArgs[2] = preCfg
		if req.PreCoreDir != "" {
			absPreDir, err := resolveExistingDir(req.PreCoreDir, "preCoreDir")
			if err != nil {
				return err
			}
			req.PreCoreDir = absPreDir
		}
	}

	// Validate optional WinTUN interface name & pre-core readiness port.
	if req.TunInterface != "" && !validTunnelNameRe.MatchString(req.TunInterface) {
		return forbiddenf("invalid tunInterface %q", req.TunInterface)
	}
	if req.ReadyPort < 0 || req.ReadyPort > 65535 {
		return forbiddenf("invalid readyPort %d", req.ReadyPort)
	}
	if req.PreCoreReadyPort < 0 || req.PreCoreReadyPort > 65535 {
		return forbiddenf("invalid preCoreReadyPort %d", req.PreCoreReadyPort)
	}

	return nil
}

// sanitizeKillSwitchPaths filters CorePaths to trusted routing engine binaries.
func sanitizeKillSwitchPaths(paths []string) []string {
	out := make([]string, 0, len(paths))
	seen := make(map[string]bool)
	for _, raw := range paths {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		for coreType := range allowedBinariesByCore {
			if abs, err := isTrustedCoreBinary(coreType, raw); err == nil {
				low := strings.ToLower(abs)
				if !seen[low] {
					seen[low] = true
					out = append(out, abs)
				}
				break
			}
		}
	}
	return out
}

// sanitizeSubnets validates IP/CIDR entries strictly before passing them to netsh.
func sanitizeSubnets(subnets []string) []string {
	out := make([]string, 0, len(subnets))
	seen := make(map[string]bool)
	for _, raw := range subnets {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if _, ipNet, err := net.ParseCIDR(s); err == nil {
				norm := ipNet.String()
				if !seen[norm] {
					seen[norm] = true
					out = append(out, norm)
				}
			}
		} else if ip := net.ParseIP(s); ip != nil {
			norm := ip.String()
			if !seen[norm] {
				seen[norm] = true
				out = append(out, norm)
			}
		}
	}
	return out
}
