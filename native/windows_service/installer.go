//go:build windows

package main

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	wintunDownloadURL    = "https://www.wintun.net/builds/wintun-0.14.1.zip"
	wintunZipSHA256      = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
	wintunVersionTag     = "0.14.1"
	maxDownloadBytes     = 256 * 1024 * 1024 // 256 MiB
	maxExtractedFileSize = 256 * 1024 * 1024 // 256 MiB
)

var (
	sha256HexRe = regexp.MustCompile(`(?i)\b([0-9a-f]{64})\b`)

	allowedDownloadHosts = []string{
		"api.github.com",
		"github.com",
		"objects.githubusercontent.com",
		"release-assets.githubusercontent.com",
		"raw.githubusercontent.com",
		"www.wintun.net",
		"wintun.net",
	}
)

type InstallCoreRequest struct {
	CoreType string `json:"coreType"`
}

type InstallCoreResponse struct {
	CoreType      string `json:"coreType"`
	VersionTag    string `json:"versionTag"`
	InstalledPath string `json:"installedPath"`
	SHA256        string `json:"sha256,omitempty"`
	WintunPath    string `json:"wintunPath,omitempty"`
}

type githubRelease struct {
	TagName string        `json:"tag_name"`
	Assets  []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	Digest             string `json:"digest"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type CoreInstaller struct {
	mu          sync.Mutex
	manager     *CoreManager
	httpCli     *http.Client
	idleTimeout time.Duration
	destDir     string // defaults to trustedCoresDir()
}

func NewCoreInstaller(manager *CoreManager) *CoreInstaller {
	cli := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 6 {
				return errors.New("too many redirects")
			}
			if !isAllowedDownloadURL(req.URL) {
				return forbiddenf("redirect to untrusted host %q blocked", req.URL.Host)
			}
			return nil
		},
	}
	return &CoreInstaller{
		manager:     manager,
		httpCli:     cli,
		idleTimeout: 15 * time.Second,
		destDir:     trustedCoresDir(),
	}
}

// Bound a stalled handshake or body, but let a progressing transfer run
// until the overall deadline. Closing the IPC socket also cancels this request.
type installBody struct {
	io.ReadCloser
	timer   *time.Timer
	timeout time.Duration
	cancel  context.CancelFunc
}

func (b *installBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.timer.Reset(b.timeout)
	}
	return n, err
}

func (b *installBody) Close() error {
	b.timer.Stop()
	defer b.cancel()
	return b.ReadCloser.Close()
}

func (ci *CoreInstaller) fetch(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(req.Context())
	timer := time.AfterFunc(ci.idleTimeout, func() { cancel(context.DeadlineExceeded) })
	resp, err := ci.httpCli.Do(req.WithContext(ctx))
	if err != nil {
		timer.Stop()
		if cause := context.Cause(ctx); cause != nil {
			err = cause
		}
		cancel(nil)
		return nil, err
	}
	timer.Reset(ci.idleTimeout)
	resp.Body = &installBody{resp.Body, timer, ci.idleTimeout, func() { cancel(nil) }}
	return resp, nil
}

func isAllowedDownloadURL(u *url.URL) bool {
	if u == nil || !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	for _, allowed := range allowedDownloadHosts {
		if host == allowed || strings.HasSuffix(host, "."+allowed) {
			return true
		}
	}
	return false
}

func (ci *CoreInstaller) targetDir() string {
	if ci.destDir != "" {
		return ci.destDir
	}
	return trustedCoresDir()
}

func (ci *CoreInstaller) Install(ctx context.Context, coreType string) (InstallCoreResponse, error) {
	core := strings.ToLower(strings.TrimSpace(coreType))
	switch core {
	case "sing-box", "xray", "mihomo", "wintun", "xray-geo":
	default:
		return InstallCoreResponse{}, forbiddenf("unsupported install coreType %q", coreType)
	}

	if !ci.mu.TryLock() {
		return InstallCoreResponse{}, errors.New("another core installation is in progress")
	}
	defer ci.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return InstallCoreResponse{}, err
	}

	dir := ci.targetDir()
	if strings.EqualFold(filepath.Clean(dir), filepath.Clean(trustedCoresDir())) {
		if err := ensureAllTrustedDirs(); err != nil {
			return InstallCoreResponse{}, fmt.Errorf("harden trusted cores dir: %w", err)
		}
	} else {
		if err := ensureSecureDir(dir, sddlTrustedCoresDir); err != nil {
			return InstallCoreResponse{}, err
		}
	}

	// Stop active core if we are replacing its live executable/DLL.
	if ci.manager != nil {
		st := ci.manager.Status()
		needsStop := st.Running && (st.CoreType == core ||
			(core == "sing-box" && st.CoreType == "xray" && !st.NativeXrayTun) ||
			(core == "wintun" && (st.CoreType == "mihomo" || st.NativeXrayTun)))
		if needsStop {
			ci.manager.AddLog("INSTALLER", fmt.Sprintf("Остановка активного ядра %s перед обновлением %s...", st.CoreType, core))
			ci.manager.Stop()
		}
	}

	switch core {
	case "wintun":
		return ci.installWintun(ctx, dir)
	case "xray-geo":
		return ci.installXrayGeoAssets(ctx, dir)
	default:
		return ci.installGitHubCore(ctx, core, dir)
	}
}

func (ci *CoreInstaller) installWintun(ctx context.Context, dir string) (InstallCoreResponse, error) {
	if ci.manager != nil {
		ci.manager.AddLog("INSTALLER", "Загрузка официального wintun.dll (v"+wintunVersionTag+") с проверкой SHA-256...")
	}

	tmpDir, err := os.MkdirTemp("", "tros_wintun_*")
	if err != nil {
		return InstallCoreResponse{}, err
	}
	defer os.RemoveAll(tmpDir)

	zipPath := filepath.Join(tmpDir, "wintun.zip")
	gotHash, err := ci.downloadAndHash(ctx, wintunDownloadURL, zipPath)
	if err != nil && ctx.Err() == nil && !errors.Is(err, ErrForbiddenRequest) {
		// Some connections fail during TLS to www. Keep the same pinned
		// archive, deadline and cancellation on the second official hostname.
		gotHash, err = ci.downloadAndHash(ctx, "https://wintun.net/builds/wintun-0.14.1.zip", zipPath)
	}
	if err != nil {
		return InstallCoreResponse{}, fmt.Errorf("download wintun: %w", err)
	}
	if !strings.EqualFold(gotHash, wintunZipSHA256) {
		return InstallCoreResponse{}, forbiddenf("wintun.zip SHA-256 mismatch: got %s, expected %s", gotHash, wintunZipSHA256)
	}

	extracted, err := extractAllowedFromZip(zipPath, tmpDir, func(entryPath string) (string, bool) {
		norm := strings.ToLower(strings.ReplaceAll(entryPath, `\`, "/"))
		if strings.HasSuffix(norm, "/bin/amd64/wintun.dll") || norm == "bin/amd64/wintun.dll" {
			return "wintun.dll", true
		}
		return "", false
	})
	if err != nil {
		return InstallCoreResponse{}, fmt.Errorf("extract wintun.dll: %w", err)
	}
	dllTmp, ok := extracted["wintun.dll"]
	if !ok {
		return InstallCoreResponse{}, errors.New("wintun/bin/amd64/wintun.dll not found in archive")
	}
	if err := verifyPEHeader(dllTmp); err != nil {
		return InstallCoreResponse{}, err
	}

	dstDll := filepath.Join(dir, "wintun.dll")
	if err := ctx.Err(); err != nil {
		return InstallCoreResponse{}, err
	}
	if err := installFileAtomically(dllTmp, dstDll); err != nil {
		return InstallCoreResponse{}, fmt.Errorf("install wintun.dll: %w", err)
	}
	if ci.manager != nil {
		ci.manager.AddLog("INSTALLER", "Установлен доверенный wintun.dll → "+dstDll)
	}
	return InstallCoreResponse{
		CoreType:      "wintun",
		VersionTag:    wintunVersionTag,
		InstalledPath: dstDll,
		SHA256:        gotHash,
		WintunPath:    dstDll,
	}, nil
}

func (ci *CoreInstaller) installXrayGeoAssets(ctx context.Context, dir string) (InstallCoreResponse, error) {
	if ci.manager != nil {
		ci.manager.AddLog("INSTALLER", "Обновление доверенных баз geoip.dat / geosite.dat для Xray...")
	}
	rel, err := ci.fetchGitHubLatestRelease(ctx, "Loyalsoldier/v2ray-rules-dat")
	if err != nil {
		return InstallCoreResponse{}, fmt.Errorf("query v2ray-rules-dat release: %w", err)
	}

	tmpDir, err := os.MkdirTemp("", "tros_xray_geo_*")
	if err != nil {
		return InstallCoreResponse{}, err
	}
	defer os.RemoveAll(tmpDir)

	var lastHash string
	for _, assetName := range []string{"geoip.dat", "geosite.dat"} {
		asset := findAssetByExactName(rel.Assets, assetName)
		if asset == nil {
			return InstallCoreResponse{}, fmt.Errorf("asset %s not found in v2ray-rules-dat release %s", assetName, rel.TagName)
		}
		expectedHash, err := ci.resolveExpectedAssetSHA256(ctx, rel.Assets, *asset)
		if err != nil {
			return InstallCoreResponse{}, fmt.Errorf("resolve checksum for %s: %w", assetName, err)
		}
		tmpFile := filepath.Join(tmpDir, assetName)
		gotHash, err := ci.downloadAndHash(ctx, asset.BrowserDownloadURL, tmpFile)
		if err != nil {
			return InstallCoreResponse{}, fmt.Errorf("download %s: %w", assetName, err)
		}
		if expectedHash != "" && !strings.EqualFold(gotHash, expectedHash) {
			return InstallCoreResponse{}, forbiddenf("%s SHA-256 mismatch: got %s, expected %s", assetName, gotHash, expectedHash)
		}
		if err := installFileAtomically(tmpFile, filepath.Join(dir, assetName)); err != nil {
			return InstallCoreResponse{}, fmt.Errorf("install %s: %w", assetName, err)
		}
		lastHash = gotHash
	}

	return InstallCoreResponse{
		CoreType:      "xray-geo",
		VersionTag:    rel.TagName,
		InstalledPath: filepath.Join(dir, "geoip.dat"),
		SHA256:        lastHash,
	}, nil
}

func (ci *CoreInstaller) installGitHubCore(ctx context.Context, core string, dir string) (InstallCoreResponse, error) {
	var (
		repo    string
		exeName string
		extras  []string
		matchFn func(name string) bool
	)

	switch core {
	case "sing-box":
		repo = "SagerNet/sing-box"
		exeName = "sing-box.exe"
		matchFn = func(name string) bool {
			return strings.HasSuffix(name, "-windows-amd64.zip") && !strings.Contains(name, "legacy")
		}
	case "xray":
		repo = "XTLS/Xray-core"
		exeName = "xray.exe"
		extras = []string{"geoip.dat", "geosite.dat"}
		matchFn = func(name string) bool {
			return strings.EqualFold(name, "Xray-windows-64.zip")
		}
	case "mihomo":
		repo = "MetaCubeX/mihomo"
		exeName = "mihomo.exe"
		matchFn = func(name string) bool {
			return strings.HasPrefix(name, "mihomo-windows-amd64-v") &&
				strings.HasSuffix(name, ".zip") &&
				!strings.Contains(name, "compatible") &&
				!strings.Contains(name, "go120") &&
				!strings.Contains(name, "v1-") &&
				!strings.Contains(name, "v2-") &&
				!strings.Contains(name, "v3-")
		}
	default:
		return InstallCoreResponse{}, forbiddenf("unsupported core %q", core)
	}

	if ci.manager != nil {
		ci.manager.AddLog("INSTALLER", fmt.Sprintf("Проверка последнего релиза %s...", repo))
	}

	rel, err := ci.fetchGitHubLatestRelease(ctx, repo)
	if err != nil {
		return InstallCoreResponse{}, fmt.Errorf("fetch latest release %s: %w", repo, err)
	}

	var matched *githubAsset
	for i := range rel.Assets {
		if matchFn(rel.Assets[i].Name) {
			matched = &rel.Assets[i]
			break
		}
	}
	if matched == nil && core == "mihomo" {
		for i := range rel.Assets {
			low := strings.ToLower(rel.Assets[i].Name)
			if strings.Contains(low, "windows-amd64") &&
				strings.HasSuffix(low, ".zip") &&
				!strings.Contains(low, "compatible") {
				matched = &rel.Assets[i]
				break
			}
		}
	}
	if matched == nil {
		return InstallCoreResponse{}, fmt.Errorf("no windows-amd64 archive found in %s (%s)", repo, rel.TagName)
	}

	expectedHash, err := ci.resolveExpectedAssetSHA256(ctx, rel.Assets, *matched)
	if err != nil {
		return InstallCoreResponse{}, fmt.Errorf("resolve SHA-256 for %s: %w", matched.Name, err)
	}

	tmpDir, err := os.MkdirTemp("", "tros_core_inst_*")
	if err != nil {
		return InstallCoreResponse{}, err
	}
	defer os.RemoveAll(tmpDir)

	if ci.manager != nil {
		ci.manager.AddLog("INSTALLER", fmt.Sprintf("Скачивание %s (%s) в доверенный каталог...", matched.Name, rel.TagName))
	}

	zipPath := filepath.Join(tmpDir, "archive.zip")
	gotHash, err := ci.downloadAndHash(ctx, matched.BrowserDownloadURL, zipPath)
	if err != nil {
		return InstallCoreResponse{}, fmt.Errorf("download %s: %w", matched.Name, err)
	}
	if expectedHash != "" && !strings.EqualFold(gotHash, expectedHash) {
		return InstallCoreResponse{}, forbiddenf("%s SHA-256 mismatch: got %s, expected %s", matched.Name, gotHash, expectedHash)
	}

	extraSet := make(map[string]bool, len(extras))
	for _, e := range extras {
		extraSet[strings.ToLower(e)] = true
	}

	extracted, err := extractAllowedFromZip(zipPath, tmpDir, func(entryPath string) (string, bool) {
		base := strings.ToLower(filepath.Base(strings.ReplaceAll(entryPath, `\`, "/")))
		if base == exeName {
			return exeName, true
		}
		if core == "mihomo" && strings.HasPrefix(base, "mihomo") && strings.HasSuffix(base, ".exe") {
			return exeName, true
		}
		if extraSet[base] {
			return base, true
		}
		return "", false
	})
	if err != nil {
		return InstallCoreResponse{}, fmt.Errorf("extract %s: %w", matched.Name, err)
	}

	exeTmp, ok := extracted[exeName]
	if !ok {
		return InstallCoreResponse{}, fmt.Errorf("%s not found inside %s", exeName, matched.Name)
	}
	if err := verifyPEHeader(exeTmp); err != nil {
		return InstallCoreResponse{}, err
	}

	destExe := filepath.Join(dir, exeName)
	if err := ctx.Err(); err != nil {
		return InstallCoreResponse{}, err
	}
	if err := installFileAtomically(exeTmp, destExe); err != nil {
		return InstallCoreResponse{}, fmt.Errorf("install %s: %w", exeName, err)
	}

	for _, e := range extras {
		if tmpExtra, found := extracted[strings.ToLower(e)]; found {
			if err := installFileAtomically(tmpExtra, filepath.Join(dir, e)); err != nil {
				return InstallCoreResponse{}, fmt.Errorf("install %s: %w", e, err)
			}
		}
	}

	// P1.5: Mihomo TUN on clean Windows requires wintun.dll alongside mihomo.exe.
	wintunPath := ""
	if core == "mihomo" {
		existingDll := filepath.Join(dir, "wintun.dll")
		if _, statErr := os.Stat(existingDll); statErr != nil {
			if wRes, wErr := ci.installWintun(ctx, dir); wErr == nil {
				wintunPath = wRes.InstalledPath
			} else if ci.manager != nil {
				ci.manager.AddLog("INSTALLER", "Предупреждение: не удалось загрузить wintun.dll для Mihomo TUN: "+wErr.Error())
			}
		} else {
			wintunPath = existingDll
		}
	}

	if ci.manager != nil {
		ci.manager.AddLog("INSTALLER", fmt.Sprintf("Доверенное ядро %s (%s) установлено → %s", exeName, rel.TagName, destExe))
	}

	return InstallCoreResponse{
		CoreType:      core,
		VersionTag:    rel.TagName,
		InstalledPath: destExe,
		SHA256:        gotHash,
		WintunPath:    wintunPath,
	}, nil
}

func (ci *CoreInstaller) fetchGitHubLatestRelease(ctx context.Context, repo string) (githubRelease, error) {
	apiURL := "https://api.github.com/repos/" + repo + "/releases/latest"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return githubRelease{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "tros-service/"+ServiceVersion)

	resp, err := ci.fetch(req)
	if err != nil {
		return githubRelease{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return githubRelease{}, fmt.Errorf("GitHub API HTTP %d", resp.StatusCode)
	}
	var rel githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&rel); err != nil {
		return githubRelease{}, err
	}
	return rel, nil
}

func findAssetByExactName(assets []githubAsset, name string) *githubAsset {
	for i := range assets {
		if strings.EqualFold(assets[i].Name, name) {
			return &assets[i]
		}
	}
	return nil
}

func (ci *CoreInstaller) resolveExpectedAssetSHA256(
	ctx context.Context,
	assets []githubAsset,
	target githubAsset,
) (string, error) {
	// 1. Prefer GitHub Releases API built-in immutable asset digest (`sha256:<hex>`).
	if digest := strings.TrimSpace(target.Digest); strings.HasPrefix(strings.ToLower(digest), "sha256:") {
		hexPart := strings.TrimSpace(digest[len("sha256:"):])
		if len(hexPart) == 64 && sha256HexRe.MatchString(hexPart) {
			return strings.ToLower(hexPart), nil
		}
	}

	// 2. Fallback to sibling `.dgst` (Xray) or `.sha256sum` (v2ray-rules-dat) or `checksums.txt`.
	candidates := []string{
		target.Name + ".dgst",
		target.Name + ".sha256sum",
		target.Name + ".sha256",
		"checksums.txt",
		"SHA256SUMS",
	}
	for _, cname := range candidates {
		a := findAssetByExactName(assets, cname)
		if a == nil || a.BrowserDownloadURL == "" {
			continue
		}
		text, err := ci.downloadSmallText(ctx, a.BrowserDownloadURL)
		if err != nil {
			continue
		}
		if h := parseChecksumText(text, target.Name); h != "" {
			return h, nil
		}
	}
	return "", nil
}

func parseChecksumText(text string, targetFileName string) string {
	targetLow := strings.ToLower(targetFileName)
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")

	// Format A (Xray .dgst): `SHA2-256= <64-hex>`
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		low := strings.ToLower(trim)
		if strings.HasPrefix(low, "sha2-256=") || strings.HasPrefix(low, "sha256=") {
			if m := sha256HexRe.FindString(trim); m != "" {
				return strings.ToLower(m)
			}
		}
	}

	// Format B (GNU sha256sum / checksums.txt): `<64-hex>  <filename>`
	for _, line := range lines {
		low := strings.ToLower(strings.TrimSpace(line))
		if low == "" {
			continue
		}
		if strings.Contains(low, targetLow) {
			if m := sha256HexRe.FindString(low); m != "" {
				return strings.ToLower(m)
			}
		}
	}

	// Single-hash file (e.g. geoip.dat.sha256sum with only one line)
	nonEmpty := 0
	singleHash := ""
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		nonEmpty++
		if m := sha256HexRe.FindString(t); m != "" {
			singleHash = strings.ToLower(m)
		}
	}
	if nonEmpty == 1 && singleHash != "" {
		return singleHash
	}
	return ""
}

func (ci *CoreInstaller) downloadSmallText(ctx context.Context, rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || !isAllowedDownloadURL(u) {
		return "", forbiddenf("untrusted checksum URL %q", rawURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "tros-service/"+ServiceVersion)
	resp, err := ci.fetch(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func (ci *CoreInstaller) downloadAndHash(ctx context.Context, rawURL string, dstPath string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || !isAllowedDownloadURL(u) {
		return "", forbiddenf("untrusted download URL %q", rawURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "tros-service/"+ServiceVersion)

	resp, err := ci.fetch(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download HTTP %d", resp.StatusCode)
	}

	f, err := os.Create(dstPath)
	if err != nil {
		return "", err
	}
	hasher := sha256.New()
	limited := io.LimitReader(resp.Body, maxDownloadBytes+1)
	n, copyErr := io.Copy(io.MultiWriter(f, hasher), limited)
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(dstPath)
		return "", copyErr
	}
	if closeErr != nil {
		_ = os.Remove(dstPath)
		return "", closeErr
	}
	if n > maxDownloadBytes {
		_ = os.Remove(dstPath)
		return "", forbiddenf("downloaded archive exceeds max allowed size (%d bytes)", maxDownloadBytes)
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// extractAllowedFromZip extracts ONLY entries approved by matchFn into outDir
// under flat allowlisted filenames, strictly rejecting Zip-Slip (`..`, absolute paths,
// drive letters, symlinks) and zip bombs (>256 MiB).
func extractAllowedFromZip(
	zipPath string,
	outDir string,
	matchFn func(entryName string) (targetFileName string, ok bool),
) (map[string]string, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, err
	}
	defer zr.Close()

	results := make(map[string]string)
	for _, entry := range zr.File {
		if entry.FileInfo().IsDir() {
			continue
		}
		// Reject symlinks inside zip archives.
		if entry.Mode()&os.ModeSymlink != 0 {
			continue
		}
		// Strict Zip-Slip validation on raw entry name.
		normName := strings.ReplaceAll(entry.Name, `\`, "/")
		if strings.HasPrefix(normName, "/") ||
			strings.Contains(normName, "..") ||
			strings.Contains(normName, ":") {
			return nil, forbiddenf("unsafe zip entry path %q", entry.Name)
		}

		targetName, ok := matchFn(normName)
		if !ok || targetName == "" {
			continue
		}
		if strings.ContainsAny(targetName, `/\:`) || strings.Contains(targetName, "..") {
			return nil, forbiddenf("invalid target filename %q", targetName)
		}
		if _, already := results[targetName]; already {
			continue
		}

		rc, err := entry.Open()
		if err != nil {
			return nil, err
		}
		outPath := filepath.Join(outDir, targetName)
		outFile, err := os.Create(outPath)
		if err != nil {
			_ = rc.Close()
			return nil, err
		}
		n, copyErr := io.Copy(outFile, io.LimitReader(rc, maxExtractedFileSize+1))
		closeOutErr := outFile.Close()
		_ = rc.Close()
		if copyErr != nil {
			_ = os.Remove(outPath)
			return nil, copyErr
		}
		if closeOutErr != nil {
			_ = os.Remove(outPath)
			return nil, closeOutErr
		}
		if n > maxExtractedFileSize {
			_ = os.Remove(outPath)
			return nil, forbiddenf("extracted file %q exceeds max allowed size", targetName)
		}
		results[targetName] = outPath
	}
	return results, nil
}

func verifyPEHeader(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var hdr [2]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return forbiddenf("binary %q is truncated", filepath.Base(path))
	}
	if hdr[0] != 'M' || hdr[1] != 'Z' {
		return forbiddenf("file %q is not a valid Windows PE binary", filepath.Base(path))
	}
	return nil
}

func installFileAtomically(srcPath, dstPath string) error {
	data, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	return writeFileWithSDDL(dstPath, data, sddlTrustedCoresDir)
}
