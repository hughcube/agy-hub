package updater

import (
	"bufio"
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
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/probe"
)

const (
	DefaultRepo       = "hughcube/agy-hub"
	DefaultAPIBase    = "https://api.github.com"
	MaxBinaryBytes    = 128 * 1024 * 1024
	MaxChecksumsBytes = 1024 * 1024
)

var (
	repoSegmentRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	versionTagRe  = regexp.MustCompile(`^[A-Za-z0-9._+-]+$`)
)

func validateRepo(repo string) error {
	parts := strings.Split(repo, "/")
	if len(parts) != 2 {
		return fmt.Errorf("invalid repository %q: must be owner/name", repo)
	}
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." || !repoSegmentRe.MatchString(seg) {
			return fmt.Errorf("invalid repository %q: unsafe characters", repo)
		}
	}
	return nil
}

func validateTag(tag string) error {
	if tag == "" || tag == "." || tag == ".." || strings.Contains(tag, "..") || !versionTagRe.MatchString(tag) {
		return fmt.Errorf("invalid release version tag %q", tag)
	}
	return nil
}

func validateDownloadURL(rawURL, testAPIBase string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid download URL: %s", config.RedactSecrets(rawURL))
	}
	host := strings.ToLower(u.Hostname())
	if testAPIBase != "" {
		bu, err := url.Parse(testAPIBase)
		if err != nil || !strings.EqualFold(u.Host, bu.Host) || !strings.EqualFold(u.Scheme, bu.Scheme) {
			return fmt.Errorf("download URL %s escapes configured API base", config.RedactSecrets(rawURL))
		}
		return nil
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("refusing non-HTTPS download URL: %s", config.RedactSecrets(rawURL))
	}
	if host == "github.com" || host == "api.github.com" || strings.HasSuffix(host, ".githubusercontent.com") {
		return nil
	}
	return fmt.Errorf("refusing untrusted download host %q", host)
}

// Options configures a self-upgrade check or execution.
type Options struct {
	CurrentVersion string
	TargetVersion  string // empty means latest release
	Repo           string // default DefaultRepo
	APIBase        string // overridable for testing
	CheckOnly      bool
	Force          bool
	TargetPath     string // empty resolves os.Executable() + EvalSymlinks
	Env            map[string]string
}

// Result reports the structured outcome of an upgrade check or install.
type Result struct {
	OK             bool   `json:"ok"`
	CurrentVersion string `json:"current_version"`
	LatestVersion  string `json:"latest_version"`
	UpdateAvail    bool   `json:"update_available"`
	Upgraded       bool   `json:"upgraded"`
	AssetName      string `json:"asset_name,omitempty"`
	SHA256         string `json:"sha256,omitempty"`
	InstalledPath  string `json:"installed_path,omitempty"`
	ReleaseURL     string `json:"release_url,omitempty"`
	Message        string `json:"message,omitempty"`
}

type ghRelease struct {
	TagName string    `json:"tag_name"`
	HTMLURL string    `json:"html_url"`
	Assets  []ghAsset `json:"assets"`
}

type ghAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// AssetNameFor returns the release binary filename matching release.yml for (goos, goarch).
func AssetNameFor(goos, goarch string) string {
	ext := ""
	if goos == "windows" {
		ext = ".exe"
	}
	return fmt.Sprintf("agy-hub-%s-%s%s", goos, goarch, ext)
}

// CompareSemver compares two semver tags (e.g. "v1.2.3" vs "v1.2.4").
// Returns -1 if a < b, 0 if equal, +1 if a > b. Non-semver ("dev") is always treated as older than any valid semver.
func CompareSemver(a, b string) int {
	pa, oka := parseSemver(a)
	pb, okb := parseSemver(b)
	if !oka && !okb {
		if strings.TrimSpace(a) == strings.TrimSpace(b) {
			return 0
		}
		return -1
	}
	if !oka {
		return -1
	}
	if !okb {
		return 1
	}
	for i := 0; i < 3; i++ {
		if pa.nums[i] < pb.nums[i] {
			return -1
		}
		if pa.nums[i] > pb.nums[i] {
			return 1
		}
	}
	// Release > prerelease (e.g., 1.0.0 > 1.0.0-rc.1)
	if pa.pre == "" && pb.pre != "" {
		return 1
	}
	if pa.pre != "" && pb.pre == "" {
		return -1
	}
	return strings.Compare(pa.pre, pb.pre)
}

type semver struct {
	nums [3]int
	pre  string
}

func parseSemver(raw string) (semver, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexByte(s, '+'); i != -1 {
		s = s[:i]
	}
	var pre string
	if i := strings.IndexByte(s, '-'); i != -1 {
		pre = s[i+1:]
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return semver{}, false
	}
	var out semver
	out.pre = pre
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return semver{}, false
		}
		out.nums[i] = n
	}
	return out, true
}

// ParseChecksumForAsset extracts the 64-char hex SHA-256 digest for assetName from SHA256SUMS.txt.
func ParseChecksumForAsset(sums []byte, assetName string) (string, error) {
	sc := bufio.NewScanner(strings.NewReader(string(sums)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		digest := strings.ToLower(strings.TrimSpace(fields[0]))
		fname := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
		fname = filepath.Base(fname)
		if fname == assetName {
			if len(digest) != 64 {
				return "", fmt.Errorf("invalid sha256 length for %s", assetName)
			}
			if _, err := hex.DecodeString(digest); err != nil {
				return "", fmt.Errorf("invalid sha256 hex for %s: %w", assetName, err)
			}
			return digest, nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", fmt.Errorf("scan SHA256SUMS.txt: %w", err)
	}
	return "", fmt.Errorf("checksum for %s not found in SHA256SUMS.txt", assetName)
}

// CleanupOldBinary best-effort removes any leftover .old binary from a prior Windows self-upgrade.
func CleanupOldBinary() {
	if runtime.GOOS != "windows" {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if realExe, err := filepath.EvalSymlinks(exe); err == nil {
		exe = realExe
	}
	_ = os.Remove(exe + ".old")
}

// Run checks GitHub Releases, verifies SHA-256, and atomically replaces the installed binary.
func Run(ctx context.Context, opts Options) (*Result, error) {
	repo := strings.TrimSpace(opts.Repo)
	if repo == "" {
		repo = strings.TrimSpace(os.Getenv("AGY_HUB_REPO"))
	}
	if repo == "" {
		repo = DefaultRepo
	}
	if err := validateRepo(repo); err != nil {
		return nil, err
	}
	testAPIBase := strings.TrimRight(strings.TrimSpace(opts.APIBase), "/")
	apiBase := testAPIBase
	if apiBase == "" {
		apiBase = DefaultAPIBase
	}
	env := opts.Env
	if env == nil {
		env = config.EnvSliceToMap(os.Environ())
	}

	relURL := fmt.Sprintf("%s/repos/%s/releases/latest", apiBase, repo)
	if tv := strings.TrimSpace(opts.TargetVersion); tv != "" {
		if !strings.HasPrefix(tv, "v") {
			tv = "v" + tv
		}
		if err := validateTag(tv); err != nil {
			return nil, err
		}
		relURL = fmt.Sprintf("%s/repos/%s/releases/tags/%s", apiBase, repo, url.PathEscape(tv))
	}

	rel, err := fetchRelease(ctx, relURL, opts.CurrentVersion, testAPIBase, env)
	if err != nil {
		return nil, err
	}

	assetName := AssetNameFor(runtime.GOOS, runtime.GOARCH)
	updateAvail := CompareSemver(opts.CurrentVersion, rel.TagName) < 0

	res := &Result{
		OK:             true,
		CurrentVersion: opts.CurrentVersion,
		LatestVersion:  rel.TagName,
		UpdateAvail:    updateAvail,
		AssetName:      assetName,
		ReleaseURL:     rel.HTMLURL,
	}

	if opts.CheckOnly {
		if updateAvail {
			res.Message = fmt.Sprintf("update available: %s -> %s", opts.CurrentVersion, rel.TagName)
		} else {
			res.Message = fmt.Sprintf("already up to date (%s)", opts.CurrentVersion)
		}
		return res, nil
	}

	if !updateAvail && !opts.Force && strings.TrimSpace(opts.TargetVersion) == "" {
		res.Message = fmt.Sprintf("already up to date (%s); pass --force to reinstall", opts.CurrentVersion)
		return res, nil
	}

	var binURL, sumsURL string
	for _, a := range rel.Assets {
		switch a.Name {
		case assetName:
			binURL = a.BrowserDownloadURL
		case "SHA256SUMS.txt":
			sumsURL = a.BrowserDownloadURL
		}
	}
	if binURL == "" {
		return nil, fmt.Errorf("release %s does not contain asset %s", rel.TagName, assetName)
	}
	if sumsURL == "" {
		return nil, fmt.Errorf("release %s is missing SHA256SUMS.txt (refusing unverified upgrade)", rel.TagName)
	}

	if err := validateDownloadURL(sumsURL, testAPIBase); err != nil {
		return nil, err
	}
	if err := validateDownloadURL(binURL, testAPIBase); err != nil {
		return nil, err
	}

	sumsBytes, err := downloadBytes(ctx, sumsURL, opts.CurrentVersion, testAPIBase, env, MaxChecksumsBytes)
	if err != nil {
		return nil, fmt.Errorf("download SHA256SUMS.txt: %w", err)
	}
	expectedSHA, err := ParseChecksumForAsset(sumsBytes, assetName)
	if err != nil {
		return nil, err
	}

	targetExe := strings.TrimSpace(opts.TargetPath)
	if targetExe == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("resolve current executable: %w", err)
		}
		if realExe, err := filepath.EvalSymlinks(exe); err == nil {
			exe = realExe
		}
		targetExe = exe
	}
	targetDir := filepath.Dir(targetExe)
	targetMode := os.FileMode(0o755)
	if st, err := os.Stat(targetExe); err == nil {
		if m := st.Mode().Perm(); m != 0 {
			targetMode = m
		}
	}

	tmpFile, err := os.CreateTemp(targetDir, ".agy-hub-upgrade-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("create temp file in %s (check write permissions): %w", targetDir, err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	actualSHA, err := downloadToFileAndHash(ctx, binURL, opts.CurrentVersion, testAPIBase, env, tmpFile, MaxBinaryBytes)
	closeErr := tmpFile.Close()
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", assetName, err)
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if actualSHA != expectedSHA {
		return nil, fmt.Errorf("SHA-256 mismatch for %s: expected %s, got %s", assetName, expectedSHA, actualSHA)
	}

	if runtime.GOOS != "windows" {
		if err := os.Chmod(tmpPath, targetMode); err != nil {
			return nil, fmt.Errorf("chmod upgraded binary: %w", err)
		}
	}

	if err := replaceBinaryAtomically(targetExe, tmpPath); err != nil {
		return nil, err
	}
	cleanupTmp = false

	res.Upgraded = true
	res.SHA256 = actualSHA
	res.InstalledPath = targetExe
	res.Message = fmt.Sprintf("upgraded %s -> %s (%s)", opts.CurrentVersion, rel.TagName, targetExe)
	return res, nil
}

func replaceBinaryAtomically(targetExe, tmpPath string) error {
	if runtime.GOOS != "windows" {
		if err := os.Rename(tmpPath, targetExe); err != nil {
			return fmt.Errorf("replace binary %s: %w", targetExe, err)
		}
		return nil
	}
	// On Windows, a running executable cannot be overwritten directly,
	// but can be renamed in-place to .old, then replaced atomically.
	oldPath := targetExe + ".old"
	_ = os.Remove(oldPath)
	hadTarget := false
	if _, err := os.Stat(targetExe); err == nil {
		hadTarget = true
		if err := os.Rename(targetExe, oldPath); err != nil {
			return fmt.Errorf("move active binary aside (%s -> %s): %w", targetExe, oldPath, err)
		}
	}
	if err := os.Rename(tmpPath, targetExe); err != nil {
		if hadTarget {
			_ = os.Rename(oldPath, targetExe)
		}
		return fmt.Errorf("install upgraded binary (%s): %w", targetExe, err)
	}
	// Best-effort cleanup of .old; if locked by current running process, it will be removed on next invocation.
	_ = os.Remove(oldPath)
	return nil
}

func fetchRelease(ctx context.Context, rawURL, curVer, testAPIBase string, env map[string]string) (*ghRelease, error) {
	body, err := downloadBytes(ctx, rawURL, curVer, testAPIBase, env, 2*1024*1024)
	if err != nil {
		return nil, fmt.Errorf("fetch release metadata: %w", err)
	}
	var rel ghRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return nil, fmt.Errorf("parse release metadata: %w", err)
	}
	if strings.TrimSpace(rel.TagName) == "" {
		return nil, errors.New("release metadata missing tag_name")
	}
	return &rel, nil
}

func doExternalGet(ctx context.Context, rawURL, curVer, testAPIBase string, env map[string]string, timeout time.Duration) (*http.Response, func(), error) {
	if err := validateDownloadURL(rawURL, testAPIBase); err != nil {
		return nil, nil, err
	}
	client, _, err := probe.BuildExternalHTTPClient(rawURL, env, timeout, true)
	if err != nil {
		return nil, nil, err
	}
	// Enforce strict scheme and trusted-host validation on every redirect hop (blocks HTTPS->HTTP downgrade & SSRF).
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return validateDownloadURL(req.URL.String(), testAPIBase)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		client.CloseIdleConnections()
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "agy-hub/"+curVer)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		client.CloseIdleConnections()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		client.CloseIdleConnections()
		return nil, nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, config.RedactSecrets(rawURL))
	}
	return resp, client.CloseIdleConnections, nil
}

func downloadBytes(ctx context.Context, rawURL, curVer, testAPIBase string, env map[string]string, maxBytes int64) ([]byte, error) {
	resp, cleanup, err := doExternalGet(ctx, rawURL, curVer, testAPIBase, env, 20*time.Second)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("response exceeds limit (%d bytes)", maxBytes)
	}
	return b, nil
}

func downloadToFileAndHash(ctx context.Context, rawURL, curVer, testAPIBase string, env map[string]string, dst io.Writer, maxBytes int64) (string, error) {
	resp, cleanup, err := doExternalGet(ctx, rawURL, curVer, testAPIBase, env, 120*time.Second)
	if err != nil {
		return "", err
	}
	defer cleanup()
	defer resp.Body.Close()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return "", err
	}
	if n > maxBytes {
		return "", fmt.Errorf("downloaded binary exceeds limit (%d bytes)", maxBytes)
	}
	if n == 0 {
		return "", errors.New("downloaded binary is empty")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
