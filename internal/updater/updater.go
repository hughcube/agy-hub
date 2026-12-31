package updater

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/fsguard"
	"github.com/hughcube/agy-hub/internal/probe"
)

const (
	DefaultRepo       = "hughcube/agy-hub"
	DefaultAPIBase    = "https://api.github.com"
	DefaultWebBase    = "https://github.com"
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

func validateDownloadURL(rawURL, testAPIBase string, extraTestBases ...string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid download URL: %s", config.RedactSecrets(rawURL))
	}
	var testBases []string
	if strings.TrimSpace(testAPIBase) != "" {
		testBases = append(testBases, strings.TrimSpace(testAPIBase))
	}
	for _, b := range extraTestBases {
		if strings.TrimSpace(b) != "" {
			testBases = append(testBases, strings.TrimSpace(b))
		}
	}
	if len(testBases) > 0 {
		for _, base := range testBases {
			bu, err := url.Parse(base)
			if err == nil && strings.EqualFold(u.Host, bu.Host) && strings.EqualFold(u.Scheme, bu.Scheme) {
				return nil
			}
		}
		return fmt.Errorf("download URL %s escapes configured base", config.RedactSecrets(rawURL))
	}
	host := strings.ToLower(u.Hostname())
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
	WebBase        string // overridable for testing; defaults to DefaultWebBase when APIBase is empty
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
	URL                string `json:"url,omitempty"`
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
	sc.Buffer(make([]byte, 0, 64*1024), MaxChecksumsBytes)
	var matchedDigest string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		digest := strings.ToLower(strings.TrimSpace(fields[0]))
		fname := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
		fname = strings.TrimPrefix(fname, "./")
		if fname == assetName {
			if len(digest) != 64 {
				return "", fmt.Errorf("invalid sha256 length for %s", assetName)
			}
			if _, err := hex.DecodeString(digest); err != nil {
				return "", fmt.Errorf("invalid sha256 hex for %s: %w", assetName, err)
			}
			if matchedDigest != "" {
				return "", fmt.Errorf("duplicate checksum entry for %s in SHA256SUMS.txt", assetName)
			}
			matchedDigest = digest
		}
	}
	if err := sc.Err(); err != nil {
		return "", fmt.Errorf("scan SHA256SUMS.txt: %w", err)
	}
	if matchedDigest == "" {
		return "", fmt.Errorf("checksum for %s not found in SHA256SUMS.txt", assetName)
	}
	return matchedDigest, nil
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
	if matches, err := filepath.Glob(exe + ".old.*"); err == nil {
		for _, m := range matches {
			_ = os.Remove(m)
		}
	}
}

type httpStatusError struct {
	StatusCode         int
	URL                string
	RateLimitRemaining string
	RateLimitReset     string
	BodySnippet        string
}

func (e *httpStatusError) Error() string {
	redactedURL := config.RedactSecrets(e.URL)
	if isRateLimitStatus(e.StatusCode, e.RateLimitRemaining, e.BodySnippet) {
		resetHint := ""
		if ts, err := strconv.ParseInt(strings.TrimSpace(e.RateLimitReset), 10, 64); err == nil && ts > 0 {
			resetHint = fmt.Sprintf(", resets at %s", time.Unix(ts, 0).UTC().Format(time.RFC3339))
		}
		return fmt.Sprintf("GitHub API rate limit exceeded (HTTP %d from %s%s); set GITHUB_TOKEN or GH_TOKEN to increase quota", e.StatusCode, redactedURL, resetHint)
	}
	return fmt.Sprintf("HTTP %d from %s", e.StatusCode, redactedURL)
}

func isRateLimitStatus(code int, remaining, body string) bool {
	if code == http.StatusTooManyRequests {
		return true
	}
	if code != http.StatusForbidden {
		return false
	}
	if strings.TrimSpace(remaining) == "0" {
		return true
	}
	low := strings.ToLower(body)
	return strings.Contains(low, "rate limit")
}

func resolveGitHubToken(env map[string]string) string {
	for _, key := range []string{"AGY_HUB_GITHUB_TOKEN", "GITHUB_TOKEN", "GH_TOKEN"} {
		if v := strings.TrimSpace(env[key]); v != "" {
			return v
		}
	}
	return ""
}

// resolveGitHubTokenWithFallback returns an env token if set, or best-effort reads
// `gh auth token` when allowGHCLI is true (production API fallback only).
func resolveGitHubTokenWithFallback(ctx context.Context, env map[string]string, allowGHCLI bool) string {
	if tok := resolveGitHubToken(env); tok != "" {
		return tok
	}
	if !allowGHCLI {
		return ""
	}
	ghPath, err := exec.LookPath("gh")
	if err != nil || ghPath == "" {
		return ""
	}
	tctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(tctx, ghPath, "auth", "token").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func isTransientStatus(code int) bool {
	return code == http.StatusTooManyRequests ||
		code == http.StatusBadGateway ||
		code == http.StatusServiceUnavailable ||
		code == http.StatusGatewayTimeout
}

func retryDelayForResponse(resp *http.Response, attempt int) time.Duration {
	if resp != nil {
		if ra := strings.TrimSpace(resp.Header.Get("Retry-After")); ra != "" {
			if secs, err := strconv.Atoi(ra); err == nil && secs > 0 {
				d := time.Duration(secs) * time.Second
				if d > 5*time.Second {
					d = 5 * time.Second
				}
				return d
			}
		}
	}
	// Exponential backoff: 300ms, 900ms
	d := 300 * time.Millisecond
	for i := 0; i < attempt; i++ {
		d *= 3
	}
	if d > 3*time.Second {
		d = 3 * time.Second
	}
	return d
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func isSameOrigin(rawURL, baseURL string) bool {
	u, err1 := url.Parse(rawURL)
	b, err2 := url.Parse(baseURL)
	if err1 != nil || err2 != nil || u.Host == "" || b.Host == "" {
		return false
	}
	return strings.EqualFold(u.Scheme, b.Scheme) && strings.EqualFold(u.Host, b.Host)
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
	testWebBase := strings.TrimRight(strings.TrimSpace(opts.WebBase), "/")
	apiBase := testAPIBase
	if apiBase == "" {
		apiBase = DefaultAPIBase
	}
	webBase := testWebBase
	useWebFirst := testWebBase != "" || testAPIBase == ""
	if useWebFirst && webBase == "" {
		webBase = DefaultWebBase
	}
	env := opts.Env
	if env == nil {
		env = config.EnvSliceToMap(os.Environ())
	}

	targetTag := strings.TrimSpace(opts.TargetVersion)
	if targetTag != "" {
		if !strings.HasPrefix(targetTag, "v") {
			targetTag = "v" + targetTag
		}
		if err := validateTag(targetTag); err != nil {
			return nil, err
		}
	}

	assetName := AssetNameFor(runtime.GOOS, runtime.GOARCH)
	rel, effEnv, err := resolveRelease(ctx, repo, targetTag, assetName, opts.CurrentVersion, opts.CheckOnly, useWebFirst, webBase, apiBase, testAPIBase, testWebBase, env)
	if err != nil {
		return nil, err
	}
	env = effEnv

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
		cmp := CompareSemver(opts.CurrentVersion, rel.TagName)
		switch {
		case cmp < 0:
			res.Message = fmt.Sprintf("update available: %s -> %s", opts.CurrentVersion, rel.TagName)
		case cmp > 0 && targetTag != "":
			res.Message = fmt.Sprintf("pinned version %s is older than current (%s); run `agy-hub upgrade --version %s` to downgrade", rel.TagName, opts.CurrentVersion, rel.TagName)
		default:
			res.Message = fmt.Sprintf("already up to date (%s)", opts.CurrentVersion)
		}
		return res, nil
	}

	if !updateAvail && !opts.Force && targetTag == "" {
		res.Message = fmt.Sprintf("already up to date (%s); pass --force to reinstall", opts.CurrentVersion)
		return res, nil
	}

	var binAsset, sumsAsset ghAsset
	for _, a := range rel.Assets {
		switch a.Name {
		case assetName:
			binAsset = a
		case "SHA256SUMS.txt":
			sumsAsset = a
		}
	}
	if binAsset.BrowserDownloadURL == "" {
		return nil, fmt.Errorf("release %s does not contain asset %s", rel.TagName, assetName)
	}
	if sumsAsset.BrowserDownloadURL == "" {
		return nil, fmt.Errorf("release %s is missing SHA256SUMS.txt (refusing unverified upgrade)", rel.TagName)
	}

	if err := validateDownloadURL(sumsAsset.BrowserDownloadURL, testAPIBase, testWebBase); err != nil {
		return nil, err
	}
	if err := validateDownloadURL(binAsset.BrowserDownloadURL, testAPIBase, testWebBase); err != nil {
		return nil, err
	}

	sumsBytes, err := downloadAssetBytes(ctx, sumsAsset, opts.CurrentVersion, apiBase, testAPIBase, testWebBase, env, MaxChecksumsBytes)
	if err != nil {
		// If web deterministic download 404ed on a private repo, attempt authenticated GitHub API
		// (using env token or `gh auth token` fallback) so private release assets still work.
		var se *httpStatusError
		if useWebFirst && sumsAsset.URL == "" && errors.As(err, &se) && se.StatusCode == http.StatusNotFound {
			apiEnv := envWithCLITokenFallback(ctx, env, testAPIBase, testWebBase)
			if resolveGitHubToken(apiEnv) != "" {
				apiRelURL := fmt.Sprintf("%s/repos/%s/releases/tags/%s", apiBase, repo, url.PathEscape(rel.TagName))
				if apiRel, apiErr := fetchReleaseViaAPI(ctx, apiRelURL, opts.CurrentVersion, apiBase, testAPIBase, testWebBase, apiEnv); apiErr == nil {
					var apiBin, apiSums ghAsset
					for _, a := range apiRel.Assets {
						switch a.Name {
						case assetName:
							apiBin = a
						case "SHA256SUMS.txt":
							apiSums = a
						}
					}
					if apiBin.BrowserDownloadURL != "" && apiSums.BrowserDownloadURL != "" &&
						validateDownloadURL(apiSums.BrowserDownloadURL, testAPIBase, testWebBase) == nil &&
						validateDownloadURL(apiBin.BrowserDownloadURL, testAPIBase, testWebBase) == nil {
						if b2, err2 := downloadAssetBytes(ctx, apiSums, opts.CurrentVersion, apiBase, testAPIBase, testWebBase, apiEnv, MaxChecksumsBytes); err2 == nil {
							env = apiEnv
							binAsset = apiBin
							sumsAsset = apiSums
							sumsBytes = b2
							err = nil
						} else {
							err = err2
						}
					}
				} else {
					err = apiErr
				}
			}
		}
		if err != nil {
			return nil, fmt.Errorf("download SHA256SUMS.txt: %w", err)
		}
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
		if runtime.GOOS == "linux" && strings.HasSuffix(exe, " (deleted)") {
			stripped := strings.TrimSuffix(exe, " (deleted)")
			if _, serr := os.Stat(exe); serr != nil {
				if _, serr2 := os.Stat(stripped); serr2 == nil {
					exe = stripped
				}
			}
		}
		if realExe, err := filepath.EvalSymlinks(exe); err == nil {
			exe = realExe
		}
		targetExe = exe
	}
	targetDir := filepath.Dir(targetExe)
	if fsguard.IsUnsafeLink(targetDir, false) {
		return nil, fmt.Errorf("refusing to upgrade under symlink/reparse directory: %s", targetDir)
	}
	if fsguard.IsUnsafeLink(targetExe, false) {
		return nil, fmt.Errorf("refusing to overwrite symlink/reparse target binary: %s", targetExe)
	}
	targetMode := os.FileMode(0o755)
	if st, err := os.Stat(targetExe); err == nil {
		if m := st.Mode().Perm() &^ 0o022; m != 0 {
			targetMode = m | 0o100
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

	actualSHA, err := downloadAssetToFileAndHash(ctx, binAsset, opts.CurrentVersion, apiBase, testAPIBase, testWebBase, env, tmpFile, MaxBinaryBytes)
	if err == nil && runtime.GOOS != "windows" {
		// Apply permissions on the open handle before closing to avoid path-based TOCTOU.
		err = tmpFile.Chmod(targetMode)
	}
	if err == nil {
		// Flush binary data to stable storage before atomic rename.
		err = tmpFile.Sync()
	}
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
	if fsguard.IsUnsafeLink(filepath.Dir(targetExe), false) || fsguard.IsUnsafeLink(targetExe, false) {
		return fmt.Errorf("refusing to replace symlink/reparse binary: %s", targetExe)
	}
	if runtime.GOOS != "windows" {
		if err := fsguard.RenameAtomic(tmpPath, targetExe); err != nil {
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
		if err := fsguard.RenameAtomic(targetExe, oldPath); err != nil {
			// Fall back to a PID-qualified .old name if a prior .old file is still locked.
			oldPath = fmt.Sprintf("%s.old.%d", targetExe, os.Getpid())
			_ = os.Remove(oldPath)
			if err2 := fsguard.RenameAtomic(targetExe, oldPath); err2 != nil {
				return fmt.Errorf("move active binary aside (%s -> %s): %w", targetExe, oldPath, err2)
			}
		}
	}
	if err := fsguard.RenameAtomic(tmpPath, targetExe); err != nil {
		if hadTarget {
			if rbErr := fsguard.RenameAtomic(oldPath, targetExe); rbErr != nil {
				return fmt.Errorf("install upgraded binary (%s): %w; rollback from %s also failed: %v", targetExe, err, oldPath, rbErr)
			}
		}
		return fmt.Errorf("install upgraded binary (%s): %w", targetExe, err)
	}
	// Best-effort cleanup of .old; if locked by current running process, it will be removed on next invocation.
	_ = os.Remove(oldPath)
	return nil
}

func envWithCLITokenFallback(ctx context.Context, env map[string]string, testAPIBase, testWebBase string) map[string]string {
	if resolveGitHubToken(env) != "" || testAPIBase != "" || testWebBase != "" {
		return env
	}
	if cliTok := resolveGitHubTokenWithFallback(ctx, env, true); cliTok != "" {
		cloned := make(map[string]string, len(env)+1)
		for k, v := range env {
			cloned[k] = v
		}
		cloned["AGY_HUB_GITHUB_TOKEN"] = cliTok
		return cloned
	}
	return env
}

// resolveRelease resolves the target release metadata and returns the effective env (which may
// include a token resolved via `gh auth token` for subsequent private asset downloads).
// For public GitHub repositories, it queries github.com web release redirects first (and
// falls back to releases.atom on transient redirect failure) so anonymous callers never
// consume api.github.com's 60 req/hr per-IP rate limit, falling back to api.github.com
// (with optional GITHUB_TOKEN/GH_TOKEN or `gh auth token` Bearer auth) when needed.
func resolveRelease(
	ctx context.Context,
	repo, targetTag, assetName, curVer string,
	checkOnly, useWebFirst bool,
	webBase, apiBase, testAPIBase, testWebBase string,
	env map[string]string,
) (*ghRelease, map[string]string, error) {
	apiEnv := env
	resolvedFallback := false
	resolveAPIEnv := func() map[string]string {
		if !resolvedFallback {
			resolvedFallback = true
			apiEnv = envWithCLITokenFallback(ctx, env, testAPIBase, testWebBase)
		}
		return apiEnv
	}

	var webErr error
	if useWebFirst {
		rel, definiteNotFound, err := resolveReleaseViaWeb(ctx, repo, targetTag, assetName, curVer, checkOnly, webBase, testAPIBase, testWebBase, env)
		if err == nil {
			return rel, env, nil
		}
		// Only fail fast on a web 404 when no auth token (env or `gh auth token`) is available to query private repos.
		if definiteNotFound && resolveGitHubToken(resolveAPIEnv()) == "" {
			return nil, env, err
		}
		webErr = err
	}

	apiEnv = resolveAPIEnv()

	relURL := fmt.Sprintf("%s/repos/%s/releases/latest", apiBase, repo)
	if targetTag != "" {
		relURL = fmt.Sprintf("%s/repos/%s/releases/tags/%s", apiBase, repo, url.PathEscape(targetTag))
	}
	rel, apiErr := fetchReleaseViaAPI(ctx, relURL, curVer, apiBase, testAPIBase, testWebBase, apiEnv)
	if apiErr != nil {
		if webErr != nil {
			return nil, apiEnv, fmt.Errorf("%w (web lookup also failed: %v)", apiErr, webErr)
		}
		return nil, apiEnv, apiErr
	}
	return rel, apiEnv, nil
}

func resolveReleaseViaWeb(
	ctx context.Context,
	repo, targetTag, assetName, curVer string,
	checkOnly bool,
	webBase, testAPIBase, testWebBase string,
	env map[string]string,
) (*ghRelease, bool, error) {
	tag := targetTag
	if tag == "" {
		resolvedTag, definiteNotFound, err := resolveLatestTagViaWebRedirect(ctx, repo, curVer, webBase, testAPIBase, testWebBase, env)
		if err != nil {
			if definiteNotFound {
				return nil, true, err
			}
			// Secondary zero-API-quota fallback: parse github.com/<repo>/releases.atom.
			if atomTag, atomErr := resolveLatestTagViaAtom(ctx, repo, curVer, webBase, testAPIBase, testWebBase, env); atomErr == nil {
				resolvedTag = atomTag
				err = nil
			} else {
				return nil, false, err
			}
		}
		tag = resolvedTag
	} else if checkOnly {
		exists, notFound, err := checkTagViaWeb(ctx, repo, tag, curVer, webBase, testAPIBase, testWebBase, env)
		if err != nil {
			return nil, notFound, err
		}
		if !exists {
			return nil, true, fmt.Errorf("release tag %s not found in %s", tag, repo)
		}
	}

	escapedTag := url.PathEscape(tag)
	return &ghRelease{
		TagName: tag,
		HTMLURL: fmt.Sprintf("%s/%s/releases/tag/%s", webBase, repo, escapedTag),
		Assets: []ghAsset{
			{
				Name:               assetName,
				BrowserDownloadURL: fmt.Sprintf("%s/%s/releases/download/%s/%s", webBase, repo, escapedTag, url.PathEscape(assetName)),
			},
			{
				Name:               "SHA256SUMS.txt",
				BrowserDownloadURL: fmt.Sprintf("%s/%s/releases/download/%s/SHA256SUMS.txt", webBase, repo, escapedTag),
			},
		},
	}, false, nil
}

func resolveLatestTagViaWebRedirect(
	ctx context.Context,
	repo, curVer, webBase, testAPIBase, testWebBase string,
	env map[string]string,
) (string, bool, error) {
	latestURL := fmt.Sprintf("%s/%s/releases/latest", webBase, repo)
	if err := validateDownloadURL(latestURL, testAPIBase, testWebBase); err != nil {
		return "", false, err
	}
	client, _, err := probe.BuildExternalHTTPClient(latestURL, env, 20*time.Second, true)
	if err != nil {
		return "", false, err
	}
	defer client.CloseIdleConnections()
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	doReq := func(method string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, method, latestURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "agy-hub/"+curVer)
		req.Header.Set("Accept", "*/*")
		return client.Do(req)
	}

	var resp *http.Response
	for attempt := 0; attempt < 3; attempt++ {
		resp, err = doReq(http.MethodHead)
		if err != nil {
			return "", false, err
		}
		if resp.StatusCode == http.StatusMethodNotAllowed {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			resp, err = doReq(http.MethodGet)
			if err != nil {
				return "", false, err
			}
		}
		if isTransientStatus(resp.StatusCode) && attempt < 2 {
			delay := retryDelayForResponse(resp, attempt)
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if serr := sleepWithContext(ctx, delay); serr != nil {
				return "", false, serr
			}
			continue
		}
		break
	}
	defer func() {
		if resp != nil && resp.Body != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
		}
	}()

	if resp.StatusCode == http.StatusNotFound {
		return "", true, fmt.Errorf("repository or latest release not found for %s", repo)
	}
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return "", false, fmt.Errorf("unexpected HTTP %d from %s", resp.StatusCode, config.RedactSecrets(latestURL))
	}
	loc := strings.TrimSpace(resp.Header.Get("Location"))
	if loc == "" {
		return "", false, fmt.Errorf("missing Location header from %s", config.RedactSecrets(latestURL))
	}
	baseU, err := url.Parse(latestURL)
	if err != nil {
		return "", false, err
	}
	locU, err := url.Parse(loc)
	if err != nil {
		return "", false, fmt.Errorf("invalid redirect Location from %s", config.RedactSecrets(latestURL))
	}
	resolved := baseU.ResolveReference(locU)
	if err := validateDownloadURL(resolved.String(), testAPIBase, testWebBase); err != nil {
		return "", false, err
	}
	return extractTagFromReleaseURL(resolved, repo)
}

type atomFeed struct {
	Entries []atomEntry `xml:"entry"`
}

type atomEntry struct {
	ID    string     `xml:"id"`
	Links []atomLink `xml:"link"`
}

type atomLink struct {
	Href string `xml:"href,attr"`
}

func resolveLatestTagViaAtom(
	ctx context.Context,
	repo, curVer, webBase, testAPIBase, testWebBase string,
	env map[string]string,
) (string, error) {
	atomURL := fmt.Sprintf("%s/%s/releases.atom", webBase, repo)
	body, err := downloadBytes(ctx, atomURL, curVer, "application/atom+xml, application/xml, */*", "", testAPIBase, testWebBase, env, 512*1024)
	if err != nil {
		return "", err
	}
	var feed atomFeed
	if err := xml.NewDecoder(bytes.NewReader(body)).Decode(&feed); err != nil {
		return "", fmt.Errorf("parse releases.atom: %w", err)
	}
	baseU, err := url.Parse(atomURL)
	if err != nil {
		return "", err
	}
	for _, entry := range feed.Entries {
		for _, lk := range entry.Links {
			href := strings.TrimSpace(lk.Href)
			if href == "" {
				continue
			}
			lu, err := url.Parse(href)
			if err != nil {
				continue
			}
			resolved := baseU.ResolveReference(lu)
			if err := validateDownloadURL(resolved.String(), testAPIBase, testWebBase); err != nil {
				continue
			}
			if tag, _, err := extractTagFromReleaseURL(resolved, repo); err == nil {
				// Skip prerelease tags (e.g. v1.3.0-rc.1) when resolving the latest stable release via atom,
				// without rejecting stable tags carrying SemVer build metadata (e.g. v1.2.3+build-1).
				if sv, ok := parseSemver(tag); ok && sv.pre != "" {
					continue
				}
				return tag, nil
			}
		}
	}
	return "", fmt.Errorf("no valid release tag found in %s", config.RedactSecrets(atomURL))
}

func extractTagFromReleaseURL(u *url.URL, repo string) (string, bool, error) {
	// Expected path: /<owner>/<repo>/releases/tag/<tag>
	trimmed := strings.TrimRight(u.EscapedPath(), "/")
	prefix := "/" + repo + "/releases/tag/"
	if len(trimmed) < len(prefix) || !strings.EqualFold(trimmed[:len(prefix)], prefix) {
		releasesPath := "/" + repo + "/releases"
		if strings.EqualFold(trimmed, releasesPath) {
			return "", true, fmt.Errorf("no published releases found for %s", repo)
		}
		return "", false, fmt.Errorf("redirect target %s does not point to a release tag", config.RedactSecrets(u.String()))
	}
	rawTag := trimmed[len(prefix):]
	if strings.Contains(rawTag, "/") {
		return "", false, fmt.Errorf("invalid release tag path in redirect %s", config.RedactSecrets(u.String()))
	}
	tag, err := url.PathUnescape(rawTag)
	if err != nil {
		return "", false, fmt.Errorf("unescape release tag: %w", err)
	}
	if err := validateTag(tag); err != nil {
		return "", false, err
	}
	return tag, false, nil
}

func checkTagViaWeb(
	ctx context.Context,
	repo, tag, curVer, webBase, testAPIBase, testWebBase string,
	env map[string]string,
) (exists bool, notFound bool, err error) {
	tagURL := fmt.Sprintf("%s/%s/releases/tag/%s", webBase, repo, url.PathEscape(tag))
	if err := validateDownloadURL(tagURL, testAPIBase, testWebBase); err != nil {
		return false, false, err
	}
	client, _, err := probe.BuildExternalHTTPClient(tagURL, env, 20*time.Second, true)
	if err != nil {
		return false, false, err
	}
	defer client.CloseIdleConnections()
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	doReq := func(method string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, method, tagURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "agy-hub/"+curVer)
		req.Header.Set("Accept", "*/*")
		return client.Do(req)
	}

	resp, err := doReq(http.MethodHead)
	if err != nil {
		return false, false, err
	}
	if resp.StatusCode == http.StatusMethodNotAllowed {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		resp, err = doReq(http.MethodGet)
		if err != nil {
			return false, false, err
		}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	switch resp.StatusCode {
	case http.StatusOK:
		return true, false, nil
	case http.StatusNotFound:
		return false, true, fmt.Errorf("release tag %s not found in %s", tag, repo)
	default:
		return false, false, fmt.Errorf("unexpected HTTP %d from %s", resp.StatusCode, config.RedactSecrets(tagURL))
	}
}

func fetchReleaseViaAPI(ctx context.Context, rawURL, curVer, apiBase, testAPIBase, testWebBase string, env map[string]string) (*ghRelease, error) {
	body, err := downloadBytes(ctx, rawURL, curVer, "application/vnd.github+json", apiBase, testAPIBase, testWebBase, env, 2*1024*1024)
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
	if err := validateTag(rel.TagName); err != nil {
		return nil, fmt.Errorf("release metadata invalid tag_name: %w", err)
	}
	return &rel, nil
}

func doExternalGet(ctx context.Context, rawURL, curVer, accept, apiBase, testAPIBase, testWebBase string, env map[string]string, timeout time.Duration) (*http.Response, func(), error) {
	if err := validateDownloadURL(rawURL, testAPIBase, testWebBase); err != nil {
		return nil, nil, err
	}
	client, _, err := probe.BuildExternalHTTPClient(rawURL, env, timeout, true)
	if err != nil {
		return nil, nil, err
	}
	// Enforce strict scheme and trusted-host validation on every redirect hop (blocks HTTPS->HTTP downgrade & SSRF)
	// and strip Authorization headers whenever redirecting away from the GitHub API origin.
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if err := validateDownloadURL(req.URL.String(), testAPIBase, testWebBase); err != nil {
			return err
		}
		if !isSameOrigin(req.URL.String(), apiBase) {
			req.Header.Del("Authorization")
		}
		return nil
	}
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			client.CloseIdleConnections()
			return nil, nil, err
		}
		req.Header.Set("User-Agent", "agy-hub/"+curVer)
		if accept == "" {
			accept = "*/*"
		}
		req.Header.Set("Accept", accept)
		if apiBase != "" && isSameOrigin(rawURL, apiBase) {
			req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
			if tok := resolveGitHubToken(env); tok != "" {
				req.Header.Set("Authorization", "Bearer "+tok)
			}
		}
		resp, err := client.Do(req)
		if err != nil {
			client.CloseIdleConnections()
			redacted := config.RedactSecrets(err.Error())
			if errors.Is(err, context.Canceled) {
				return nil, nil, fmt.Errorf("%s: %w", redacted, context.Canceled)
			}
			if errors.Is(err, context.DeadlineExceeded) {
				return nil, nil, fmt.Errorf("%s: %w", redacted, context.DeadlineExceeded)
			}
			return nil, nil, errors.New(redacted)
		}
		if resp.StatusCode == http.StatusOK {
			return resp, client.CloseIdleConnections, nil
		}
		if isTransientStatus(resp.StatusCode) && attempt < 2 {
			delay := retryDelayForResponse(resp, attempt)
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if serr := sleepWithContext(ctx, delay); serr != nil {
				client.CloseIdleConnections()
				return nil, nil, serr
			}
			continue
		}
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		client.CloseIdleConnections()
		return nil, nil, &httpStatusError{
			StatusCode:         resp.StatusCode,
			URL:                rawURL,
			RateLimitRemaining: resp.Header.Get("X-RateLimit-Remaining"),
			RateLimitReset:     resp.Header.Get("X-RateLimit-Reset"),
			BodySnippet:        string(snippet),
		}
	}
	client.CloseIdleConnections()
	return nil, nil, fmt.Errorf("request to %s failed after retries", config.RedactSecrets(rawURL))
}

func downloadAssetBytes(ctx context.Context, asset ghAsset, curVer, apiBase, testAPIBase, testWebBase string, env map[string]string, maxBytes int64) ([]byte, error) {
	b, err := downloadBytes(ctx, asset.BrowserDownloadURL, curVer, "*/*", apiBase, testAPIBase, testWebBase, env, maxBytes)
	if err == nil {
		return b, nil
	}
	var se *httpStatusError
	if errors.As(err, &se) && se.StatusCode == http.StatusNotFound && asset.URL != "" && resolveGitHubToken(env) != "" {
		b2, err2 := downloadBytes(ctx, asset.URL, curVer, "application/octet-stream", apiBase, testAPIBase, testWebBase, env, maxBytes)
		if err2 == nil {
			return b2, nil
		}
		if errors.Is(err2, context.Canceled) || errors.Is(err2, context.DeadlineExceeded) {
			return nil, err2
		}
	}
	return nil, err
}

func downloadAssetToFileAndHash(ctx context.Context, asset ghAsset, curVer, apiBase, testAPIBase, testWebBase string, env map[string]string, dst *os.File, maxBytes int64) (string, error) {
	sha, err := downloadToFileAndHash(ctx, asset.BrowserDownloadURL, curVer, "*/*", apiBase, testAPIBase, testWebBase, env, dst, maxBytes)
	if err == nil {
		return sha, nil
	}
	var se *httpStatusError
	if errors.As(err, &se) && se.StatusCode == http.StatusNotFound && asset.URL != "" && resolveGitHubToken(env) != "" {
		if _, seekErr := dst.Seek(0, io.SeekStart); seekErr == nil {
			if truncErr := dst.Truncate(0); truncErr == nil {
				sha2, err2 := downloadToFileAndHash(ctx, asset.URL, curVer, "application/octet-stream", apiBase, testAPIBase, testWebBase, env, dst, maxBytes)
				if err2 == nil {
					return sha2, nil
				}
				if errors.Is(err2, context.Canceled) || errors.Is(err2, context.DeadlineExceeded) {
					return "", err2
				}
			}
		}
	}
	return "", err
}

func downloadBytes(ctx context.Context, rawURL, curVer, accept, apiBase, testAPIBase, testWebBase string, env map[string]string, maxBytes int64) ([]byte, error) {
	resp, cleanup, err := doExternalGet(ctx, rawURL, curVer, accept, apiBase, testAPIBase, testWebBase, env, 20*time.Second)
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

func downloadToFileAndHash(ctx context.Context, rawURL, curVer, accept, apiBase, testAPIBase, testWebBase string, env map[string]string, dst io.Writer, maxBytes int64) (string, error) {
	resp, cleanup, err := doExternalGet(ctx, rawURL, curVer, accept, apiBase, testAPIBase, testWebBase, env, 120*time.Second)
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
