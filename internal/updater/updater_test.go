package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCompareSemver(t *testing.T) {
	if CompareSemver("v1.0.0", "v1.0.1") >= 0 {
		t.Fatal("expected v1.0.0 < v1.0.1")
	}
	if CompareSemver("v1.2.0", "v1.2.0") != 0 {
		t.Fatal("expected v1.2.0 == v1.2.0")
	}
	if CompareSemver("v2.0.0", "v1.9.9") <= 0 {
		t.Fatal("expected v2.0.0 > v1.9.9")
	}
	if CompareSemver("dev", "v1.0.0") >= 0 {
		t.Fatal("expected dev < v1.0.0")
	}
	if CompareSemver("v1.0.0-rc.1", "v1.0.0") >= 0 {
		t.Fatal("expected prerelease < release")
	}
}

func TestUpgradeEndToEndAndChecksumVerification(t *testing.T) {
	newBin := []byte("#!/bin/sh\necho upgraded-v1.2.0\n")
	sum := sha256.Sum256(newBin)
	goodHex := hex.EncodeToString(sum[:])
	assetName := AssetNameFor(runtime.GOOS, runtime.GOARCH)

	serveBadSum := false
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/test/agy-hub/releases/latest":
			_ = json.NewEncoder(w).Encode(ghRelease{
				TagName: "v1.2.0",
				HTMLURL: srv.URL + "/release/v1.2.0",
				Assets: []ghAsset{
					{Name: assetName, BrowserDownloadURL: srv.URL + "/dl/" + assetName},
					{Name: "SHA256SUMS.txt", BrowserDownloadURL: srv.URL + "/dl/SHA256SUMS.txt"},
				},
			})
		case "/dl/SHA256SUMS.txt":
			digest := goodHex
			if serveBadSum {
				digest = strings.Repeat("0", 64)
			}
			_, _ = w.Write([]byte(digest + "  " + assetName + "\n"))
		case "/dl/" + assetName:
			_, _ = w.Write(newBin)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	fakeExe := filepath.Join(tmp, "agy-hub")
	if runtime.GOOS == "windows" {
		fakeExe += ".exe"
	}
	_ = os.WriteFile(fakeExe, []byte("old-binary"), 0o755)

	// 1. CheckOnly reports update available without replacing binary
	resCheck, err := Run(context.Background(), Options{
		CurrentVersion: "v1.0.0",
		Repo:           "test/agy-hub",
		APIBase:        srv.URL,
		CheckOnly:      true,
		TargetPath:     fakeExe,
		Env:            map[string]string{},
	})
	if err != nil || !resCheck.UpdateAvail || resCheck.Upgraded {
		t.Fatalf("unexpected check result: %+v err=%v", resCheck, err)
	}

	// 2. Checksum mismatch MUST be rejected (Fail-Closed!) and leave original intact
	serveBadSum = true
	if _, err := Run(context.Background(), Options{
		CurrentVersion: "v1.0.0",
		Repo:           "test/agy-hub",
		APIBase:        srv.URL,
		TargetPath:     fakeExe,
		Env:            map[string]string{},
	}); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}
	gotOld, _ := os.ReadFile(fakeExe)
	if string(gotOld) != "old-binary" {
		t.Fatalf("original binary was modified on checksum failure")
	}

	// 3. Valid upgrade replaces binary atomically
	serveBadSum = false
	resUp, err := Run(context.Background(), Options{
		CurrentVersion: "v1.0.0",
		Repo:           "test/agy-hub",
		APIBase:        srv.URL,
		TargetPath:     fakeExe,
		Env:            map[string]string{},
	})
	if err != nil || !resUp.Upgraded || resUp.SHA256 != goodHex {
		t.Fatalf("expected successful upgrade, got %+v err=%v", resUp, err)
	}
	gotNew, _ := os.ReadFile(fakeExe)
	if string(gotNew) != string(newBin) {
		t.Fatalf("upgraded binary content mismatch: got %q", string(gotNew))
	}

	// 4. Already up to date without --force skips download
	resSame, err := Run(context.Background(), Options{
		CurrentVersion: "v1.2.0",
		Repo:           "test/agy-hub",
		APIBase:        srv.URL,
		TargetPath:     fakeExe,
		Env:            map[string]string{},
	})
	if err != nil || resSame.Upgraded || resSame.UpdateAvail {
		t.Fatalf("expected no-op when already latest, got %+v err=%v", resSame, err)
	}

	// 5. --force reinstalls even when version matches
	resForce, err := Run(context.Background(), Options{
		CurrentVersion: "v1.2.0",
		Repo:           "test/agy-hub",
		APIBase:        srv.URL,
		Force:          true,
		TargetPath:     fakeExe,
		Env:            map[string]string{},
	})
	if err != nil || !resForce.Upgraded {
		t.Fatalf("expected --force reinstall to succeed, got %+v err=%v", resForce, err)
	}
}

func TestUpdaterRejectsPathInjectionAndUntrustedDownloads(t *testing.T) {
	// Invalid repo & tag injection attempts
	for _, badRepo := range []string{"a/b/../../orgs/x", "a/b?foo=1", "../evil", "onlyowner"} {
		if _, err := Run(context.Background(), Options{CurrentVersion: "v1.0.0", Repo: badRepo, CheckOnly: true}); err == nil {
			t.Fatalf("expected invalid repo %q to be rejected", badRepo)
		}
	}
	for _, badTag := range []string{"v1.0.0/../x", "v1.0.0?a=1", "v1.0.0#frag", "v1.0.0/assets"} {
		if _, err := Run(context.Background(), Options{CurrentVersion: "v1.0.0", TargetVersion: badTag, CheckOnly: true}); err == nil {
			t.Fatalf("expected invalid tag %q to be rejected", badTag)
		}
	}

	// Production URL validator must reject HTTP downgrade and untrusted hosts
	if err := validateDownloadURL("http://github.com/hughcube/agy-hub/releases/download/v1.0.0/a", ""); err == nil {
		t.Fatal("non-HTTPS download URL must be rejected")
	}
	if err := validateDownloadURL("https://169.254.169.254/latest/meta-data", ""); err == nil {
		t.Fatal("SSRF metadata IP must be rejected")
	}
	if err := validateDownloadURL("https://evil.example.com/agy-hub", ""); err == nil {
		t.Fatal("untrusted host must be rejected")
	}
	if err := validateDownloadURL("https://objects.githubusercontent.com/github-production-release-asset/foo", ""); err != nil {
		t.Fatalf("trusted GitHub release asset host rejected: %v", err)
	}
}

func TestUpgradeWebRedirectBypassesRateLimitedAPI(t *testing.T) {
	newBin := []byte("#!/bin/sh\necho upgraded-v1.3.0-via-web\n")
	sum := sha256.Sum256(newBin)
	goodHex := hex.EncodeToString(sum[:])
	assetName := AssetNameFor(runtime.GOOS, runtime.GOARCH)

	var apiHits atomic.Int32
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiHits.Add(1)
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"API rate limit exceeded"}`))
	}))
	defer apiSrv.Close()

	var webSrv *httptest.Server
	webSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/test/agy-hub/releases/latest":
			// Simulate github.com 302 redirect to the latest release tag (zero API quota used).
			w.Header().Set("Location", webSrv.URL+"/test/agy-hub/releases/tag/v1.3.0")
			w.WriteHeader(http.StatusFound)
		case "/test/agy-hub/releases/tag/v1.3.0":
			w.WriteHeader(http.StatusOK)
		case "/test/agy-hub/releases/download/v1.3.0/SHA256SUMS.txt":
			_, _ = w.Write([]byte(goodHex + "  " + assetName + "\n"))
		case "/test/agy-hub/releases/download/v1.3.0/" + assetName:
			_, _ = w.Write(newBin)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer webSrv.Close()

	tmp := t.TempDir()
	fakeExe := filepath.Join(tmp, "agy-hub")
	if runtime.GOOS == "windows" {
		fakeExe += ".exe"
	}
	_ = os.WriteFile(fakeExe, []byte("old-v1.2.0"), 0o755)

	// 1. --check resolves latest via web redirect without ever touching api.github.com.
	resCheck, err := Run(context.Background(), Options{
		CurrentVersion: "v1.2.0",
		Repo:           "test/agy-hub",
		APIBase:        apiSrv.URL,
		WebBase:        webSrv.URL,
		CheckOnly:      true,
		TargetPath:     fakeExe,
		Env:            map[string]string{},
	})
	if err != nil || !resCheck.UpdateAvail || resCheck.LatestVersion != "v1.3.0" {
		t.Fatalf("expected web-based check to find v1.3.0, got %+v err=%v", resCheck, err)
	}
	if apiHits.Load() != 0 {
		t.Fatalf("expected 0 API hits during web check, got %d", apiHits.Load())
	}

	// 2. Full upgrade downloads SHA256SUMS.txt + binary via deterministic web URLs with 0 API hits.
	resUp, err := Run(context.Background(), Options{
		CurrentVersion: "v1.2.0",
		Repo:           "test/agy-hub",
		APIBase:        apiSrv.URL,
		WebBase:        webSrv.URL,
		TargetPath:     fakeExe,
		Env:            map[string]string{},
	})
	if err != nil || !resUp.Upgraded || resUp.SHA256 != goodHex {
		t.Fatalf("expected web-based upgrade to succeed, got %+v err=%v", resUp, err)
	}
	if apiHits.Load() != 0 {
		t.Fatalf("expected 0 API hits during web upgrade, got %d", apiHits.Load())
	}
	got, _ := os.ReadFile(fakeExe)
	if string(got) != string(newBin) {
		t.Fatalf("binary mismatch after web upgrade: got %q", string(got))
	}

	// 3. Explicit --version --check verifies tag via web HEAD with 0 API hits.
	resPin, err := Run(context.Background(), Options{
		CurrentVersion: "v1.2.0",
		TargetVersion:  "v1.3.0",
		Repo:           "test/agy-hub",
		APIBase:        apiSrv.URL,
		WebBase:        webSrv.URL,
		CheckOnly:      true,
		TargetPath:     fakeExe,
		Env:            map[string]string{},
	})
	if err != nil || resPin.LatestVersion != "v1.3.0" || apiHits.Load() != 0 {
		t.Fatalf("expected pinned web check with 0 API hits, got %+v err=%v hits=%d", resPin, err, apiHits.Load())
	}
}

func TestUpgradeFallsBackToAuthenticatedAPIAndStripsAuthOnCrossHostRedirect(t *testing.T) {
	newBin := []byte("#!/bin/sh\necho private-v2.0.0\n")
	sum := sha256.Sum256(newBin)
	goodHex := hex.EncodeToString(sum[:])
	assetName := AssetNameFor(runtime.GOOS, runtime.GOARCH)
	sampleAuth := "sample-" + "auth-val"

	var cdnSawAuth atomic.Bool
	// Separate origin representing githubusercontent CDN + private repo web frontend.
	webAndCDNSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			cdnSawAuth.Store(true)
		}
		switch r.URL.Path {
		case "/test/private-hub/releases/latest":
			// Private repo redirects unauthenticated web requests to /login.
			w.Header().Set("Location", "/login")
			w.WriteHeader(http.StatusFound)
		case "/cdn/SHA256SUMS.txt":
			_, _ = w.Write([]byte(goodHex + "  " + assetName + "\n"))
		case "/cdn/" + assetName:
			_, _ = w.Write(newBin)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer webAndCDNSrv.Close()

	var apiSawValidAuth atomic.Bool
	var apiSrv *httptest.Server
	apiSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+sampleAuth {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		apiSawValidAuth.Store(true)
		switch r.URL.Path {
		case "/repos/test/private-hub/releases/latest":
			_ = json.NewEncoder(w).Encode(ghRelease{
				TagName: "v2.0.0",
				HTMLURL: webAndCDNSrv.URL + "/test/private-hub/releases/tag/v2.0.0",
				Assets: []ghAsset{
					{
						Name:               assetName,
						URL:                apiSrv.URL + "/repos/test/private-hub/releases/assets/101",
						BrowserDownloadURL: webAndCDNSrv.URL + "/test/private-hub/releases/download/v2.0.0/" + assetName,
					},
					{
						Name:               "SHA256SUMS.txt",
						URL:                apiSrv.URL + "/repos/test/private-hub/releases/assets/102",
						BrowserDownloadURL: webAndCDNSrv.URL + "/test/private-hub/releases/download/v2.0.0/SHA256SUMS.txt",
					},
				},
			})
		case "/repos/test/private-hub/releases/assets/102":
			// Redirect API asset endpoint to separate CDN origin; Authorization MUST be stripped!
			http.Redirect(w, r, webAndCDNSrv.URL+"/cdn/SHA256SUMS.txt", http.StatusFound)
		case "/repos/test/private-hub/releases/assets/101":
			http.Redirect(w, r, webAndCDNSrv.URL+"/cdn/"+assetName, http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer apiSrv.Close()

	tmp := t.TempDir()
	fakeExe := filepath.Join(tmp, "agy-hub")
	if runtime.GOOS == "windows" {
		fakeExe += ".exe"
	}
	_ = os.WriteFile(fakeExe, []byte("old-private"), 0o755)

	res, err := Run(context.Background(), Options{
		CurrentVersion: "v1.0.0",
		Repo:           "test/private-hub",
		APIBase:        apiSrv.URL,
		WebBase:        webAndCDNSrv.URL,
		TargetPath:     fakeExe,
		Env:            map[string]string{"GH_TOKEN": sampleAuth},
	})
	if err != nil || !res.Upgraded || res.SHA256 != goodHex {
		t.Fatalf("expected authenticated API fallback upgrade to succeed, got %+v err=%v", res, err)
	}
	if !apiSawValidAuth.Load() {
		t.Fatal("expected API server to receive Bearer token")
	}
	if cdnSawAuth.Load() {
		t.Fatal("SECURITY VIOLATION: Authorization header leaked to cross-origin CDN/web host!")
	}
}

func TestUpgradeRateLimitDiagnosticAndWebRedirectGuards(t *testing.T) {
	// 1. Both web (502) and API (403 rate-limited) fail -> clear actionable diagnostic with reset time.
	badWeb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer badWeb.Close()

	rateLimitedAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset", "1800000000")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"API rate limit exceeded for 1.2.3.4"}`))
	}))
	defer rateLimitedAPI.Close()

	_, err := Run(context.Background(), Options{
		CurrentVersion: "v1.0.0",
		Repo:           "test/agy-hub",
		APIBase:        rateLimitedAPI.URL,
		WebBase:        badWeb.URL,
		CheckOnly:      true,
		Env:            map[string]string{},
	})
	if err == nil || !strings.Contains(err.Error(), "rate limit") || !strings.Contains(err.Error(), "GITHUB_TOKEN") || !strings.Contains(err.Error(), "resets at") {
		t.Fatalf("expected actionable rate-limit diagnostic, got: %v", err)
	}

	// 2. Web redirect to /releases (repo has zero published releases) stops cleanly without hitting API.
	var emptyAPIHits atomic.Int32
	emptyAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		emptyAPIHits.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer emptyAPI.Close()

	emptyWeb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/test/empty-repo/releases")
		w.WriteHeader(http.StatusFound)
	}))
	defer emptyWeb.Close()

	_, err = Run(context.Background(), Options{
		CurrentVersion: "v1.0.0",
		Repo:           "test/empty-repo",
		APIBase:        emptyAPI.URL,
		WebBase:        emptyWeb.URL,
		CheckOnly:      true,
		Env:            map[string]string{},
	})
	if err == nil || !strings.Contains(err.Error(), "no published releases") || emptyAPIHits.Load() != 0 {
		t.Fatalf("expected clean no-releases error with 0 API hits, got err=%v hits=%d", err, emptyAPIHits.Load())
	}

	// 3. Cross-host or cross-repo redirect spoofing MUST be rejected.
	spoofWeb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/attacker/other-repo/releases/tag/v9.9.9")
		w.WriteHeader(http.StatusFound)
	}))
	defer spoofWeb.Close()

	_, _, err = resolveLatestTagViaWebRedirect(context.Background(), "test/agy-hub", "v1.0.0", spoofWeb.URL, "", spoofWeb.URL, map[string]string{})
	if err == nil {
		t.Fatal("expected cross-repo redirect spoof to be rejected")
	}
}

func TestUpgradeAtomFallbackTransient429RetryAnd404NoAPIFallback(t *testing.T) {
	// 1. Web /releases/latest returns 429 once then succeeds on retry with 0 API hits.
	var apiHits atomic.Int32
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiHits.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer apiSrv.Close()

	var latestAttempts atomic.Int32
	var retryWeb *httptest.Server
	retryWeb = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/test/retry-repo/releases/latest" {
			if latestAttempts.Add(1) == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.Header().Set("Location", retryWeb.URL+"/test/retry-repo/releases/tag/v1.4.0")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer retryWeb.Close()

	res, err := Run(context.Background(), Options{
		CurrentVersion: "v1.2.0",
		Repo:           "test/retry-repo",
		APIBase:        apiSrv.URL,
		WebBase:        retryWeb.URL,
		CheckOnly:      true,
		Env:            map[string]string{},
	})
	if err != nil || res.LatestVersion != "v1.4.0" || apiHits.Load() != 0 || latestAttempts.Load() < 2 {
		t.Fatalf("expected 429 retry to resolve v1.4.0 with 0 API hits, got res=%+v err=%v apiHits=%d attempts=%d", res, err, apiHits.Load(), latestAttempts.Load())
	}

	// 2. Web /releases/latest persistently fails (502), falls back to releases.atom with 0 API hits.
	var atomWeb *httptest.Server
	atomWeb = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/test/atom-repo/releases/latest":
			w.WriteHeader(http.StatusBadGateway)
		case "/test/atom-repo/releases.atom":
			w.Header().Set("Content-Type", "application/atom+xml")
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>tag:github.com,2008:Repository/1/v1.5.0</id>
    <link rel="alternate" type="text/html" href="` + atomWeb.URL + `/test/atom-repo/releases/tag/v1.5.0"/>
    <title>v1.5.0</title>
  </entry>
</feed>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer atomWeb.Close()

	resAtom, err := Run(context.Background(), Options{
		CurrentVersion: "v1.2.0",
		Repo:           "test/atom-repo",
		APIBase:        apiSrv.URL,
		WebBase:        atomWeb.URL,
		CheckOnly:      true,
		Env:            map[string]string{},
	})
	if err != nil || resAtom.LatestVersion != "v1.5.0" || apiHits.Load() != 0 {
		t.Fatalf("expected releases.atom fallback to resolve v1.5.0 with 0 API hits, got res=%+v err=%v apiHits=%d", resAtom, err, apiHits.Load())
	}

	// 3. Web 404 on nonexistent repo with no token stops cleanly without calling rate-limited API.
	notFoundWeb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer notFoundWeb.Close()

	_, err = Run(context.Background(), Options{
		CurrentVersion: "v1.2.0",
		Repo:           "test/does-not-exist",
		APIBase:        apiSrv.URL,
		WebBase:        notFoundWeb.URL,
		CheckOnly:      true,
		Env:            map[string]string{},
	})
	if err == nil || !strings.Contains(err.Error(), "not found") || apiHits.Load() != 0 {
		t.Fatalf("expected clean 404 without API fallback, got err=%v apiHits=%d", err, apiHits.Load())
	}

	// 4. Pinned older version check message accurately reports downgrade rather than "already up to date".
	tagWeb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/test/pin-repo/releases/tag/v1.2.0" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer tagWeb.Close()

	resDown, err := Run(context.Background(), Options{
		CurrentVersion: "v1.2.1",
		TargetVersion:  "v1.2.0",
		Repo:           "test/pin-repo",
		APIBase:        apiSrv.URL,
		WebBase:        tagWeb.URL,
		CheckOnly:      true,
		Env:            map[string]string{},
	})
	if err != nil || !strings.Contains(resDown.Message, "older than current") || apiHits.Load() != 0 {
		t.Fatalf("expected downgrade check message with 0 API hits, got res=%+v err=%v apiHits=%d", resDown, err, apiHits.Load())
	}
}

func TestResolveLatestTagViaAtomSkipsPrerelease(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/test/repo/releases.atom" {
			w.Header().Set("Content-Type", "application/atom+xml")
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>tag:github.com,2008:Repository/1/v2.0.0-rc.1</id>
    <link rel="alternate" type="text/html" href="` + srv.URL + `/test/repo/releases/tag/v2.0.0-rc.1"/>
  </entry>
  <entry>
    <id>tag:github.com,2008:Repository/1/v1.9.0+build-1</id>
    <link rel="alternate" type="text/html" href="` + srv.URL + `/test/repo/releases/tag/v1.9.0+build-1"/>
  </entry>
</feed>`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	tag, err := resolveLatestTagViaAtom(context.Background(), "test/repo", "v1.0.0", srv.URL, srv.URL, srv.URL, map[string]string{})
	if err != nil {
		t.Fatalf("resolveLatestTagViaAtom failed: %v", err)
	}
	if tag != "v1.9.0+build-1" {
		t.Fatalf("expected atom resolver to skip prerelease v2.0.0-rc.1 and accept build-metadata tag v1.9.0+build-1, got %q", tag)
	}
}

func TestParseChecksumForAssetStrictMatchingAndDuplicates(t *testing.T) {
	h1 := strings.Repeat("a", 64)
	h2 := strings.Repeat("b", 64)
	// Reject subdirectory path ambiguity (must not match via filepath.Base).
	if _, err := ParseChecksumForAsset([]byte(h1+"  subdir/agy-hub-linux-amd64\n"), "agy-hub-linux-amd64"); err == nil {
		t.Fatal("expected ParseChecksumForAsset to reject subdir/agy-hub-linux-amd64")
	}
	// Accept leading ./ prefix.
	if got, err := ParseChecksumForAsset([]byte(h1+"  ./agy-hub-linux-amd64\n"), "agy-hub-linux-amd64"); err != nil || got != h1 {
		t.Fatalf("expected ./ prefix to match, got %q err=%v", got, err)
	}
	// Reject duplicate entries for the same asset.
	dup := h1 + "  agy-hub-linux-amd64\n" + h2 + "  agy-hub-linux-amd64\n"
	if _, err := ParseChecksumForAsset([]byte(dup), "agy-hub-linux-amd64"); err == nil {
		t.Fatal("expected ParseChecksumForAsset to reject duplicate checksum entries")
	}
}

func TestReplaceBinaryAtomicallyRejectsSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	realDst := filepath.Join(dir, "real-bin")
	if err := os.WriteFile(realDst, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	tmpNew := filepath.Join(dir, "new.tmp")
	if err := os.WriteFile(tmpNew, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	linkDst := filepath.Join(dir, "link-bin")
	if err := os.Symlink(realDst, linkDst); err != nil {
		t.Skipf("symlink creation not permitted in this environment: %v", err)
	}
	if err := replaceBinaryAtomically(linkDst, tmpNew); err == nil {
		t.Fatalf("expected replaceBinaryAtomically to reject symlink target %s", linkDst)
	}

	// Ancestor directory symlink must also be rejected.
	realDir := filepath.Join(dir, "real-dir")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	symDir := filepath.Join(dir, "sym-dir")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Skipf("dir symlink creation not permitted in this environment: %v", err)
	}
	if err := replaceBinaryAtomically(filepath.Join(symDir, "agy-hub"), tmpNew); err == nil {
		t.Fatal("expected replaceBinaryAtomically to reject symlinked parent directory")
	}
}
