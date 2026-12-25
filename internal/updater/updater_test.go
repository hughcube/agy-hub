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
