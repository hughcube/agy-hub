//go:build windows

package service

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"

	"github.com/hughcube/agy-hub/internal/config"
)

func TestRegisterGetUnregisterAutostartIsolatedRegistryKey(t *testing.T) {
	origKey := runKeyPath
	testKey := fmt.Sprintf(`Software\agy-hub-test-%d\Run`, os.Getpid())
	runKeyPath = testKey
	t.Cleanup(func() {
		runKeyPath = origKey
		_ = registry.DeleteKey(registry.CURRENT_USER, testKey)
		_ = registry.DeleteKey(registry.CURRENT_USER, fmt.Sprintf(`Software\agy-hub-test-%d`, os.Getpid()))
	})

	paths := &config.ResolvedPaths{ServiceName: "AgyHubTest"}
	exe := `Z:\Program Files\Agy Hub\agy-hub.exe`
	args := []string{"run", "--daemon", "--config", `Z:\Profiles\Test User\config.json`, "--autostart"}

	target, err := RegisterAutostart(paths, exe, args)
	if err != nil {
		t.Fatalf("RegisterAutostart failed: %v", err)
	}
	if !strings.HasSuffix(target, `\AgyHubTest`) {
		t.Fatalf("unexpected autostart target: %q", target)
	}

	enabled, val := GetAutostartStatus(paths)
	if !enabled {
		t.Fatal("expected GetAutostartStatus enabled=true after RegisterAutostart")
	}
	want := `"Z:\Program Files\Agy Hub\agy-hub.exe" run --daemon --config "Z:\Profiles\Test User\config.json" --autostart`
	if val != want {
		t.Fatalf("unexpected registry Run value:\n got: %s\nwant: %s", val, want)
	}
	// Ensure no LOLBin wrapper (e.g. conhost --headless) is introduced.
	if strings.Contains(strings.ToLower(val), "conhost") {
		t.Fatalf("autostart command must not wrap with conhost.exe: %s", val)
	}

	removed, err := UnregisterAutostart(paths)
	if err != nil || !removed {
		t.Fatalf("expected UnregisterAutostart (true, nil), got (%v, %v)", removed, err)
	}
	enabledAfter, _ := GetAutostartStatus(paths)
	if enabledAfter {
		t.Fatal("expected GetAutostartStatus enabled=false after UnregisterAutostart")
	}
}
