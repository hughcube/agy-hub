package cli

import (
	"reflect"
	"testing"

	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/service"
)

func TestBuildHandoffRunArgsPreservesOverrides(t *testing.T) {
	paths := &config.ResolvedPaths{ConfigFile: "/tmp/custom/config.json"}
	base := []string{
		"run", "--daemon",
		"--config", "/tmp/custom/config.json",
		"--home", "/tmp/custom-home",
		"--log-file", "/tmp/custom.log",
		"--run-dir", "/tmp/run",
		"--cache-dir", "/tmp/cache",
		"--agy-bin", "/opt/agy",
		"--launch-mode", "local",
		"--hub-port", "4410",
		"--debug",
	}
	noProbe := true
	req := &service.RestartRequest{
		LaunchMode: "tunnel",
		SSHBackend: "gossh",
		ProxyPort:  4499,
		NoProbe:    &noProbe,
	}
	got := buildHandoffRunArgs(base, paths, req)
	want := []string{
		"run", "--daemon",
		"--config", "/tmp/custom/config.json",
		"--home", "/tmp/custom-home",
		"--log-file", "/tmp/custom.log",
		"--run-dir", "/tmp/run",
		"--cache-dir", "/tmp/cache",
		"--agy-bin", "/opt/agy",
		"--launch-mode", "tunnel",
		"--hub-port", "4410",
		"--debug",
		"--ssh-backend", "gossh",
		"--proxy-port", "4499",
		"--no-probe",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("handoff args mismatch:\n got: %v\nwant: %v", got, want)
	}
}
