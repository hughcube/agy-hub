package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/hughcube/agy-hub/internal/cli"
	"github.com/hughcube/agy-hub/internal/config"
	"github.com/hughcube/agy-hub/internal/service"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func handleMainError(err error, stderr io.Writer) int {
	if err == nil {
		return 0
	}
	var ecErr *cli.ExitCodeError
	if errors.As(err, &ecErr) {
		if ecErr.Message != "" {
			fmt.Fprintf(stderr, "Error: %s\n", config.RedactSecrets(ecErr.Message))
		}
		return ecErr.Code
	}
	var valErr *config.ValidationError
	if errors.As(err, &valErr) {
		fmt.Fprintf(stderr, "Error: %s\n", config.RedactSecrets(err.Error()))
		return 2
	}
	if errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "Interrupted.\n")
		return 130
	}
	fmt.Fprintf(stderr, "Error: %s\n", config.RedactSecrets(err.Error()))
	return 1
}

func main() {
	service.EarlyDetachAutostartConsole(os.Args[1:])
	cmd := cli.NewRootCmd(cli.BuildInfo{
		Version: version,
		Commit:  commit,
		Date:    date,
	})
	if err := cmd.Execute(); err != nil {
		os.Exit(handleMainError(err, os.Stderr))
	}
}
