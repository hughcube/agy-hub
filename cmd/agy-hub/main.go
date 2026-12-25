package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/hughcube/agy-hub/internal/cli"
	"github.com/hughcube/agy-hub/internal/config"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	cmd := cli.NewRootCmd(cli.BuildInfo{
		Version: version,
		Commit:  commit,
		Date:    date,
	})
	if err := cmd.Execute(); err != nil {
		var ecErr *cli.ExitCodeError
		if errors.As(err, &ecErr) {
			if ecErr.Message != "" {
				fmt.Fprintf(os.Stderr, "Error: %s\n", ecErr.Message)
			}
			os.Exit(ecErr.Code)
		}
		var valErr *config.ValidationError
		if errors.As(err, &valErr) {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(2)
		}
		if errors.Is(err, context.Canceled) {
			fmt.Fprintf(os.Stderr, "Interrupted.\n")
			os.Exit(130)
		}
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
