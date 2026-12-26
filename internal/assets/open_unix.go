//go:build !windows

package assets

import (
	"os"

	"github.com/hughcube/agy-hub/internal/fsguard"
)

func openRegularNoFollow(path string) (*os.File, error) {
	f, _, err := fsguard.OpenRegularNoFollow(path)
	return f, err
}
