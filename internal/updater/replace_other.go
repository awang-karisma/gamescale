//go:build !linux && !windows

package updater

import (
	"fmt"
	"runtime"
)

func cleanupStaleBackup(_ string) {}

func replaceBinary(_, _ string) error {
	return fmt.Errorf("self-update is not supported on %s", runtime.GOOS)
}

func relaunchSelf(_ string, _ []string) error {
	return fmt.Errorf("relaunch is not supported on %s", runtime.GOOS)
}
