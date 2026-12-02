//go:build linux

package updater

import (
	"os"
	"syscall"
)

func cleanupStaleBackup(_ string) {}

func replaceBinary(exePath, stagedPath string) error {
	mode := os.FileMode(0o755)
	if info, err := os.Stat(exePath); err == nil {
		mode = info.Mode().Perm() | 0o700
	}
	if err := os.Chmod(stagedPath, mode); err != nil {
		return err
	}
	return os.Rename(stagedPath, exePath)
}

func relaunchSelf(exePath string, args []string) error {
	if len(args) == 0 {
		args = []string{exePath}
	}
	return syscall.Exec(exePath, args, os.Environ())
}
