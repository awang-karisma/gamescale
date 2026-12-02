//go:build windows

package updater

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
)

func cleanupStaleBackup(exePath string) {
	if exePath == "" {
		return
	}
	_ = os.Remove(exePath + ".old")
}

func replaceBinary(exePath, stagedPath string) error {
	backupPath := exePath + ".old"
	_ = os.Remove(backupPath)

	if err := os.Rename(exePath, backupPath); err != nil {
		return fmt.Errorf("backup running executable: %w", err)
	}
	if err := os.Rename(stagedPath, exePath); err != nil {
		_ = os.Rename(backupPath, exePath)
		return fmt.Errorf("install updated executable: %w", err)
	}
	return nil
}

func relaunchSelf(exePath string, args []string) error {
	var childArgs []string
	if len(args) > 1 {
		childArgs = args[1:]
	}
	cmd := exec.Command(exePath, childArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = os.Environ()

	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.ExitCode())
		}
		return err
	}
	os.Exit(0)
	return nil
}
