package updater

import (
	"os"
	"runtime"
	"strings"
)

// BuildDisabled can be set to "true" at link time via:
// -ldflags "-X gamescale/internal/updater.BuildDisabled=true"
// to permanently disable self-updates in container builds.
var BuildDisabled = "false"

var detectContainer = isContainerRuntime

// IsContainer reports whether self-updating is disabled because the binary
// was built for a container image or is running inside a container runtime.
func IsContainer() bool {
	if strings.EqualFold(strings.TrimSpace(BuildDisabled), "true") {
		return true
	}
	return detectContainer()
}

func isContainerRuntime() bool {
	if strings.TrimSpace(os.Getenv("container")) != "" {
		return true
	}
	if strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST")) != "" {
		return true
	}
	for _, marker := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(marker); err == nil {
			return true
		}
	}
	if runtime.GOOS == "linux" {
		for _, p := range []string{"/proc/1/cgroup", "/proc/self/cgroup"} {
			if data, err := os.ReadFile(p); err == nil && hasContainerCgroup(string(data)) {
				return true
			}
		}
	}
	return false
}

func hasContainerCgroup(content string) bool {
	lower := strings.ToLower(content)
	for _, token := range []string{"docker", "containerd", "kubepods", "podman", "libpod", "lxc"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

// IsDisabledByEnv reports whether auto-update checks are disabled via environment variables.
func IsDisabledByEnv() bool {
	if isTruthy(os.Getenv("GAMESCALE_NO_UPDATE")) {
		return true
	}
	if v := strings.TrimSpace(os.Getenv("GAMESCALE_AUTO_UPDATE")); v != "" && isFalsy(v) {
		return true
	}
	return false
}

func isTruthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func isFalsy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "false", "no", "off":
		return true
	default:
		return false
	}
}
