package main

import (
	"testing"

	"gamescale/internal/version"
)

func TestComputeNextVersionMainAndDev(t *testing.T) {
	mainRes := ComputeNextVersion(true, version.Version{Major: 0, Minor: 1, Patch: 0}, "feat: add auto update", "main", "42", "abcdef123456")
	if mainRes.Version != "0.2.0" || mainRes.Tag != "v0.2.0" || mainRes.Prerelease {
		t.Fatalf("unexpected main result: %+v", mainRes)
	}

	devRes := ComputeNextVersion(true, version.Version{Major: 0, Minor: 1, Patch: 0}, "feat: add auto update", "dev", "42", "abcdef123456")
	if devRes.Version != "0.2.0-dev.42.abcdef1" || devRes.Tag != "v0.2.0-dev.42.abcdef1" || !devRes.Prerelease {
		t.Fatalf("unexpected dev result: %+v", devRes)
	}

	initialRes := ComputeNextVersion(false, version.Version{}, "fix: init", "main", "1", "1111111")
	if initialRes.Version != "0.1.0" || initialRes.Tag != "v0.1.0" || initialRes.Prerelease {
		t.Fatalf("unexpected initial result: %+v", initialRes)
	}
}
