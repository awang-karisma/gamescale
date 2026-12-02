package version

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Channel represents the release channel a build tracks.
type Channel string

const (
	ChannelProd Channel = "prod"
	ChannelDev  Channel = "dev"
)

// BumpType represents a SemVer increment level.
type BumpType int

const (
	BumpPatch BumpType = iota
	BumpMinor
	BumpMajor
)

var (
	stableRegex   = regexp.MustCompile(`^v?([0-9]+)\.([0-9]+)\.([0-9]+)$`)
	semverRegex   = regexp.MustCompile(`^v?([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)
	breakingRegex = regexp.MustCompile(`(?m)(^BREAKING[ -]CHANGE:|^[a-zA-Z0-9_-]+(\([^)]+\))?!:)`)
	featRegex     = regexp.MustCompile(`(?m)^feat(\([^)]+\))?:`)
)

// Version represents a semantic version with an optional pre-release suffix.
type Version struct {
	Major      int
	Minor      int
	Patch      int
	Prerelease string
}

// String returns the version without a leading "v" (e.g. "0.1.0" or "0.2.0-dev.12.abc1234").
func (v Version) String() string {
	base := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.Prerelease != "" {
		return base + "-" + v.Prerelease
	}
	return base
}

// Tag returns the Git tag representation with a leading "v".
func (v Version) Tag() string {
	return "v" + v.String()
}

// Base returns the Major.Minor.Patch version without any pre-release suffix.
func (v Version) Base() Version {
	return Version{Major: v.Major, Minor: v.Minor, Patch: v.Patch}
}

// IsDev reports whether the version is a pre-release / dev build.
func (v Version) IsDev() bool {
	return v.Prerelease != ""
}

// Channel returns ChannelDev for pre-release builds and ChannelProd for stable builds.
func (v Version) Channel() Channel {
	if v.IsDev() {
		return ChannelDev
	}
	return ChannelProd
}

// Bump returns the next stable version for the given bump type.
func (v Version) Bump(bump BumpType) Version {
	switch bump {
	case BumpMajor:
		return Version{Major: v.Major + 1, Minor: 0, Patch: 0}
	case BumpMinor:
		return Version{Major: v.Major, Minor: v.Minor + 1, Patch: 0}
	default:
		return Version{Major: v.Major, Minor: v.Minor, Patch: v.Patch + 1}
	}
}

// Parse parses a SemVer string with optional leading "v" and optional pre-release suffix.
func Parse(s string) (Version, error) {
	trimmed := strings.TrimSpace(s)
	m := semverRegex.FindStringSubmatch(trimmed)
	if m == nil {
		return Version{}, fmt.Errorf("invalid version: %q", s)
	}
	major, err := strconv.Atoi(m[1])
	if err != nil {
		return Version{}, fmt.Errorf("invalid major version in %q: %w", s, err)
	}
	minor, err := strconv.Atoi(m[2])
	if err != nil {
		return Version{}, fmt.Errorf("invalid minor version in %q: %w", s, err)
	}
	patch, err := strconv.Atoi(m[3])
	if err != nil {
		return Version{}, fmt.Errorf("invalid patch version in %q: %w", s, err)
	}
	return Version{
		Major:      major,
		Minor:      minor,
		Patch:      patch,
		Prerelease: m[4],
	}, nil
}

// ParseStable parses a strict stable release tag or version (v?Major.Minor.Patch, no pre-release).
func ParseStable(s string) (Version, error) {
	trimmed := strings.TrimSpace(s)
	m := stableRegex.FindStringSubmatch(trimmed)
	if m == nil {
		return Version{}, fmt.Errorf("invalid release tag: %q", s)
	}
	major, err := strconv.Atoi(m[1])
	if err != nil {
		return Version{}, fmt.Errorf("invalid major version in %q: %w", s, err)
	}
	minor, err := strconv.Atoi(m[2])
	if err != nil {
		return Version{}, fmt.Errorf("invalid minor version in %q: %w", s, err)
	}
	patch, err := strconv.Atoi(m[3])
	if err != nil {
		return Version{}, fmt.Errorf("invalid patch version in %q: %w", s, err)
	}
	return Version{Major: major, Minor: minor, Patch: patch}, nil
}

// DetectBump determines the SemVer bump level from conventional commit messages.
func DetectBump(commitLogs string) BumpType {
	if breakingRegex.MatchString(commitLogs) {
		return BumpMajor
	}
	if featRegex.MatchString(commitLogs) {
		return BumpMinor
	}
	return BumpPatch
}

// Compare compares two versions according to SemVer precedence rules.
// Returns -1 if a < b, 0 if a == b, and +1 if a > b.
func Compare(a, b Version) int {
	if a.Major != b.Major {
		if a.Major < b.Major {
			return -1
		}
		return 1
	}
	if a.Minor != b.Minor {
		if a.Minor < b.Minor {
			return -1
		}
		return 1
	}
	if a.Patch != b.Patch {
		if a.Patch < b.Patch {
			return -1
		}
		return 1
	}
	if a.Prerelease == b.Prerelease {
		return 0
	}
	if a.Prerelease == "" {
		return 1
	}
	if b.Prerelease == "" {
		return -1
	}
	return comparePrerelease(a.Prerelease, b.Prerelease)
}

func comparePrerelease(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) < n {
		n = len(pb)
	}
	for i := range n {
		if pa[i] == pb[i] {
			continue
		}
		na, aNum := parseAllDigits(pa[i])
		nb, bNum := parseAllDigits(pb[i])
		switch {
		case aNum && bNum:
			if na < nb {
				return -1
			}
			if na > nb {
				return 1
			}
		case aNum != bNum:
			if aNum {
				return -1
			}
			return 1
		default:
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	if len(pa) < len(pb) {
		return -1
	}
	if len(pa) > len(pb) {
		return 1
	}
	return 0
}

func parseAllDigits(s string) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
