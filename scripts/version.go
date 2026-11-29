package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

var (
	releaseTagRegex   = regexp.MustCompile(`^v?([0-9]+)\.([0-9]+)\.([0-9]+)$`)
	breakingRegex     = regexp.MustCompile(`(?m)(^BREAKING[ -]CHANGE:|^[a-zA-Z0-9_-]+(\([^)]+\))?!:)`)
	featRegex         = regexp.MustCompile(`(?m)^feat(\([^)]+\))?:`)
)

type BumpType int

const (
	BumpPatch BumpType = iota
	BumpMinor
	BumpMajor
)

type Version struct {
	Major int
	Minor int
	Patch int
}

func (v Version) String() string {
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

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

func ParseVersion(s string) (Version, error) {
	m := releaseTagRegex.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return Version{}, fmt.Errorf("invalid release tag: %q", s)
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	patch, _ := strconv.Atoi(m[3])
	return Version{Major: major, Minor: minor, Patch: patch}, nil
}

func DetectBump(commitLogs string) BumpType {
	if breakingRegex.MatchString(commitLogs) {
		return BumpMajor
	}
	if featRegex.MatchString(commitLogs) {
		return BumpMinor
	}
	return BumpPatch
}

func GetLatestReleaseTag() (string, Version, error) {
	cmd := exec.Command("git", "tag", "-l", "v[0-9]*.[0-9]*.[0-9]*", "--sort=-v:refname")
	out, err := cmd.Output()
	if err != nil {
		return "", Version{}, err
	}

	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if v, err := ParseVersion(line); err == nil {
			return line, v, nil
		}
	}
	return "", Version{}, errors.New("no release tags found")
}

func GetCommitLogsSince(tag string) (string, error) {
	args := []string{"log", "--format=%s%n%b"}
	if tag != "" {
		args = append(args, tag+"..HEAD")
	} else {
		args = append(args, "HEAD")
	}
	cmd := exec.Command("git", args...)
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

type Result struct {
	Version    string
	Tag        string
	Prerelease bool
}

func ComputeVersion(branch, runNumber, sha string) (Result, error) {
	latestTag, latestVer, err := GetLatestReleaseTag()
	hasTag := (err == nil)

	commitLogs, err := GetCommitLogsSince(latestTag)
	if err != nil {
		return Result{}, fmt.Errorf("read commit logs: %w", err)
	}

	bump := DetectBump(commitLogs)

	var nextVer Version
	if !hasTag {
		if bump == BumpMajor {
			nextVer = Version{Major: 1, Minor: 0, Patch: 0}
		} else {
			// Initial default base version is 0.1.0
			nextVer = Version{Major: 0, Minor: 1, Patch: 0}
		}
	} else {
		nextVer = latestVer.Bump(bump)
	}

	isDev := strings.EqualFold(branch, "dev") || strings.HasPrefix(branch, "refs/heads/dev")

	if isDev {
		if runNumber == "" {
			runNumber = "1"
		}
		shortSHA := sha
		if len(shortSHA) > 7 {
			shortSHA = shortSHA[:7]
		}
		preSuffix := fmt.Sprintf("dev.%s", runNumber)
		if shortSHA != "" {
			preSuffix = fmt.Sprintf("dev.%s.%s", runNumber, shortSHA)
		}
		verStr := fmt.Sprintf("%s-%s", nextVer.String(), preSuffix)
		return Result{
			Version:    verStr,
			Tag:        "v" + verStr,
			Prerelease: true,
		}, nil
	}

	verStr := nextVer.String()
	return Result{
		Version:    verStr,
		Tag:        "v" + verStr,
		Prerelease: false,
	}, nil
}

func main() {
	branchFlag := flag.String("branch", "", "Branch name (default from GITHUB_REF_NAME or git)")
	runFlag := flag.String("run-number", "", "GitHub Actions run number (default from GITHUB_RUN_NUMBER)")
	shaFlag := flag.String("sha", "", "Git commit SHA (default from GITHUB_SHA or git)")
	formatFlag := flag.String("format", "env", "Output format: env, json, version, tag")
	flag.Parse()

	branch := *branchFlag
	if branch == "" {
		branch = os.Getenv("GITHUB_REF_NAME")
	}
	if branch == "" {
		if out, err := exec.Command("git", "rev-parse", "--abbrev-ref", "HEAD").Output(); err == nil {
			branch = strings.TrimSpace(string(out))
		}
	}

	runNum := *runFlag
	if runNum == "" {
		runNum = os.Getenv("GITHUB_RUN_NUMBER")
	}

	sha := *shaFlag
	if sha == "" {
		sha = os.Getenv("GITHUB_SHA")
	}
	if sha == "" {
		if out, err := exec.Command("git", "rev-parse", "HEAD").Output(); err == nil {
			sha = strings.TrimSpace(string(out))
		}
	}

	res, err := ComputeVersion(branch, runNum, sha)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error computing version: %v\n", err)
		os.Exit(1)
	}

	// Write to GITHUB_OUTPUT if available
	if ghOut := os.Getenv("GITHUB_OUTPUT"); ghOut != "" {
		f, err := os.OpenFile(ghOut, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
		if err == nil {
			_, _ = fmt.Fprintf(f, "version=%s\ntag=%s\nprerelease=%t\n", res.Version, res.Tag, res.Prerelease)
			_ = f.Close()
		}
	}

	switch *formatFlag {
	case "version":
		fmt.Println(res.Version)
	case "tag":
		fmt.Println(res.Tag)
	case "json":
		fmt.Printf(`{"version":%q,"tag":%q,"prerelease":%t}`+"\n", res.Version, res.Tag, res.Prerelease)
	default:
		fmt.Printf("version=%s\ntag=%s\nprerelease=%t\n", res.Version, res.Tag, res.Prerelease)
	}
}
