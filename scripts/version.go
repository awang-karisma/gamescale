package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"gamescale/internal/version"
)


func GetLatestReleaseTag() (string, version.Version, error) {
	cmd := exec.Command("git", "tag", "-l", "v[0-9]*.[0-9]*.[0-9]*", "--sort=-v:refname")
	out, err := cmd.Output()
	if err != nil {
		return "", version.Version{}, err
	}

	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if v, err := version.ParseStable(line); err == nil {
			return line, v, nil
		}
	}
	return "", version.Version{}, errors.New("no release tags found")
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

	return ComputeNextVersion(hasTag, latestVer, commitLogs, branch, runNumber, sha), nil
}

// ComputeNextVersion computes the next release or dev pre-release version from
// an optional latest stable version, commit logs, and CI branch metadata.
func ComputeNextVersion(hasTag bool, latestVer version.Version, commitLogs, branch, runNumber, sha string) Result {
	bump := version.DetectBump(commitLogs)

	var nextVer version.Version
	if !hasTag {
		if bump == version.BumpMajor {
			nextVer = version.Version{Major: 1, Minor: 0, Patch: 0}
		} else {
			// Initial default base version is 0.1.0
			nextVer = version.Version{Major: 0, Minor: 1, Patch: 0}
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
		nextVer.Prerelease = preSuffix
		return Result{
			Version:    nextVer.String(),
			Tag:        nextVer.Tag(),
			Prerelease: true,
		}
	}

	return Result{
		Version:    nextVer.String(),
		Tag:        nextVer.Tag(),
		Prerelease: false,
	}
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
