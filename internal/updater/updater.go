package updater

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"gamescale/internal/version"
	"golang.org/x/term"
)

const (
	DefaultRepo       = "awang-karisma/gamescale"
	DefaultAPIBaseURL = "https://api.github.com"

	defaultCheckTimeout    = 4 * time.Second
	defaultDownloadTimeout = 60 * time.Second
)

// Options configures a launch-time update check and installation.
type Options struct {
	AppName        string
	CurrentVersion string
	Repo           string
	APIBaseURL     string
	HTTPClient     *http.Client
	Stdin          io.Reader
	Stdout         io.Writer
	Stderr         io.Writer
	IsInteractive  func() bool
	OS             string
	Arch           string
	ExePath        string
	Args           []string
	NoUpdate       bool

	// Optional test hooks; defaults to OS-specific implementations.
	ReplaceFn  func(exePath, stagedPath string) error
	RelaunchFn func(exePath string, args []string) error
}

type githubRelease struct {
	TagName    string        `json:"tag_name"`
	Prerelease bool          `json:"prerelease"`
	Draft      bool          `json:"draft"`
	Assets     []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// RunOnLaunch performs cleanup of any stale Windows backup binary and runs the
// launch-time update check. Network or permission errors are logged to stderr
// without blocking application startup.
func RunOnLaunch(appName, currentVersion string, noUpdate bool) {
	updated, err := CheckAndUpdate(context.Background(), Options{
		AppName:        appName,
		CurrentVersion: currentVersion,
		NoUpdate:       noUpdate,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "[updater] %v\n", err)
		return
	}
	if updated {
		// Reached only if relaunch returned without replacing/exiting.
		os.Exit(0)
	}
}

// CheckAndUpdate checks GitHub Releases for a newer version matching the build's
// channel (dev builds track dev pre-releases; prod builds track main releases),
// prompts the user for confirmation, verifies SHA-256 against checksums.txt,
// replaces the executable, and relaunches it.
func CheckAndUpdate(ctx context.Context, opts Options) (bool, error) {
	opts = withDefaults(opts)

	exePath := opts.ExePath
	if exePath == "" {
		resolved, err := resolveExecutable()
		if err == nil {
			exePath = resolved
		}
	}

	// Always clean up leftover Windows .old backups from a previous update.
	cleanupStaleBackup(exePath)

	if opts.NoUpdate || IsDisabledByEnv() || IsContainer() {
		return false, nil
	}
	if !isSupportedTarget(opts.OS, opts.Arch) {
		return false, nil
	}
	if exePath == "" || isGoRunExecutable(exePath) {
		return false, nil
	}

	currentVer, err := version.Parse(opts.CurrentVersion)
	if err != nil {
		return false, nil
	}

	checkCtx, cancelCheck := context.WithTimeout(ctx, defaultCheckTimeout)
	defer cancelCheck()

	releases, err := fetchReleases(checkCtx, opts)
	if err != nil {
		// Never block startup if offline, rate-limited, or GitHub is unreachable.
		fmt.Fprintf(opts.Stderr, "[updater] update check skipped: %v\n", err)
		return false, nil
	}

	candidate, candVer, binaryAsset, checksumAsset, ok := selectUpdate(releases, currentVer, opts.AppName, opts.OS, opts.Arch)
	if !ok {
		return false, nil
	}

	if !opts.IsInteractive() {
		fmt.Fprintf(
			opts.Stderr,
			"[updater] update available for %s (%s channel): %s -> %s (non-interactive session; skipping)\n",
			opts.AppName, currentVer.Channel(), currentVer.Tag(), candVer.Tag(),
		)
		return false, nil
	}

	confirmed, err := promptUserConfirmation(opts.Stdin, opts.Stdout, opts.AppName, currentVer, candVer)
	if err != nil {
		return false, fmt.Errorf("read confirmation: %w", err)
	}
	if !confirmed {
		fmt.Fprintln(opts.Stdout, "[updater] Update skipped.")
		return false, nil
	}

	dlCtx, cancelDL := context.WithTimeout(ctx, defaultDownloadTimeout)
	defer cancelDL()

	checksumsData, err := downloadBytes(dlCtx, opts, checksumAsset.BrowserDownloadURL)
	if err != nil {
		return false, fmt.Errorf("download checksums for %s: %w", candidate.TagName, err)
	}
	checksums, err := parseChecksums(checksumsData)
	if err != nil {
		return false, err
	}
	expectedSHA, ok := checksums[binaryAsset.Name]
	if !ok {
		return false, fmt.Errorf("checksum missing for asset %s", binaryAsset.Name)
	}

	stagedFile, err := os.CreateTemp(filepath.Dir(exePath), ".gamescale-update-*")
	if err != nil {
		return false, fmt.Errorf("stage binary in %s: %w", filepath.Dir(exePath), err)
	}
	stagedPath := stagedFile.Name()
	_ = stagedFile.Close()

	cleanupStaged := true
	defer func() {
		if cleanupStaged {
			_ = os.Remove(stagedPath)
		}
	}()

	if err := downloadFile(dlCtx, opts, binaryAsset.BrowserDownloadURL, stagedPath); err != nil {
		return false, fmt.Errorf("download %s: %w", binaryAsset.Name, err)
	}
	if err := verifySHA256(stagedPath, expectedSHA); err != nil {
		return false, fmt.Errorf("verify %s: %w", binaryAsset.Name, err)
	}

	if err := opts.ReplaceFn(exePath, stagedPath); err != nil {
		return false, fmt.Errorf("replace binary %s: %w", exePath, err)
	}
	cleanupStaged = false

	fmt.Fprintf(opts.Stdout, "[updater] Updated %s to %s. Restarting...\n", opts.AppName, candVer.Tag())
	if err := opts.RelaunchFn(exePath, opts.Args); err != nil {
		return true, fmt.Errorf("updated to %s, but restart failed (please restart manually): %w", candVer.Tag(), err)
	}
	return true, nil
}

func withDefaults(opts Options) Options {
	if opts.Repo == "" {
		opts.Repo = DefaultRepo
	}
	if opts.APIBaseURL == "" {
		opts.APIBaseURL = DefaultAPIBaseURL
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{}
	}
	if opts.Stdin == nil {
		opts.Stdin = os.Stdin
	}
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}
	if opts.IsInteractive == nil {
		opts.IsInteractive = func() bool {
			return term.IsTerminal(int(os.Stdin.Fd()))
		}
	}
	if opts.OS == "" {
		opts.OS = runtime.GOOS
	}
	if opts.Arch == "" {
		opts.Arch = runtime.GOARCH
	}
	if len(opts.Args) == 0 {
		opts.Args = os.Args
	}
	if opts.ReplaceFn == nil {
		opts.ReplaceFn = replaceBinary
	}
	if opts.RelaunchFn == nil {
		opts.RelaunchFn = relaunchSelf
	}
	return opts
}

func resolveExecutable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		return resolved, nil
	}
	return exe, nil
}

func isGoRunExecutable(exePath string) bool {
	slash := filepath.ToSlash(exePath)
	return strings.Contains(slash, "/go-build")
}

func isSupportedTarget(goos, goarch string) bool {
	switch goos {
	case "linux":
		return goarch == "amd64" || goarch == "arm64"
	case "windows":
		return goarch == "amd64"
	default:
		return false
	}
}

func binaryAssetNameFor(appName string, ver version.Version, goos, goarch string) string {
	ext := ""
	if goos == "windows" {
		ext = ".exe"
	}
	return fmt.Sprintf("%s_%s_%s_%s%s", appName, ver.String(), goos, goarch, ext)
}

func selectUpdate(releases []githubRelease, current version.Version, appName, goos, goarch string) (githubRelease, version.Version, githubAsset, githubAsset, bool) {
	wantDev := current.IsDev()
	var (
		bestRel      githubRelease
		bestVer      version.Version
		bestBinary   githubAsset
		bestChecksum githubAsset
		found        bool
	)

	for _, rel := range releases {
		if rel.Draft {
			continue
		}
		if wantDev != rel.Prerelease {
			continue
		}
		candVer, err := version.Parse(rel.TagName)
		if err != nil {
			continue
		}
		if wantDev != candVer.IsDev() {
			continue
		}
		if version.Compare(candVer, current) <= 0 {
			continue
		}
		if found && version.Compare(candVer, bestVer) <= 0 {
			continue
		}

		wantAsset := binaryAssetNameFor(appName, candVer, goos, goarch)
		var binary, checksum githubAsset
		var hasBinary, hasChecksum bool
		for _, a := range rel.Assets {
			switch a.Name {
			case wantAsset:
				binary = a
				hasBinary = true
			case "checksums.txt":
				checksum = a
				hasChecksum = true
			}
		}
		if !hasBinary || !hasChecksum {
			continue
		}

		bestRel = rel
		bestVer = candVer
		bestBinary = binary
		bestChecksum = checksum
		found = true
	}
	return bestRel, bestVer, bestBinary, bestChecksum, found
}

func promptUserConfirmation(stdin io.Reader, stdout io.Writer, appName string, current, target version.Version) (bool, error) {
	fmt.Fprintf(
		stdout,
		"\n[updater] Update available for %s (%s channel): %s -> %s\nDownload and install update now? [y/N]: ",
		appName, current.Channel(), current.Tag(), target.Tag(),
	)
	reader := bufio.NewReader(stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes", nil
}

func fetchReleases(ctx context.Context, opts Options) ([]githubRelease, error) {
	url := fmt.Sprintf("%s/repos/%s/releases?per_page=20", strings.TrimRight(opts.APIBaseURL, "/"), opts.Repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "gamescale-updater/"+opts.CurrentVersion)

	resp, err := opts.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github releases API returned status %d", resp.StatusCode)
	}

	var releases []githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&releases); err != nil {
		return nil, fmt.Errorf("decode releases: %w", err)
	}
	return releases, nil
}

func downloadBytes(ctx context.Context, opts Options, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "gamescale-updater/"+opts.CurrentVersion)

	resp, err := opts.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d downloading %s", resp.StatusCode, url)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

func downloadFile(ctx context.Context, opts Options, url, destPath string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "gamescale-updater/"+opts.CurrentVersion)

	resp, err := opts.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d downloading %s", resp.StatusCode, url)
	}

	out, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(out, io.LimitReader(resp.Body, maxBinaryBytes+1))
	if copyErr != nil {
		_ = out.Close()
		return copyErr
	}
	if n > maxBinaryBytes {
		_ = out.Close()
		return fmt.Errorf("downloaded binary exceeds %d bytes limit", maxBinaryBytes)
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
