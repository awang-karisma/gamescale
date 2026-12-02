package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func stubNonContainer(t *testing.T) {
	t.Helper()
	origBuild := BuildDisabled
	origDetect := detectContainer
	BuildDisabled = "false"
	detectContainer = func() bool { return false }
	t.Cleanup(func() {
		BuildDisabled = origBuild
		detectContainer = origDetect
	})
}

func TestContainerAndEnvDisablement(t *testing.T) {
	origBuild := BuildDisabled
	BuildDisabled = "false"
	t.Cleanup(func() { BuildDisabled = origBuild })

	t.Run("BuildDisabled disables update without HTTP call", func(t *testing.T) {
		BuildDisabled = "true"
		called := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
		}))
		defer srv.Close()

		exe := filepath.Join(t.TempDir(), "gamescale-client")
		if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
			t.Fatal(err)
		}

		updated, err := CheckAndUpdate(context.Background(), Options{
			AppName:        "gamescale-client",
			CurrentVersion: "0.1.0",
			APIBaseURL:     srv.URL,
			OS:             "linux",
			Arch:           "amd64",
			ExePath:        exe,
			IsInteractive:  func() bool { return true },
		})
		if err != nil || updated || called {
			t.Fatalf("got updated=%v err=%v called=%v; want false, nil, false", updated, err, called)
		}
	})

	t.Run("GAMESCALE_NO_UPDATE disables update", func(t *testing.T) {
		BuildDisabled = "false"
		t.Setenv("GAMESCALE_NO_UPDATE", "true")
		if !IsDisabledByEnv() {
			t.Fatal("expected IsDisabledByEnv()=true")
		}
	})

	t.Run("GAMESCALE_AUTO_UPDATE=false disables update", func(t *testing.T) {
		t.Setenv("GAMESCALE_AUTO_UPDATE", "false")
		if !IsDisabledByEnv() {
			t.Fatal("expected IsDisabledByEnv()=true")
		}
	})

	t.Run("cgroup detection", func(t *testing.T) {
		if !hasContainerCgroup("0::/system.slice/docker-1234.scope\n") {
			t.Fatal("expected docker cgroup to be detected")
		}
		if !hasContainerCgroup("12:pids:/kubepods/burstable/pod123\n") {
			t.Fatal("expected kubepods cgroup to be detected")
		}
		if hasContainerCgroup("0::/user.slice/user-1000.slice/session-1.scope\n") {
			t.Fatal("did not expect normal user slice to be detected as container")
		}
	})
}

func TestChannelSelectionAndInteractiveUpdateLinux(t *testing.T) {
	stubNonContainer(t)

	prodBin := []byte("new-prod-client-binary")
	devBin := []byte("new-dev-client-binary")

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/awang-karisma/gamescale/releases":
			rels := []githubRelease{
				{
					TagName:    "v0.3.0-dev.20.beef123",
					Prerelease: true,
					Assets: []githubAsset{
						{Name: "gamescale-client_0.3.0-dev.20.beef123_linux_amd64", BrowserDownloadURL: srvURL + "/dl/dev-bin"},
						{Name: "checksums.txt", BrowserDownloadURL: srvURL + "/dl/dev-checksums.txt"},
					},
				},
				{
					TagName:    "v0.2.0",
					Prerelease: false,
					Assets: []githubAsset{
						{Name: "gamescale-client_0.2.0_linux_amd64", BrowserDownloadURL: srvURL + "/dl/prod-bin"},
						{Name: "checksums.txt", BrowserDownloadURL: srvURL + "/dl/prod-checksums.txt"},
					},
				},
			}
			_ = json.NewEncoder(w).Encode(rels)
		case "/dl/prod-bin":
			_, _ = w.Write(prodBin)
		case "/dl/prod-checksums.txt":
			fmt.Fprintf(w, "%s  gamescale-client_0.2.0_linux_amd64\n", sha256Hex(prodBin))
		case "/dl/dev-bin":
			_, _ = w.Write(devBin)
		case "/dl/dev-checksums.txt":
			fmt.Fprintf(w, "%s  gamescale-client_0.3.0-dev.20.beef123_linux_amd64\n", sha256Hex(devBin))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	t.Run("prod build updates to v0.2.0 (ignores v0.3.0-dev)", func(t *testing.T) {
		exe := filepath.Join(t.TempDir(), "gamescale-client")
		if err := os.WriteFile(exe, []byte("old-binary"), 0o755); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		var relaunchedPath string
		updated, err := CheckAndUpdate(context.Background(), Options{
			AppName:        "gamescale-client",
			CurrentVersion: "0.1.0",
			APIBaseURL:     srv.URL,
			Stdin:          strings.NewReader("y\n"),
			Stdout:         &stdout,
			Stderr:         &stderr,
			IsInteractive:  func() bool { return true },
			OS:             "linux",
			Arch:           "amd64",
			ExePath:        exe,
			Args:           []string{exe, "--server", "arena"},
			ReplaceFn: func(exePath, stagedPath string) error {
				return os.Rename(stagedPath, exePath)
			},
			RelaunchFn: func(exePath string, args []string) error {
				relaunchedPath = exePath
				return nil
			},
		})
		if err != nil {
			t.Fatalf("CheckAndUpdate error: %v", err)
		}
		if !updated {
			t.Fatal("expected updated=true")
		}
		if relaunchedPath != exe {
			t.Fatalf("relaunchedPath=%q want %q", relaunchedPath, exe)
		}
		got, _ := os.ReadFile(exe)
		if string(got) != "new-prod-client-binary" {
			t.Fatalf("binary content=%q want new-prod-client-binary", string(got))
		}
		if !strings.Contains(stdout.String(), "prod channel") || !strings.Contains(stdout.String(), "v0.1.0 -> v0.2.0") {
			t.Fatalf("unexpected prompt output: %q", stdout.String())
		}
	})

	t.Run("dev build updates to v0.3.0-dev.20.beef123 (ignores prod v0.2.0)", func(t *testing.T) {
		exe := filepath.Join(t.TempDir(), "gamescale-client")
		if err := os.WriteFile(exe, []byte("old-dev-binary"), 0o755); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		updated, err := CheckAndUpdate(context.Background(), Options{
			AppName:        "gamescale-client",
			CurrentVersion: "0.3.0-dev.10.aaaa111",
			APIBaseURL:     srv.URL,
			Stdin:          strings.NewReader("yes\n"),
			Stdout:         &stdout,
			Stderr:         &stderr,
			IsInteractive:  func() bool { return true },
			OS:             "linux",
			Arch:           "amd64",
			ExePath:        exe,
			ReplaceFn: func(exePath, stagedPath string) error {
				return os.Rename(stagedPath, exePath)
			},
			RelaunchFn: func(exePath string, args []string) error { return nil },
		})
		if err != nil {
			t.Fatalf("CheckAndUpdate error: %v", err)
		}
		if !updated {
			t.Fatal("expected updated=true")
		}
		got, _ := os.ReadFile(exe)
		if string(got) != "new-dev-client-binary" {
			t.Fatalf("binary content=%q want new-dev-client-binary", string(got))
		}
		if !strings.Contains(stdout.String(), "dev channel") || !strings.Contains(stdout.String(), "v0.3.0-dev.20.beef123") {
			t.Fatalf("unexpected prompt output: %q", stdout.String())
		}
	})

	t.Run("user declines confirmation", func(t *testing.T) {
		exe := filepath.Join(t.TempDir(), "gamescale-client")
		if err := os.WriteFile(exe, []byte("keep-old-binary"), 0o755); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		updated, err := CheckAndUpdate(context.Background(), Options{
			AppName:        "gamescale-client",
			CurrentVersion: "0.1.0",
			APIBaseURL:     srv.URL,
			Stdin:          strings.NewReader("n\n"),
			Stdout:         &stdout,
			Stderr:         &stderr,
			IsInteractive:  func() bool { return true },
			OS:             "linux",
			Arch:           "amd64",
			ExePath:        exe,
		})
		if err != nil || updated {
			t.Fatalf("got updated=%v err=%v; want false, nil", updated, err)
		}
		got, _ := os.ReadFile(exe)
		if string(got) != "keep-old-binary" {
			t.Fatalf("binary modified unexpectedly: %q", string(got))
		}
	})

	t.Run("non-interactive skips update and logs notice", func(t *testing.T) {
		exe := filepath.Join(t.TempDir(), "gamescale-client")
		if err := os.WriteFile(exe, []byte("keep-old-binary"), 0o755); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		updated, err := CheckAndUpdate(context.Background(), Options{
			AppName:        "gamescale-client",
			CurrentVersion: "0.1.0",
			APIBaseURL:     srv.URL,
			Stdout:         &stdout,
			Stderr:         &stderr,
			IsInteractive:  func() bool { return false },
			OS:             "linux",
			Arch:           "amd64",
			ExePath:        exe,
		})
		if err != nil || updated {
			t.Fatalf("got updated=%v err=%v; want false, nil", updated, err)
		}
		if !strings.Contains(stderr.String(), "non-interactive session; skipping") {
			t.Fatalf("expected non-interactive notice in stderr, got %q", stderr.String())
		}
	})
}

func TestWindowsBinaryAndChecksumMismatch(t *testing.T) {
	stubNonContainer(t)

	winExe := []byte("windows-server-exe-bytes")

	var srvURL string
	badChecksum := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/awang-karisma/gamescale/releases":
			rels := []githubRelease{
				{
					TagName:    "v0.2.0",
					Prerelease: false,
					Assets: []githubAsset{
						{Name: "gamescale-server_0.2.0_windows_amd64.exe", BrowserDownloadURL: srvURL + "/dl/win.exe"},
						{Name: "checksums.txt", BrowserDownloadURL: srvURL + "/dl/checksums.txt"},
					},
				},
			}
			_ = json.NewEncoder(w).Encode(rels)
		case "/dl/win.exe":
			_, _ = w.Write(winExe)
		case "/dl/checksums.txt":
			sum := sha256Hex(winExe)
			if badChecksum {
				sum = strings.Repeat("0", 64)
			}
			fmt.Fprintf(w, "%s  gamescale-server_0.2.0_windows_amd64.exe\n", sum)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	t.Run("windows direct exe download and backup-rename replace", func(t *testing.T) {
		exe := filepath.Join(t.TempDir(), "gamescale-server.exe")
		if err := os.WriteFile(exe, []byte("old-exe"), 0o755); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		updated, err := CheckAndUpdate(context.Background(), Options{
			AppName:        "gamescale-server",
			CurrentVersion: "0.1.0",
			APIBaseURL:     srv.URL,
			Stdin:          strings.NewReader("y\r\n"),
			Stdout:         &stdout,
			Stderr:         &stderr,
			IsInteractive:  func() bool { return true },
			OS:             "windows",
			Arch:           "amd64",
			ExePath:        exe,
			ReplaceFn: func(exePath, stagedPath string) error {
				backup := exePath + ".old"
				_ = os.Remove(backup)
				if err := os.Rename(exePath, backup); err != nil {
					return err
				}
				return os.Rename(stagedPath, exePath)
			},
			RelaunchFn: func(exePath string, args []string) error { return nil },
		})
		if err != nil {
			t.Fatalf("CheckAndUpdate error: %v", err)
		}
		if !updated {
			t.Fatal("expected updated=true")
		}
		got, _ := os.ReadFile(exe)
		if string(got) != "windows-server-exe-bytes" {
			t.Fatalf("binary content=%q want windows-server-exe-bytes", string(got))
		}
		if _, err := os.Stat(exe + ".old"); err != nil {
			t.Fatalf("expected .old backup during replace: %v", err)
		}
	})

	t.Run("checksum mismatch aborts without modifying binary", func(t *testing.T) {
		badChecksum = true
		exe := filepath.Join(t.TempDir(), "gamescale-server.exe")
		if err := os.WriteFile(exe, []byte("intact-old-exe"), 0o755); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		updated, err := CheckAndUpdate(context.Background(), Options{
			AppName:        "gamescale-server",
			CurrentVersion: "0.1.0",
			APIBaseURL:     srv.URL,
			Stdin:          strings.NewReader("y\n"),
			Stdout:         &stdout,
			Stderr:         &stderr,
			IsInteractive:  func() bool { return true },
			OS:             "windows",
			Arch:           "amd64",
			ExePath:        exe,
		})
		if err == nil || updated {
			t.Fatalf("expected checksum error and updated=false, got updated=%v err=%v", updated, err)
		}
		got, _ := os.ReadFile(exe)
		if string(got) != "intact-old-exe" {
			t.Fatalf("binary modified on checksum failure: %q", string(got))
		}
	})
}
