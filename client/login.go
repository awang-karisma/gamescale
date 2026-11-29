package client

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"gamescale/client/controlapi"
)

func defaultOpenBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	return cmd.Start()
}

func Login(ctx context.Context, controlURL string, openBrowser func(string) error) (string, controlapi.UserInfo, error) {
	if openBrowser == nil {
		openBrowser = defaultOpenBrowser
	}
	controlURL = strings.TrimRight(controlURL, "/")

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", controlapi.UserInfo{}, fmt.Errorf("listen loopback: %w", err)
	}
	defer ln.Close()

	port := ln.Addr().(*net.TCPAddr).Port

	var stateBytes [16]byte
	_, _ = rand.Read(stateBytes[:])
	cliState := hex.EncodeToString(stateBytes[:])

	type loginResult struct {
		code string
		err  error
	}
	resCh := make(chan loginResult, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		returnedState := r.URL.Query().Get("state")
		if returnedState != cliState {
			http.Error(w, "Invalid state", http.StatusBadRequest)
			resCh <- loginResult{err: errors.New("state parameter mismatch")}
			return
		}
		code := r.URL.Query().Get("code")
		if code == "" {
			http.Error(w, "Missing code", http.StatusBadRequest)
			resCh <- loginResult{err: errors.New("missing authorization code")}
			return
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><body><h1>Authentication Successful</h1><p>You can close this tab and return to gamescale.</p></body></html>"))

		resCh <- loginResult{code: code}
	})

	srv := &http.Server{
		Handler: mux,
	}

	go func() {
		_ = srv.Serve(ln)
	}()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	startURL := fmt.Sprintf("%s/auth/google/start?redirect_uri=http://127.0.0.1:%d/callback&state=%s", controlURL, port, cliState)
	if err := openBrowser(startURL); err != nil {
		fmt.Fprintf(os.Stderr, "Open this URL in your browser:\n%s\n", startURL)
	}

	select {
	case <-ctx.Done():
		return "", controlapi.UserInfo{}, ctx.Err()
	case res := <-resCh:
		if res.err != nil {
			return "", controlapi.UserInfo{}, res.err
		}

		apiClient := controlapi.New(controlURL, "")
		tokenResp, err := apiClient.ExchangeCode(ctx, res.code)
		if err != nil {
			return "", controlapi.UserInfo{}, fmt.Errorf("exchange code for token: %w", err)
		}
		return tokenResp.AccessToken, tokenResp.User, nil
	}
}
