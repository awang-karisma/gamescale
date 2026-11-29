package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gamescale/client/controlapi"
	"gamescale/client/enrollment"
	"gamescale/internal/cli"
	"gamescale/internal/tsnode"
	"tailscale.com/ipn/ipnstate"
)

func clearTsnetFiles(stateDir string) {
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.Name() == enrollment.StateFileName {
			continue
		}
		_ = os.RemoveAll(filepath.Join(stateDir, entry.Name()))
	}
}

func RunEnrollment(
	ctx context.Context,
	common *cli.CommonFlags,
	serverTarget *string,
	forwards *ForwardList,
	logf func(string, ...any),
	openBrowser func(string) error,
) (*tsnode.Options, error) {
	if common.Hostname != "" {
		return nil, errors.New("--hostname cannot be used with --control-api; use --name instead")
	}
	if common.Ephemeral {
		return nil, errors.New("--ephemeral cannot be used with --control-api")
	}
	if strings.TrimSpace(*serverTarget) == "" {
		return nil, errors.New("--server is required with --control-api")
	}

	if common.StateDir == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return nil, fmt.Errorf("resolve user config dir: %w", err)
		}
		common.StateDir = filepath.Join(dir, "gamescale-client")
	}

	state, err := enrollment.LoadState(common.StateDir)
	if err != nil {
		return nil, fmt.Errorf("load client state: %w", err)
	}

	ctrl := controlapi.New(common.ControlAPI, "")

	if state != nil && state.Token != "" {
		ctrl.SetToken(state.Token)
		if _, err := ctrl.GetMe(ctx); err != nil {
			clearTsnetFiles(common.StateDir)
			state.Token = ""
		}
	}

	if state == nil || state.Token == "" {
		clearTsnetFiles(common.StateDir)
		token, _, err := Login(ctx, common.ControlAPI, openBrowser)
		if err != nil {
			return nil, fmt.Errorf("login failed: %w", err)
		}
		if state == nil {
			state = &enrollment.ClientState{
				ControlURL: common.ControlAPI,
			}
		}
		state.Token = token
		ctrl.SetToken(token)
		if err := enrollment.SaveState(common.StateDir, state); err != nil {
			return nil, err
		}
	}

	servers, err := ctrl.ListServers(ctx)
	if err != nil {
		return nil, fmt.Errorf("list servers from control plane: %w", err)
	}

	var matchedServer *controlapi.ServerInfo
	for _, s := range servers {
		if s.Name == *serverTarget {
			matchedServer = &s
			break
		}
	}

	if matchedServer != nil {
		*serverTarget = matchedServer.Hostname
		if len(*forwards) == 0 {
			for _, fwdStr := range matchedServer.Forwards {
				rule, err := ParseForwardRule(fwdStr)
				if err != nil {
					continue
				}
				*forwards = append(*forwards, rule)
			}
		}
	} else {
		if !strings.HasPrefix(*serverTarget, "gamescale-server-") {
			var available []string
			for _, s := range servers {
				available = append(available, s.Name)
			}
			return nil, fmt.Errorf("unknown server %q; available: %s", *serverTarget, strings.Join(available, ", "))
		}
	}
	state.Server = *serverTarget

	if state.Status == "approved" && state.Hostname != "" {
		common.Hostname = state.Hostname
		_ = enrollment.SaveState(common.StateDir, state)
		return &tsnode.Options{
			Logf: logf,
		}, nil
	}

	if state.Status == "rejected" || state.Status == "expired" {
		clearTsnetFiles(common.StateDir)
	}

	resp, err := ctrl.CreateEnrollment(ctx, common.Name)
	if err != nil {
		return nil, fmt.Errorf("create enrollment: %w", err)
	}
	state.EnrollmentID = resp.EnrollmentID
	state.Hostname = resp.Hostname
	state.Status = "key_issued"
	common.AuthKey = resp.AuthKey
	common.Hostname = resp.Hostname
	if err := enrollment.SaveState(common.StateDir, state); err != nil {
		return nil, err
	}

	opts := &tsnode.Options{
		Logf: logf,
		OnNeedsMachineAuth: func(ctx context.Context, status *ipnstate.Status) error {
			nodeKey := status.Self.PublicKey.String()
			stableID := string(status.Self.ID)
			if logf != nil {
				logf("claiming machine authentication for node %s...", state.Hostname)
			}

			_, err := ctrl.ClaimEnrollment(ctx, state.EnrollmentID, nodeKey, stableID)
			if err != nil {
				return fmt.Errorf("claim enrollment: %w", err)
			}
			state.Status = "claimed"
			_ = enrollment.SaveState(common.StateDir, state)

			ticker := time.NewTicker(2 * time.Second)
			defer ticker.Stop()

			for {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-ticker.C:
					enStatus, err := ctrl.GetEnrollment(ctx, state.EnrollmentID)
					if err != nil {
						if logf != nil {
							logf("polling enrollment status: %v", err)
						}
						continue
					}
					switch enStatus.Status {
					case "pending_approval", "claimed":
						if logf != nil {
							logf("waiting for admin approval...")
						}
					case "approved":
						if logf != nil {
							logf("enrollment approved!")
						}
						state.Status = "approved"
						_ = enrollment.SaveState(common.StateDir, state)
						return nil
					case "rejected", "expired":
						state.Status = enStatus.Status
						_ = enrollment.SaveState(common.StateDir, state)
						return fmt.Errorf("enrollment was %s", enStatus.Status)
					}
				}
			}
		},
	}

	return opts, nil
}
