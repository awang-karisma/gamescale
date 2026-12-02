package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"

	"gamescale/internal/cli"
	"gamescale/internal/tsnode"
	"gamescale/internal/updater"
	"gamescale/server"
	"gamescale/server/controlapi"
)

func main() {
	cli.InitHostinfo("server")
	if err := cli.LoadDotEnv(); err != nil {
		fmt.Fprintf(os.Stderr, "env error: %v\n", err)
		os.Exit(2)
	}
	defaults := cli.CommonFlags{}
	fs := flag.NewFlagSet("gamescale-server", flag.ContinueOnError)
	cli.RegisterCommonFlags(fs, defaults)
	var forwards server.ForwardList
	var serverID, serverToken string
	fs.StringVar(&serverID, "server-id", "", "Game server ID for control plane registration")
	fs.StringVar(&serverToken, "server-token", "", "Service token for control plane authentication")
	fs.Var(&forwards, "forward", "Forward rule <proto>:<tunnelPort>=<target> (repeatable or comma-separated)")
	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}

	v, err := cli.LoadViper("gamescale-server", fs, defaults)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(2)
	}
	common, err := cli.CommonFromViper(v)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid config: %v\n", err)
		os.Exit(2)
	}
	common.Hostname, err = cli.ResolveHostname("server", common.Hostname, common.Name)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hostname error: %v\n", err)
		os.Exit(2)
	}

	if len(forwards) == 0 {
		for _, raw := range cli.StringSliceFromViper(v, "forward", "forwards") {
			if err := forwards.Set(raw); err != nil {
				fmt.Fprintf(os.Stderr, "invalid config: %v\n", err)
				os.Exit(2)
			}
		}
	}

	if serverID == "" {
		serverID = cli.GetStringFromViper(v, "server-id", "server_id")
	}
	if serverToken == "" {
		serverToken = cli.GetStringFromViper(v, "server-token", "server_token")
	}
	_ = os.Setenv("TS_NETSTACK_KEEPALIVE_IDLE", "60s")

	cfg := server.Config{
		CommonFlags: common,
		ServerID:    serverID,
		ServerToken: serverToken,
		Forwards:    forwards,
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "invalid config: %v\n", err)
		os.Exit(2)
	}

	updater.RunOnLaunch("gamescale-server", cli.Version, common.NoUpdate)

	srv, err := server.New(cfg, tsnode.Options{})
	if err != nil {
		log.Printf("server init error: %v", err)
		os.Exit(1)
	}

	runFn := func(ctx context.Context) error {
		if err := srv.Start(ctx); err != nil {
			return err
		}
		if common.ControlAPI != "" && serverID != "" && serverToken != "" {
			st, err := srv.Node().Status(ctx)
			if err != nil {
				return fmt.Errorf("query server status for registration: %w", err)
			}
			sc := controlapi.New(common.ControlAPI, serverToken)
			if err := sc.Register(ctx, serverID, st.Self.PublicKey.String(), string(st.Self.ID)); err != nil {
				return fmt.Errorf("register server with control plane: %w", err)
			}
			log.Printf("server registered with control plane as active (id=%s)", serverID)
		}
		return nil
	}

	os.Exit(cli.RunWithSignal(runFn, srv.Close))
}
