package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"gamescale/client"
	"gamescale/internal/cli"
	"gamescale/internal/tsnode"
	"gamescale/internal/updater"
)

func main() {
	cli.InitHostinfo("client")
	if err := cli.LoadDotEnv(); err != nil {
		fmt.Fprintf(os.Stderr, "env error: %v\n", err)
		os.Exit(2)
	}

	cfg, opts, err := loadClientConfig(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(2)
	}

	updater.RunOnLaunch("gamescale-client", cli.Version, cfg.NoUpdate)

	if cfg.ControlAPI != "" {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		forwards := client.ForwardList(cfg.Forwards)
		enrollOpts, err := client.RunEnrollment(ctx, &cfg.CommonFlags, &cfg.Server, &forwards, nil, nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "enrollment error: %v\n", err)
			os.Exit(1)
		}
		cfg.Forwards = forwards
		if enrollOpts != nil {
			opts = *enrollOpts
		}
	} else {
		var err error
		cfg.Hostname, err = cli.ResolveHostname("client", cfg.Hostname, cfg.Name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hostname error: %v\n", err)
			os.Exit(2)
		}
	}

	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "invalid config: %v\n", err)
		os.Exit(2)
	}

	cliTunnel, err := client.New(cfg, opts)
	if err != nil {
		log.Printf("client init error: %v", err)
		os.Exit(1)
	}

	os.Exit(cli.RunWithSignal(cliTunnel.Start, cliTunnel.Close))
}

func loadClientConfig(args []string) (client.Config, tsnode.Options, error) {
	defaults := cli.CommonFlags{}
	fs := flag.NewFlagSet("gamescale-client", flag.ContinueOnError)
	cli.RegisterCommonFlags(fs, defaults)
	var serverTarget string
	var forwards client.ForwardList
	var autoLocalIP bool
	fs.StringVar(&serverTarget, "server", "", "Target Tailscale server hostname or IP")
	fs.Var(&forwards, "forward", "Forward rule <proto>:<localSpec>[=<remotePort>] (repeatable or comma-separated)")
	fs.BoolVar(&autoLocalIP, "auto-local-ip", false, "Automatically detect and bind to the machine's local IP instead of 127.0.0.1")

	if err := fs.Parse(args); err != nil {
		return client.Config{}, tsnode.Options{}, err
	}

	v, err := cli.LoadViper("gamescale-client", fs, defaults)
	if err != nil {
		return client.Config{}, tsnode.Options{}, fmt.Errorf("config error: %w", err)
	}
	common, err := cli.CommonFromViper(v)
	if err != nil {
		return client.Config{}, tsnode.Options{}, fmt.Errorf("invalid config: %w", err)
	}
	if serverTarget == "" {
		serverTarget = cli.GetStringFromViper(v, "server")
	}
	if len(forwards) == 0 {
		for _, raw := range cli.StringSliceFromViper(v, "forward", "forwards") {
			if err := forwards.Set(raw); err != nil {
				return client.Config{}, tsnode.Options{}, fmt.Errorf("invalid config: %w", err)
			}
		}
	}
	autoLocalIPSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "auto-local-ip" {
			autoLocalIPSet = true
		}
	})
	if !autoLocalIPSet {
		autoLocalIP = cli.GetBoolFromViper(v, "auto-local-ip", "auto_local_ip")
	}

	return client.Config{
		CommonFlags: common,
		Server:      serverTarget,
		Forwards:    forwards,
		AutoLocalIP: autoLocalIP,
	}, tsnode.Options{}, nil
}
