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
)

func main() {
	cli.InitHostinfo("client")
	if err := cli.LoadDotEnv(); err != nil {
		fmt.Fprintf(os.Stderr, "env error: %v\n", err)
		os.Exit(2)
	}

	defaults := cli.CommonFlags{}
	fs := flag.NewFlagSet("gamescale-client", flag.ContinueOnError)
	cli.RegisterCommonFlags(fs, defaults)
	var serverTarget string
	var forwards client.ForwardList
	fs.StringVar(&serverTarget, "server", "", "Target Tailscale server hostname or IP")
	fs.Var(&forwards, "forward", "Forward rule <proto>:<localSpec>[=<remotePort>] (repeatable or comma-separated)")

	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}

	v, err := cli.LoadViper("gamescale-client", fs, defaults)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(2)
	}
	common, err := cli.CommonFromViper(v)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid config: %v\n", err)
		os.Exit(2)
	}
	if serverTarget == "" {
		serverTarget = cli.GetStringFromViper(v, "server")
	}
	if len(forwards) == 0 {
		for _, raw := range cli.StringSliceFromViper(v, "forward", "forwards") {
			if err := forwards.Set(raw); err != nil {
				fmt.Fprintf(os.Stderr, "invalid config: %v\n", err)
				os.Exit(2)
			}
		}
	}

	opts := tsnode.Options{}
	if common.ControlAPI != "" {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		enrollOpts, err := client.RunEnrollment(ctx, &common, &serverTarget, &forwards, nil, nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "enrollment error: %v\n", err)
			os.Exit(1)
		}
		if enrollOpts != nil {
			opts = *enrollOpts
		}
	} else {
		common.Hostname, err = cli.ResolveHostname("client", common.Hostname, common.Name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hostname error: %v\n", err)
			os.Exit(2)
		}
	}

	cfg := client.Config{
		CommonFlags: common,
		Server:      serverTarget,
		Forwards:    forwards,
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
