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
	"time"

	"gamescale/control"
	"gamescale/control/adminui"
	"gamescale/control/api"
	"gamescale/control/auth"
	"gamescale/control/store"
	"gamescale/control/tsapi"
	"gamescale/internal/cli"
	"gamescale/internal/updater"

	"github.com/gofiber/fiber/v3"
)

func main() {
	fs := flag.NewFlagSet("gamescale-control", flag.ContinueOnError)
	var configPath string
	var noUpdate bool
	fs.StringVar(&configPath, "config", "", "Optional config file path (YAML/JSON/TOML)")
	fs.BoolVar(&noUpdate, "no-update", false, "Disable launch-time auto-update check (env: $GAMESCALE_NO_UPDATE)")
	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}

	cfg, err := control.LoadConfig(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "control config error: %v\n", err)
		os.Exit(2)
	}

	updater.RunOnLaunch("gamescale-control", cli.Version, noUpdate)

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	exitCode := 0
	defer func() {
		if exitCode != 0 {
			os.Exit(exitCode)
		}
	}()
	defer st.Close()

	tsClient := tsapi.New(cfg.TSAPIBaseURL)
	if tsCfg, err := st.GetTailscaleConfig(cfg.MasterKey); err == nil && tsCfg != nil {
		tsClient.Configure(tsCfg.ClientOAuthID, tsCfg.ClientOAuthSecret, tsCfg.AdminOAuthID, tsCfg.AdminOAuthSecret, tsCfg.Tailnet)
		log.Printf("configured tailscale client for tailnet %s", tsCfg.Tailnet)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	gAuth, err := auth.NewGoogleAuth(ctx, cfg.GoogleClientID, cfg.GoogleClientSecret, cfg.GoogleIssuerURL, cfg.PublicURL)
	if err != nil {
		log.Fatalf("init google auth: %v", err)
	}

	routerCfg := api.Config{
		MasterKey:            cfg.MasterKey,
		JWTSecret:            cfg.JWTSecret,
		BootstrapAdminEmails: cfg.BootstrapAdminEmails,
		TSAPIBaseURL:         cfg.TSAPIBaseURL,
		PublicURL:            cfg.PublicURL,
	}
	router := api.NewRouter(routerCfg, st, tsClient, gAuth)

	reaper := api.NewReaper(st, tsClient, 15*time.Minute, 7*24*time.Hour)
	reaper.Start(ctx, 60*time.Second)
	defer reaper.Stop()

	signalCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	app := router.App()
	adminui.Mount(app)
	app.Hooks().OnPostShutdown(func(err error) error {
		if err != nil {
			log.Printf("http server shutdown error: %v", err)
		}
		return nil
	})

	log.Printf("gamescale-control listening on %s", cfg.ListenAddr)
	if err := app.Listen(cfg.ListenAddr, fiber.ListenConfig{
		ListenerNetwork:       "tcp",
		GracefulContext:       signalCtx,
		ShutdownTimeout:       5 * time.Second,
		DisableStartupMessage: true,
	}); err != nil {
		log.Printf("http server error: %v", err)
		exitCode = 1
	}
}
