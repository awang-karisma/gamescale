package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gamescale/control"
	"gamescale/control/api"
	"gamescale/control/auth"
	"gamescale/control/store"
	"gamescale/control/tsapi"
)

func main() {
	fs := flag.NewFlagSet("gamescale-control", flag.ContinueOnError)
	var configPath string
	fs.StringVar(&configPath, "config", "", "Optional config file path (YAML/JSON/TOML)")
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

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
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
	}
	router := api.NewRouter(routerCfg, st, tsClient, gAuth)

	reaper := api.NewReaper(st, tsClient, 15*time.Minute, 7*24*time.Hour)
	reaper.Start(ctx, 60*time.Second)
	defer reaper.Stop()

	server := &http.Server{
		Addr:    cfg.ListenAddr,
		Handler: router.Handler(),
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	go func() {
		log.Printf("gamescale-control listening on %s", cfg.ListenAddr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %v", err)
		}
	}()

	<-sigCh
	log.Printf("shutting down gamescale-control...")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	_ = server.Shutdown(shutdownCtx)
}
