package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mabels/verinom/internal/certs"
	"github.com/mabels/verinom/internal/config"
	"github.com/mabels/verinom/internal/dns"
)

func main() {
	cfgPath := flag.String("config", "verinom.yaml", "path to verinom configuration file")
	once := flag.Bool("once", false, "reconcile DNS records once and exit (skips background loop)")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		logger.Error("failed to load config", "err", err)
		os.Exit(1)
	}

	providers := make(map[string]dns.Provider, len(cfg.Providers))
	for name, pcfg := range cfg.Providers {
		prov, err := dns.NewProvider(pcfg)
		if err != nil {
			logger.Error("failed to initialize dns provider", "provider", name, "err", err)
			os.Exit(1)
		}
		providers[name] = prov
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	reconciler := &dns.Reconciler{
		OwnerID: cfg.OwnerID,
		Logger:  logger,
	}

	syncDNS := func() {
		for _, z := range cfg.Zones {
			if err := reconciler.ReconcileZone(ctx, providers[z.Provider], z.Zone, z.Records); err != nil {
				logger.Error("dns reconciliation failed", "zone", z.Zone, "err", err)
			}
		}
	}

	// Initial DNS sync before requesting certificates.
	syncDNS()
	if *once {
		return
	}

	certMgr := certs.NewManager(cfg, providers, logger)
	if err := certMgr.ManageAsync(ctx, cfg.Certificates); err != nil {
		logger.Error("failed to start certificate manager", "err", err)
		os.Exit(1)
	}

	logger.Info("verinom running", "sync_interval", cfg.SyncInterval, "zones", len(cfg.Zones), "cert_groups", len(cfg.Certificates))

	ticker := time.NewTicker(cfg.SyncInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			logger.Info("shutting down verinom")
			return
		case <-ticker.C:
			syncDNS()
		}
	}
}
