package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/clickhouse"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/buildinfo"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/log"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/run"
)

func main() {
	ctx, stop := run.SignalContext(context.Background())
	defer stop()

	if err := migrate(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "store-migrator: %v\n", err)
		os.Exit(1)
	}
}

func migrate(ctx context.Context) error {
	settings, err := load(config.FromEnvironment())
	if err != nil {
		return err
	}

	logger, err := log.New(os.Stdout, log.Options{
		Level:   settings.logLevel,
		Format:  settings.logFormat,
		Service: serviceName,
		Version: buildinfo.Read().Version,
	})
	if err != nil {
		return err
	}

	migrator, err := clickhouse.NewMigrator(settings.store, logger)
	if err != nil {
		return err
	}
	defer func() { _ = migrator.Close() }()

	// A store answers its own loopback before the address its dependents dial
	// while its image initialises it, so it is asked for a bounded time first.
	if err := run.Until(ctx, settings.wait, time.Second, migrator.Ping); err != nil {
		return err
	}

	// No deadline: a migration takes as long as it takes, and a signal still stops
	// it. Each migration is reported as it is recorded, so partial progress shows
	// even when the run fails.
	applied, err := migrator.Apply(ctx)
	if err != nil {
		return err
	}

	logger.Info("store_schema_current",
		slog.String("database", settings.store.Database),
		slog.Int("applied", len(applied)),
	)

	grants := clickhouse.Grants()
	secrets, err := passwords(settings.principals, grants)
	if err != nil {
		return err
	}
	changed, err := migrator.ApplyGrants(ctx, grants, secrets)
	for _, change := range changed {
		logger.Info("store_principals_changed", slog.String("change", change))
	}
	if err != nil {
		return err
	}
	logger.Info("store_principals_current",
		slog.String("database", settings.store.Database),
		slog.Int("components", len(grants)),
		slog.Int("changes", len(changed)),
	)
	return nil
}
