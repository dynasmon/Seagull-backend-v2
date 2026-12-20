package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/auditstore"
	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/internal/clickhouse"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/run"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/service"
)

const (
	firstVerification = time.Minute
	verificationPage  = 4096
)

func main() {
	ctx, stop := run.SignalContext(context.Background())
	defer stop()

	if err := writer(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "audit-writer: %v\n", err)
		os.Exit(1)
	}
}

// The only consumer of the audit trail and the only process that writes its
// store. It has a failure domain of its own: a store outage costs how current
// the trail a reviewer reads is, and never an action of the components it
// audits, which hand their events to the backbone and go on.
func writer(ctx context.Context) error {
	settings, err := load(config.FromEnvironment())
	if err != nil {
		return err
	}

	// Read once and kept in this process alone, the only one that seals the
	// trail. A writer that cannot read its key does not start, since a trail
	// chained without checkpoints is one whose tail can be removed unseen.
	signingKeyPEM, err := os.ReadFile(settings.signingKeyFile)
	if err != nil {
		return fmt.Errorf("read the audit signing key: %w", err)
	}
	signingKey, err := audit.ParseSigningKey(signingKeyPEM)
	if err != nil {
		return err
	}

	platform, err := service.New(settings.service)
	if err != nil {
		return err
	}
	denials := broker.NewDenials(platform.Metrics())
	settings.security = settings.security.Observed(denials)
	platform.Health().Register("backbone-access", denials.Check)

	store, err := clickhouse.NewAuditStore(settings.store)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()

	// Migrations are applied by store-migrator, never here. This only refuses to
	// run against a store behind the schema it ships.
	schemaCtx, cancel := context.WithTimeout(ctx, settings.store.Timeout)
	defer cancel()
	if err := store.VerifySchema(schemaCtx); err != nil {
		return err
	}

	reading := broker.NewConsumerMetrics(platform.Metrics())
	consumer, err := broker.NewConsumer(broker.ConsumerConfig{
		Brokers:       settings.brokers,
		Topic:         settings.topology.Audit.Name,
		Group:         serviceName,
		ClientID:      serviceName,
		MaxRecords:    settings.batchRecords,
		FetchMaxWait:  settings.fetchMaxWait,
		FetchMinBytes: settings.fetchMinBytes,
		Metrics:       reading,
		Security:      settings.security,
		Logger:        platform.Logger(),
	})
	if err != nil {
		return err
	}
	defer consumer.Close()

	// The topology is applied by backbone-migrator, never here. This only refuses
	// to consume when a topic it depends on is missing or reshaped: a chain is
	// kept on one partition by its key, and a repartitioned topic would move it.
	topologyCtx, cancelTopology := context.WithTimeout(ctx, settings.store.Timeout)
	defer cancelTopology()
	drift, err := consumer.VerifyTopics(topologyCtx, settings.topology.Audit, settings.topology.AuditQuarantine)
	if err != nil {
		return err
	}
	for _, entry := range drift {
		platform.Logger().Warn("backbone_topology_drift", slog.String("drift", entry))
	}
	broker.LogDurability(ctx, platform.Logger(), settings.topology.Audit, settings.topology.AuditQuarantine)
	broker.ObserveDurability(platform.Metrics(), settings.topology.Audit, settings.topology.AuditQuarantine)

	refused, err := broker.NewQuarantine(broker.Config{
		Brokers:         settings.brokers,
		Topic:           settings.topology.AuditQuarantine.Name,
		MaxMessageBytes: settings.topology.AuditQuarantine.MaxMessageBytes,
		ClientID:        serviceName,
		Security:        settings.security,
	}, settings.topology.Audit.Name, reading)
	if err != nil {
		return err
	}
	defer refused.Close()

	instruments := auditstore.NewMetrics(platform.Metrics())
	component, err := auditstore.NewWriter(auditstore.WriterOptions{
		Source:        source{consumer: consumer},
		Store:         store,
		Quarantine:    quarantine{topic: refused},
		Metrics:       instruments,
		Logger:        platform.Logger(),
		SigningKey:    signingKey,
		WriteTimeout:  settings.store.Timeout,
		RetryDelay:    settings.retryDelay,
		MaxRetryDelay: settings.maxRetryDelay,
	})
	if err != nil {
		return err
	}

	keeper, err := auditstore.NewKeeper(auditstore.KeeperOptions{
		Store:       store,
		Metrics:     instruments,
		Logger:      platform.Logger(),
		SigningKey:  signingKey,
		Interval:    settings.verifyInterval,
		FirstPass:   firstVerification,
		Retention:   settings.retention,
		PageRecords: verificationPage,
		Timeout:     settings.store.Timeout,
	})
	if err != nil {
		return err
	}

	platform.Health().Register("audit-store", store.Ping)
	platform.Health().Register("backbone", consumer.Ping)
	platform.Add(component, keeper)

	platform.Logger().Info("audit_writer_configured",
		slog.String("topic", settings.topology.Audit.Name),
		slog.String("quarantine_topic", settings.topology.AuditQuarantine.Name),
		slog.String("group", serviceName),
		slog.Int("batch_records", settings.batchRecords),
		slog.String("store_database", settings.store.Database),
		slog.String("signing_key_id", hex.EncodeToString(audit.KeyID(signingKey.Public().(ed25519.PublicKey)))),
		slog.Duration("retention", settings.retention),
		slog.Duration("verify_interval", settings.verifyInterval),
	)

	return platform.Run(ctx)
}
