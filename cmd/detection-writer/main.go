package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/internal/clickhouse"
	"github.com/dynasmon/Seagull-backend-v2/internal/detectionstore"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/run"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/service"
)

func main() {
	ctx, stop := run.SignalContext(context.Background())
	defer stop()

	if err := writer(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "detection-writer: %v\n", err)
		os.Exit(1)
	}
}

// The consumer that makes a detection queryable. It reads what the analysis
// engine decided and knows nothing about how it was decided: no rule, no
// ruleset, no engine. The two meet on the backbone and nowhere else.
func writer(ctx context.Context) error {
	settings, err := load(config.FromEnvironment())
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

	store, err := clickhouse.NewDetectionStore(settings.store)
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
		Topic:         settings.topology.Detections.Name,
		Group:         serviceName,
		ClientID:      serviceName,
		MaxRecords:    settings.batchDetections,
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
	// to consume when a topic it depends on is missing or reshaped.
	topologyCtx, cancelTopology := context.WithTimeout(ctx, settings.store.Timeout)
	defer cancelTopology()
	drift, err := consumer.VerifyTopics(topologyCtx, settings.topology.Detections, settings.topology.DetectionsQuarantine)
	if err != nil {
		return err
	}
	for _, entry := range drift {
		platform.Logger().Warn("backbone_topology_drift", slog.String("drift", entry))
	}
	broker.LogDurability(ctx, platform.Logger(), settings.topology.Detections, settings.topology.DetectionsQuarantine)
	broker.ObserveDurability(platform.Metrics(), settings.topology.Detections, settings.topology.DetectionsQuarantine)

	refused, err := broker.NewQuarantine(broker.Config{
		Brokers:         settings.brokers,
		Topic:           settings.topology.DetectionsQuarantine.Name,
		MaxMessageBytes: settings.topology.DetectionsQuarantine.MaxMessageBytes,
		ClientID:        serviceName,
		Security:        settings.security,
	}, settings.topology.Detections.Name, reading)
	if err != nil {
		return err
	}
	defer refused.Close()

	component, err := detectionstore.NewWriter(detectionstore.WriterOptions{
		Source:        source{consumer: consumer},
		Sink:          store,
		Quarantine:    quarantine{topic: refused},
		Metrics:       detectionstore.NewMetrics(platform.Metrics()),
		Logger:        platform.Logger(),
		WriteTimeout:  settings.store.Timeout,
		RetryDelay:    settings.retryDelay,
		MaxRetryDelay: settings.maxRetryDelay,
	})
	if err != nil {
		return err
	}

	platform.Health().Register("detection-store", store.Ping)
	platform.Health().Register("backbone", consumer.Ping)
	platform.Add(component)

	platform.Logger().Info("detection_writer_configured",
		slog.String("topic", settings.topology.Detections.Name),
		slog.String("quarantine_topic", settings.topology.DetectionsQuarantine.Name),
		slog.String("group", serviceName),
		slog.Int("batch_detections", settings.batchDetections),
		slog.String("store_database", settings.store.Database),
	)

	return platform.Run(ctx)
}
