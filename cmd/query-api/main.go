package main

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/internal/clickhouse"
	"github.com/dynasmon/Seagull-backend-v2/internal/hunt"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/ratelimit"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/run"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/service"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/tlsx"
	"github.com/dynasmon/Seagull-backend-v2/internal/policyfile"
)

func main() {
	ctx, stop := run.SignalContext(context.Background())
	defer stop()

	if err := queryAPI(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "query-api: %v\n", err)
		os.Exit(1)
	}
}

// The read plane. It holds one read connection to the analytical store, which
// both its hunts and its listings of what assets have and what is wrong with
// them are asked through; it consumes no topic and changes no store: an
// expensive question asked here cannot slow the pipeline that is still admitting
// telemetry, and cannot reach the surface an operator uses to act on what it
// finds. What it was asked is the one thing it writes, to the audit topic, and
// no answer leaves before the backbone holds that record.
func queryAPI(ctx context.Context) error {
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

	recorded, err := broker.NewAudit(broker.Config{
		Brokers:         settings.brokers,
		Topic:           settings.topology.Audit.Name,
		MaxMessageBytes: settings.topology.Audit.MaxMessageBytes,
		ClientID:        serviceName,
		Security:        settings.security,
	})
	if err != nil {
		return err
	}
	defer recorded.Close()

	topicCtx, cancelTopics := context.WithTimeout(ctx, settings.startTimeout)
	defer cancelTopics()
	drift, err := recorded.VerifyTopics(topicCtx, settings.topology.Audit)
	if err != nil {
		return err
	}
	for _, entry := range drift {
		platform.Logger().Warn("backbone_topology_drift", slog.String("drift", entry))
	}
	broker.LogDurability(ctx, platform.Logger(), settings.topology.Audit)
	broker.ObserveDurability(platform.Metrics(), settings.topology.Audit)

	store, err := clickhouse.NewHunter(settings.store)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()

	// Migrations are applied by store-migrator, never here. This only refuses to
	// answer from a store behind the schema it ships, because a missing column is
	// a question answered wrongly rather than not at all.
	schemaCtx, cancel := context.WithTimeout(ctx, settings.store.Timeout)
	defer cancel()
	if err := store.VerifySchema(schemaCtx); err != nil {
		return err
	}

	directory, name := filepath.Split(settings.policyFile)
	if directory == "" {
		directory = "."
	}
	policy, err := policyfile.Policy(os.DirFS(directory), name)
	if err != nil {
		return err
	}
	platform.Logger().Info("policy_pinned",
		slog.String("policy", policy.ID().String()),
		slog.Int("roles", policy.Roles()),
		slog.Int("bindings", policy.Bindings()),
	)

	key, err := cursorKey(settings)
	if err != nil {
		return err
	}
	compiler, err := hunt.NewCompiler(hunt.CompilerOptions{Limits: settings.limits, CursorKey: key})
	if err != nil {
		return err
	}

	instruments := hunt.NewMetrics(platform.Metrics())
	hunter, err := hunt.NewHunter(hunt.HunterOptions{
		Source:   store,
		Compiler: compiler,
		Metrics:  instruments,
		Logger:   platform.Logger(),
	})
	if err != nil {
		return err
	}

	lister, err := hunt.NewLister(hunt.ListerOptions{
		Inventory:       store,
		Vulnerabilities: store,
		Compiler:        compiler,
		Metrics:         instruments,
		Logger:          platform.Logger(),
	})
	if err != nil {
		return err
	}

	auditKeyPEM, err := os.ReadFile(settings.auditKeyFile)
	if err != nil {
		return fmt.Errorf("read the audit public key: %w", err)
	}
	auditKey, err := audit.ParsePublicKey(auditKeyPEM)
	if err != nil {
		return err
	}
	auditor, err := hunt.NewAuditor(hunt.AuditorOptions{
		Trail:    store,
		Compiler: compiler,
		Key:      auditKey,
		Metrics:  instruments,
		Logger:   platform.Logger(),
	})
	if err != nil {
		return err
	}

	capacity, err := hunt.NewCapacity(settings.maxInflight)
	if err != nil {
		return err
	}

	transport, err := mutualTransport(settings)
	if err != nil {
		return err
	}

	var callers *ratelimit.Limiter
	if settings.rateLimited {
		callers = ratelimit.NewLimiter(settings.ratePerSecond, settings.rateBurst, settings.trackedCallers)
	} else {
		platform.Logger().Warn("rate_limit_off", slog.String("setting", rateSetting))
	}

	listener, err := hunt.NewServer(hunt.ServerOptions{
		Address:         settings.address,
		TLS:             transport,
		Grants:          policy,
		Hunter:          hunter,
		Lister:          lister,
		Auditor:         auditor,
		Capacity:        capacity,
		Limiter:         callers,
		Trail:           recorded,
		Metrics:         instruments,
		Instrumentation: platform.HTTP(),
		Logger:          platform.Logger(),
		MaxBodyBytes:    settings.maxBodyBytes,
		ReadTimeout:     settings.readTimeout,
		WriteTimeout:    settings.writeTimeout,
		IdleTimeout:     settings.idleTimeout,
		ShutdownTimeout: platform.ShutdownTimeout(),
	})
	if err != nil {
		return err
	}

	platform.Health().Register("store", store.Ping)
	platform.Health().Register("backbone", recorded.Ping)
	platform.Add(listener)

	platform.Logger().Info("query_api_configured",
		slog.String("address", listener.Address()),
		slog.String("store_database", settings.store.Database),
		slog.String("audit_topic", settings.topology.Audit.Name),
		slog.Duration("window", settings.limits.Window),
		slog.Int("page", settings.limits.Page),
		slog.Int("page_max", settings.limits.MaxPage),
		slog.Duration("read_budget", settings.limits.Timeout),
		slog.Int("max_inflight", settings.maxInflight),
		slog.Bool("rate_limited", settings.rateLimited),
		slog.Float64("rate_per_second", settings.ratePerSecond),
		slog.Int("rate_burst", settings.rateBurst),
		slog.Bool("cursor_key_configured", !settings.cursorKey.Empty()),
		slog.String("audit_key_id", hex.EncodeToString(audit.KeyID(auditKey))),
	)

	return platform.Run(ctx)
}

// The caller a query is authorised as is named by its certificate, so this
// listener has no plaintext mode and no mode without a client certificate
// authority: without one there is nobody for the policy to grant anything to.
func mutualTransport(settings configuration) (*tls.Config, error) {
	material, err := tlsx.NewMaterial(settings.certificateFile, settings.keyFile, settings.callerCAFile)
	if err != nil {
		return nil, err
	}
	return material.MutualServerConfig()
}

// A key nobody configured is generated here and lives as long as the process, so
// the cursors it issued stop being spendable when it stops running. More than
// one replica behind one address has to be given the same key or a page will
// resume on whichever replica issued it and nowhere else.
func cursorKey(settings configuration) ([]byte, error) {
	if settings.cursorKey.Empty() {
		return hunt.RandomCursorKey()
	}
	return []byte(settings.cursorKey.Reveal()), nil
}
