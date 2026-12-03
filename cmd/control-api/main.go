package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/agentpolicy"
	"github.com/dynasmon/Seagull-backend-v2/internal/agentupdate"
	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/authz"
	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/internal/clickhouse"
	"github.com/dynasmon/Seagull-backend-v2/internal/control"
	"github.com/dynasmon/Seagull-backend-v2/internal/pki"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/ratelimit"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/run"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/service"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/tlsx"
	"github.com/dynasmon/Seagull-backend-v2/internal/policyfile"
	"github.com/dynasmon/Seagull-backend-v2/internal/postgres"
	"github.com/dynasmon/Seagull-backend-v2/internal/ruleset"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
	controlv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/control/v1"
)

func main() {
	ctx, stop := run.SignalContext(context.Background())
	defer stop()

	if err := controlAPI(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "control-api: %v\n", err)
		os.Exit(1)
	}
}

func controlAPI(ctx context.Context) error {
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

	instruments := control.NewMetrics(platform.Metrics())

	registry, err := control.NewRegistry(control.RegistryOptions{
		Source:  policySource(settings.policyFile),
		Metrics: instruments,
		Logger:  platform.Logger(),
	})
	if err != nil {
		return err
	}

	key, err := sessionKey(settings)
	if err != nil {
		return err
	}
	issuer, err := authz.NewIssuer(key, settings.sessionLife)
	if err != nil {
		return err
	}
	sessions, err := control.NewSessions(control.SessionOptions{
		Issuer:     issuer,
		PerSubject: settings.sessionsPer,
		Capacity:   settings.sessionsTotal,
	})
	if err != nil {
		return err
	}

	var operators *ratelimit.Limiter
	if settings.rateLimited {
		operators = ratelimit.NewLimiter(settings.ratePerSecond, settings.rateBurst, settings.trackedCallers)
	} else {
		platform.Logger().Warn("rate_limit_off", slog.String("setting", rateSetting))
	}

	published, err := publishedRulesets(ctx, settings, platform)
	if err != nil {
		return err
	}
	defer published.close()

	administered := rulesets{catalogue: published.catalogue, publisher: published.publisher, largest: settings.topology.Rulesets.LargestRecord()}
	startingCtx, cancelStarting := context.WithTimeout(ctx, settings.startTimeout)
	defer cancelStarting()
	if err := administered.starting(startingCtx, os.DirFS(settings.rules), time.Now(), platform.Logger()); err != nil {
		return err
	}

	raised, err := postgres.New(ctx, settings.alerts)
	if err != nil {
		return err
	}
	defer func() { _ = raised.Close() }()

	alertCtx, cancelAlerts := context.WithTimeout(ctx, settings.alerts.Timeout)
	defer cancelAlerts()
	if err := raised.VerifySchema(alertCtx); err != nil {
		return err
	}

	admissions, err := broker.NewAgents(broker.Config{
		Brokers:         settings.brokers,
		Topic:           settings.topology.Agents.Name,
		MaxMessageBytes: settings.topology.Agents.MaxMessageBytes,
		ClientID:        serviceName,
		Security:        settings.security,
	})
	if err != nil {
		return err
	}
	defer admissions.Close()

	decisions, err := broker.NewAgentFindings(broker.Config{
		Brokers:         settings.brokers,
		Topic:           settings.topology.AgentFindings.Name,
		MaxMessageBytes: settings.topology.AgentFindings.MaxMessageBytes,
		ClientID:        serviceName,
		Security:        settings.security,
	})
	if err != nil {
		return err
	}
	defer decisions.Close()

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

	agentCtx, cancelAgents := context.WithTimeout(ctx, settings.startTimeout)
	defer cancelAgents()
	drift, err := admissions.VerifyTopics(agentCtx, settings.topology.Agents, settings.topology.AgentFindings, settings.topology.Audit)
	if err != nil {
		return err
	}
	for _, entry := range drift {
		platform.Logger().Warn("backbone_topology_drift", slog.String("drift", entry))
	}
	broker.LogDurability(ctx, platform.Logger(), settings.topology.Rulesets, settings.topology.Agents, settings.topology.AgentFindings, settings.topology.Audit)
	broker.ObserveDurability(platform.Metrics(), settings.topology.Rulesets, settings.topology.Agents, settings.topology.AgentFindings, settings.topology.Audit)

	trail, err := control.NewTrail(control.TrailOptions{
		Outbox:  raised.Audit(),
		Topic:   recorded,
		Metrics: instruments,
		Logger:  platform.Logger(),
		Every:   settings.announceEvery,
		Batch:   settings.announceBatch,
	})
	if err != nil {
		return err
	}
	if err := pinned(ctx, trail, registry.Current(), settings.alerts.Timeout); err != nil {
		return err
	}
	rulesetsRecorded, err := newRulesetTrail(published.catalogue, trail, platform.Logger(), settings.announceEvery)
	if err != nil {
		return err
	}
	administered.trail = rulesetsRecorded

	guard, err := control.NewGuard(control.GuardOptions{
		Sessions: sessions,
		Registry: registry,
		Limiter:  operators,
		Trail:    trail,
		Metrics:  instruments,
		Logger:   platform.Logger(),
	})
	if err != nil {
		return err
	}

	seen, err := clickhouse.NewLiveness(settings.telemetry, settings.livenessHorizon, settings.livenessBackdating)
	if err != nil {
		return err
	}
	defer func() { _ = seen.Close() }()

	postures, err := clickhouse.NewAssessmentStore(settings.telemetry)
	if err != nil {
		return err
	}
	defer func() { _ = postures.Close() }()

	found, err := clickhouse.NewAgentFindingStore(settings.telemetry)
	if err != nil {
		return err
	}
	defer func() { _ = found.Close() }()

	announcer, err := control.NewAnnouncer(control.AnnouncerOptions{
		Agents:     raised.Agents(),
		Admissions: admissions,
		Metrics:    instruments,
		Logger:     platform.Logger(),
		Every:      settings.announceEvery,
		Batch:      settings.announceBatch,
	})
	if err != nil {
		return err
	}

	carrier, err := control.NewFindingAnnouncer(control.FindingAnnouncerOptions{
		Replacements: raised.Agents(),
		Decisions:    decisions,
		Metrics:      instruments,
		Logger:       platform.Logger(),
		Every:        settings.announceEvery,
		Batch:        settings.announceBatch,
	})
	if err != nil {
		return err
	}

	transport, err := mutualTransport(settings)
	if err != nil {
		return err
	}

	authority, bundle, err := agentAuthority(settings)
	if err != nil {
		return err
	}

	renewalTransport, err := agentTransport(settings)
	if err != nil {
		return err
	}
	enrollmentTransport, err := enrollingTransport(settings)
	if err != nil {
		return err
	}

	signers, accepted, err := agentPolicySigners(settings)
	if err != nil {
		return err
	}

	updateRoot, anchored, err := agentUpdateRoot(settings)
	if err != nil {
		return err
	}

	options := control.ServerOptions{
		Address:         settings.address,
		TLS:             transport,
		Guard:           guard,
		Sessions:        sessions,
		Registry:        registry,
		Rulesets:        administered,
		Alerts:          raised,
		Incidents:       raised.Incidents(),
		Agents:          raised.Agents(),
		Admissions:      admissions,
		Liveness:        seen,
		Reports:         seen,
		Postures:        postures,
		Findings:        found,
		Authority:       authority,
		TrustBundle:     bundle,
		CertificateLife: settings.certificateLife,
		RenewalAddress:  settings.renewalAddress,
		RenewalTLS:      renewalTransport,
		RenewalLimiter: ratelimit.NewLimiter(
			settings.renewalsPerSecond, settings.renewalBurst, settings.trackedRenewalAgent),
		ReplacedTolerance: settings.replacedTolerance,
		EnrollmentTokens:  raised.EnrollmentTokens(),
		EnrollmentAddress: settings.enrollmentAddress,
		EnrollmentTLS:     enrollmentTransport,
		EnrollmentLimiter: ratelimit.NewLimiter(
			settings.enrollmentsPerSecond, settings.enrollmentBurst, settings.trackedEnrolling),
		Policies:      raised.AgentPolicies(),
		PolicySigners: signers,
		PolicyLimiter: ratelimit.NewLimiter(
			settings.policyPullsPerSecond, settings.policyPullBurst, settings.trackedPolicyAgents),
		Updates:    raised.AgentUpdates(),
		UpdateRoot: updateRoot,
		UpdateLimiter: ratelimit.NewLimiter(
			settings.updatePullsPerSecond, settings.updatePullBurst, settings.trackedUpdateAgents),
		DescriptorLimiter: ratelimit.NewLimiter(
			settings.descriptionsPerSecond, settings.descriptionBurst, settings.trackedDescribed),
		Rollouts:        raised.AgentRollouts(),
		Dispositions:    raised.Dispositions(),
		Trail:           trail,
		Metrics:         instruments,
		Instrumentation: platform.HTTP(),
		Logger:          platform.Logger(),
		ReadTimeout:     settings.readTimeout,
		WriteTimeout:    settings.writeTimeout,
		IdleTimeout:     settings.idleTimeout,
		ShutdownTimeout: platform.ShutdownTimeout(),
	}

	listener, err := control.NewServer(options)
	if err != nil {
		return err
	}
	renewals, err := control.NewRenewalServer(options)
	if err != nil {
		return err
	}
	enrollments, err := control.NewEnrollmentServer(options)
	if err != nil {
		return err
	}

	policy := registry.Current()
	platform.Logger().Info("control_api_configured",
		slog.String("address", listener.Address()),
		slog.String("policy", policy.ID().String()),
		slog.Int("roles", policy.Roles()),
		slog.Int("bindings", policy.Bindings()),
		slog.Duration("session_lifetime", settings.sessionLife),
		slog.Bool("session_key_configured", !settings.sessionKey.Empty()),
		slog.String("rulesets_topic", settings.topology.Rulesets.Name),
		slog.Int("rulesets_published", published.catalogue.Count()),
		slog.String("ruleset_active", published.catalogue.Activation().GetRulesetId()),
		slog.Int("ruleset_activations", len(published.catalogue.Activations())),
		slog.String("alert_store_database", settings.alerts.Database),
		slog.String("agents_topic", settings.topology.Agents.Name),
		slog.String("agent_findings_topic", settings.topology.AgentFindings.Name),
		slog.Duration("liveness_horizon", settings.livenessHorizon),
		slog.Duration("liveness_backdating", settings.livenessBackdating),
		slog.Any("permissions_not_shown_to_callers", control.Unnamed()),
		slog.String("renewal_address", renewals.Address()),
		slog.String("enrollment_address", enrollments.Address()),
		slog.String("agent_authority", authority.Subject()),
		slog.Time("agent_authority_expires_at", authority.NotAfter()),
		slog.Duration("agent_certificate_lifetime", settings.certificateLife),
		slog.Int("agent_policy_signers", accepted),
		slog.Uint64("agent_update_root", anchored),
		slog.Duration("agent_rollout_interval", settings.rolloutEvery),
		slog.Duration("agent_fleet_interval", settings.fleetEvery),
	)

	platform.Health().Register("backbone", published.publisher.Ping)
	platform.Health().Register("alert-store", raised.Ping)
	platform.Health().Register("telemetry-store", seen.Ping)
	platform.Add(published.follower(platform.Logger(), rulesetsRecorded.poke))
	platform.Add(listener)
	platform.Add(renewals)
	platform.Add(enrollments)
	platform.Add(announcer)
	platform.Add(carrier)
	platform.Add(trail)
	platform.Add(rulesetsRecorded)
	platform.Add(sweeper{sessions: sessions, every: settings.sessionLife})
	fleet, err := control.NewFleetReader(control.FleetReaderOptions{
		Registry: raised.Agents(),
		Reports:  seen,
		Findings: found,
		Metrics:  instruments,
		Logger:   platform.Logger(),
		Every:    settings.fleetEvery,
	})
	if err != nil {
		return err
	}
	platform.Add(fleet)
	if updateRoot != nil {
		evaluator, err := control.NewRolloutEvaluator(control.RolloutEvaluatorOptions{
			Rollouts:   raised.AgentRollouts(),
			Updates:    raised.AgentUpdates(),
			UpdateRoot: updateRoot,
			Reports:    seen,
			Trail:      trail,
			Metrics:    instruments,
			Logger:     platform.Logger(),
			Every:      settings.rolloutEvery,
		})
		if err != nil {
			return err
		}
		platform.Add(evaluator)
	}

	return platform.Run(ctx)
}

// The caller is authenticated by certificate, so this listener has no plaintext
// mode and no mode without a client certificate authority: without one there is
// nobody to be authorised as.
func mutualTransport(settings configuration) (*tls.Config, error) {
	material, err := tlsx.NewMaterial(settings.certificateFile, settings.keyFile, settings.callerCAFile)
	if err != nil {
		return nil, err
	}
	return material.MutualServerConfig()
}

// The renewal listener terminates the agent trust domain and the one above it
// terminates the operator domain, so an agent key cannot reach the administrative
// surface and an operator key cannot renew an agent's certificate. The enrollment
// listener presents the same server identity and asks for no certificate: an
// installation enrolling holds none yet.
func agentTransport(settings configuration) (*tls.Config, error) {
	material, err := tlsx.NewMaterial(settings.renewalCertFile, settings.renewalKeyFile, settings.agentCAFile)
	if err != nil {
		return nil, err
	}
	return material.MutualServerConfig()
}

func enrollingTransport(settings configuration) (*tls.Config, error) {
	material, err := tlsx.NewMaterial(settings.renewalCertFile, settings.renewalKeyFile, "")
	if err != nil {
		return nil, err
	}
	return material.ServerConfig(), nil
}

// The private key is read once and kept in this process. A control plane that
// cannot read the authority it signs with does not serve, because an estate whose
// certificates silently stopped being renewable expires all at once.
func agentAuthority(settings configuration) (*pki.Authority, func() ([]byte, error), error) {
	certificatePEM, err := os.ReadFile(settings.authorityFile)
	if err != nil {
		return nil, nil, fmt.Errorf("read the agent authority certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(settings.authorityKeyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("read the agent authority key: %w", err)
	}
	authority, err := pki.NewAuthority(certificatePEM, keyPEM)
	if err != nil {
		return nil, nil, err
	}

	bundle := func() ([]byte, error) {
		read, err := os.ReadFile(settings.trustBundleFile)
		if err != nil {
			return nil, fmt.Errorf("read the agent trust bundle: %w", err)
		}
		return read, nil
	}
	held, err := bundle()
	if err != nil {
		return nil, nil, err
	}
	if err := pki.Trusts(held, authority); err != nil {
		return nil, nil, err
	}
	return authority, bundle, nil
}

func agentPolicySigners(settings configuration) (func() (*agentpolicy.Signers, error), int, error) {
	if settings.policySignersFile == "" {
		return nil, 0, nil
	}
	read := func() (*agentpolicy.Signers, error) {
		content, err := os.ReadFile(settings.policySignersFile)
		if err != nil {
			return nil, fmt.Errorf("read the agent policy signers: %w", err)
		}
		return agentpolicy.ParseSigners(content)
	}
	held, err := read()
	if err != nil {
		return nil, 0, err
	}
	return read, held.Count(), nil
}

// The root an operator provisioned, read again whenever it is needed so it can be
// replaced without a restart, and refused at start when it is not a root its
// own keys signed.
func agentUpdateRoot(settings configuration) (func() (*agentupdate.Root, error), uint64, error) {
	if settings.updateRootFile == "" {
		return nil, 0, nil
	}
	read := func() (*agentupdate.Root, error) {
		content, err := os.ReadFile(settings.updateRootFile)
		if err != nil {
			return nil, fmt.Errorf("read the agent update root: %w", err)
		}
		return agentupdate.Anchor(content, time.Now())
	}
	held, err := read()
	if err != nil {
		return nil, 0, err
	}
	return read, held.Version(), nil
}

// The policy a process decides by is part of the record: a change reads as a new
// digest, and a process that cannot record what it was pinned to does not serve.
func pinned(ctx context.Context, trail *control.Trail, policy *authz.Policy, timeout time.Duration) error {
	recordCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return trail.Succeeded(recordCtx, audit.Draft{
		Actor:    audit.Platform(control.Component),
		Origin:   audit.Origin{Component: control.Component},
		At:       time.Now(),
		Action:   auditv1.Event_ACTION_ACCESS_POLICY_LOADED,
		Resource: controlv1.Resource_RESOURCE_POLICIES,
		Change:   audit.Change{After: policy.ID().String()},
	})
}

func policySource(path string) control.Source {
	directory, name := filepath.Split(path)
	if directory == "" {
		directory = "."
	}
	return control.SourceFunc(func() (*authz.Policy, error) {
		return policyfile.Policy(os.DirFS(directory), name)
	})
}

// A key nobody configured is a key nobody shares: the sessions this process
// issues stop being spendable when it stops running.
func sessionKey(settings configuration) ([]byte, error) {
	if settings.sessionKey.Empty() {
		return authz.RandomSessionKey()
	}
	return []byte(settings.sessionKey.Reveal()), nil
}

type sweeper struct {
	sessions *control.Sessions
	every    time.Duration
}

func (s sweeper) Name() string { return "session-sweeper" }

func (s sweeper) Run(ctx context.Context) error {
	ticker := time.NewTicker(s.every)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			s.sessions.Sweep(time.Now())
		}
	}
}

// Where published rulesets live, read whole before this process answers about
// them: a control plane that has seen half the log would report an estate that
// nobody has.
type rulesetLog struct {
	catalogue *ruleset.Catalogue
	publisher *broker.Rulesets
	reader    *broker.StateLog
}

func publishedRulesets(ctx context.Context, settings configuration, platform *service.Service) (rulesetLog, error) {
	publisher, err := broker.NewRulesets(broker.Config{
		Brokers:         settings.brokers,
		Topic:           settings.topology.Rulesets.Name,
		MaxMessageBytes: settings.topology.Rulesets.MaxMessageBytes,
		ClientID:        serviceName,
		Security:        settings.security,
	})
	if err != nil {
		return rulesetLog{}, err
	}

	reader, err := broker.NewStateLog(broker.Config{
		Brokers:  settings.brokers,
		Topic:    settings.topology.Rulesets.Name,
		ClientID: serviceName,
		Security: settings.security,
	}, settings.logRecords)
	if err != nil {
		publisher.Close()
		return rulesetLog{}, err
	}

	held := rulesetLog{catalogue: ruleset.NewCatalogue(), publisher: publisher, reader: reader}

	startCtx, cancel := context.WithTimeout(ctx, settings.startTimeout)
	defer cancel()

	drift, err := reader.VerifyTopics(startCtx, settings.topology.Rulesets)
	if err != nil {
		held.close()
		return rulesetLog{}, err
	}
	for _, entry := range drift {
		platform.Logger().Warn("backbone_topology_drift", slog.String("drift", entry))
	}
	if err := reader.Replay(startCtx, held.applying(platform.Logger())); err != nil {
		held.close()
		return rulesetLog{}, err
	}
	return held, nil
}

// A record that cannot be read is counted and stepped over rather than allowed
// to end the replay: one unreadable ruleset must not take away the ability to
// publish a good one.
func (l rulesetLog) applying(logger *slog.Logger) broker.Deliver {
	return func(_ context.Context, records []broker.Record) error {
		for _, record := range records {
			if err := l.catalogue.Read(record.Value, broker.Desired(record.Key)); err != nil {
				logger.Warn("ruleset_record_refused",
					slog.Int64("offset", record.Offset),
					slog.String("key", string(record.Key)),
					slog.String("error", err.Error()),
				)
			}
		}
		return nil
	}
}

func (l rulesetLog) follower(logger *slog.Logger, applied func()) follower {
	apply := l.applying(logger)
	return follower{reader: l.reader, deliver: func(ctx context.Context, records []broker.Record) error {
		err := apply(ctx, records)
		applied()
		return err
	}}
}

func (l rulesetLog) close() {
	if l.publisher != nil {
		l.publisher.Close()
	}
	if l.reader != nil {
		l.reader.Close()
	}
}

type follower struct {
	reader  *broker.StateLog
	deliver broker.Deliver
}

func (f follower) Name() string { return "ruleset-log" }

func (f follower) Run(ctx context.Context) error {
	if err := f.reader.Follow(ctx, f.deliver); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}
