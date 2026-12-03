package control

import (
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/dynasmon/Seagull-backend-v2/internal/agentfinding"
	"github.com/dynasmon/Seagull-backend-v2/internal/agentstatus"
	"github.com/dynasmon/Seagull-backend-v2/internal/authz"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
	agentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/agent/v1"
)

type Metrics struct {
	policy      *prometheus.GaugeVec
	roles       prometheus.Gauge
	bindings    prometheus.Gauge
	pinnedAt    prometheus.Gauge
	reloads     *prometheus.CounterVec
	authn       *prometheus.CounterVec
	authz       *prometheus.CounterVec
	sessions    prometheus.Gauge
	opened      prometheus.Counter
	revoked     *prometheus.CounterVec
	ratelimited prometheus.Counter
	published   *prometheus.CounterVec
	activated   *prometheus.CounterVec
	moved       *prometheus.CounterVec
	correlated  *prometheus.CounterVec
	registered  *prometheus.CounterVec
	announced   *prometheus.CounterVec
	signed      *prometheus.CounterVec
	renewed     *prometheus.CounterVec
	outstanding prometheus.Gauge
	oldest      atomic.Int64
	instructed  *prometheus.CounterVec
	handed      *prometheus.CounterVec
	authorized  *prometheus.CounterVec
	offered     *prometheus.CounterVec
	downloaded  *prometheus.CounterVec
	inForce     prometheus.Gauge
	readings    *prometheus.CounterVec
	gated       *prometheus.CounterVec
	disposals   *prometheus.CounterVec
	tokens      *prometheus.CounterVec
	enrollments *prometheus.CounterVec
	fleet       *prometheus.GaugeVec
	fleetReads  *prometheus.CounterVec
	findings    *prometheus.GaugeVec
	carried     *prometheus.CounterVec
	uncarried   prometheus.Gauge
	presented   *prometheus.CounterVec
	audited     *prometheus.CounterVec
	trailed     *prometheus.CounterVec
	untrailed   prometheus.Gauge
}

func NewMetrics(registry *metrics.Registry) *Metrics {
	instruments := &Metrics{
		policy: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "policy_info",
			Help:      "Identity of the policy the process is pinned to.",
		}, []string{"policy"}),
		roles: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "policy_roles",
			Help:      "Roles the current policy declares.",
		}),
		bindings: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "policy_bindings",
			Help:      "Subjects the current policy binds.",
		}),
		pinnedAt: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "policy_pinned_timestamp_seconds",
			Help:      "When the process last changed the policy it is pinned to.",
		}),
		reloads: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "policy_reloads_total",
			Help:      "Attempts to read the policy source again, by what came of them.",
		}, []string{"outcome"}),
		authn: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "authentications_total",
			Help:      "Attempts to establish who a caller is, by what came of them.",
		}, []string{"outcome"}),
		authz: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "authorizations_total",
			Help:      "Decisions about what a caller may do, by why they were decided that way.",
		}, []string{"reason", "resource", "action"}),
		sessions: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "sessions_live",
			Help:      "Sessions this process has minted and still honours.",
		}),
		opened: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "sessions_opened_total",
			Help:      "Sessions minted.",
		}),
		revoked: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "sessions_ended_total",
			Help:      "Sessions that stopped being spendable, by what ended them.",
		}, []string{"cause"}),
		ratelimited: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "rate_limited_total",
			Help:      "Requests refused for spending more than a caller's share.",
		}),
		published: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "rulesets_published_total",
			Help:      "Attempts to publish a ruleset, by what came of them.",
		}, []string{"outcome"}),
		activated: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "rulesets_activated_total",
			Help:      "Attempts to activate a published ruleset, by what came of them.",
		}, []string{"outcome"}),
		moved: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "alerts_moved_total",
			Help:      "Attempts to move an alert, by the state it reached or by refusal.",
		}, []string{"outcome"}),
		correlated: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "incidents_moved_total",
			Help:      "Attempts to move an incident, by the state it reached or by refusal.",
		}, []string{"outcome"}),
		registered: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "agents_moved_total",
			Help:      "Attempts to register or move an agent, by the state it reached or by refusal.",
		}, []string{"outcome"}),
		announced: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "agent_admissions_total",
			Help:      "Attempts to tell the data plane what was decided about an agent, by what came of them.",
		}, []string{"outcome"}),
		signed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "agent_certificates_issued_total",
			Help:      "Certificates an operator asked the platform to sign, by the state the agent reached or by refusal.",
		}, []string{"outcome"}),
		renewed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "agent_certificates_renewed_total",
			Help:      "Certificates an agent asked to replace with the one it held, by what came of them.",
		}, []string{"outcome"}),
		outstanding: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "agent_admissions_outstanding",
			Help:      "Agents whose recorded state the data plane has not been told about.",
		}),
		instructed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "agent_policies_published_total",
			Help:      "Signed agent policies an operator asked the platform to publish, by what came of them.",
		}, []string{"outcome"}),
		handed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "agent_policies_served_total",
			Help:      "Agents asking for the policy that names them, by what they were answered.",
		}, []string{"outcome"}),
		authorized: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "agent_updates_published_total",
			Help:      "Update roots, packages, catalogs and assignments an operator asked the platform to take, by what came of them.",
		}, []string{"kind", "outcome"}),
		offered: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "agent_updates_offered_total",
			Help:      "Agents asking whether to update, by what they were answered.",
		}, []string{"outcome"}),
		downloaded: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "agent_packages_served_total",
			Help:      "Agents asking for the package of a release, by what they were answered.",
		}, []string{"outcome"}),
		inForce: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "agent_rollouts_in_force",
			Help:      "Rollouts active or paused, as the platform last read them.",
		}),
		readings: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "agent_rollout_readings_total",
			Help:      "Readings of how far a rollout in force went, by what came of them.",
		}, []string{"outcome"}),
		gated: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "agent_rollout_gates_total",
			Help:      "Waves the platform opened and rollouts it paused, on what it read of the agents they reached.",
		}, []string{"step"}),
		disposals: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "vulnerability_dispositions_total",
			Help:      "Dispositions people recorded, by kind, the ones they withdrew, and the requests refused.",
		}, []string{"outcome"}),
		tokens: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "enrollment_tokens_total",
			Help:      "Enrollment tokens operators minted and revoked, and the requests refused.",
		}, []string{"outcome"}),
		enrollments: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "agent_enrollments_total",
			Help:      "Installations that enrolled with a token, those answered again after a lost answer, and the enrollments refused, by why.",
		}, []string{"outcome"}),
		fleet: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "fleet_agents",
			Help:      "Agents the registry admits, by how recently their newest status report arrived, as the platform last read the whole fleet.",
		}, []string{"liveness"}),
		fleetReads: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "fleet_readings_total",
			Help:      "Readings of the liveness of the whole fleet, by what came of them.",
		}, []string{"outcome"}),
		findings: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "fleet_findings_open",
			Help:      "Findings about agents that are still open, by kind, as the platform last read the whole fleet.",
		}, []string{"kind"}),
		carried: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "agent_findings_published_total",
			Help:      "Decisions the control plane made about agents and handed to the findings log, by what came of them.",
		}, []string{"outcome"}),
		uncarried: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "agent_findings_outstanding",
			Help:      "Decisions the control plane made about agents that the findings log has not taken yet.",
		}),
		presented: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "agent_certificates_total",
			Help:      "Requests to the agent listener presented with a certificate other than the one in force: served inside the tolerance, or refused as replaced.",
		}, []string{"standing"}),
	}
	for _, standing := range []string{"tolerated", "replaced"} {
		instruments.presented.WithLabelValues(standing)
	}

	instruments.audited = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metrics.Namespace,
		Subsystem: "control",
		Name:      "audit_records_total",
		Help:      "Audit records written for what this process decided, by action and whether the outbox took them.",
	}, []string{"action", "outcome"})
	instruments.trailed = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metrics.Namespace,
		Subsystem: "control",
		Name:      "audit_announced_total",
		Help:      "Audit records carried from the outbox to the audit topic, by what came of them.",
	}, []string{"outcome"})
	instruments.untrailed = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: metrics.Namespace,
		Subsystem: "control",
		Name:      "audit_outstanding",
		Help:      "Audit records the outbox holds that the audit topic has not been told about.",
	})

	registry.MustRegister(
		instruments.audited, instruments.trailed, instruments.untrailed,
		instruments.policy, instruments.roles, instruments.bindings, instruments.pinnedAt,
		instruments.reloads, instruments.authn, instruments.authz,
		instruments.sessions, instruments.opened, instruments.revoked, instruments.ratelimited,
		instruments.published, instruments.activated, instruments.moved, instruments.correlated,
		instruments.registered, instruments.announced, instruments.outstanding,
		instruments.signed, instruments.renewed,
		instruments.instructed, instruments.handed,
		instruments.authorized, instruments.offered, instruments.downloaded,
		instruments.inForce, instruments.readings, instruments.gated,
		instruments.disposals, instruments.tokens, instruments.enrollments, instruments.fleet, instruments.fleetReads, instruments.findings,
		instruments.carried, instruments.uncarried, instruments.presented,
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Namespace: metrics.Namespace,
			Subsystem: "control",
			Name:      "agent_admissions_oldest_outstanding_seconds",
			Help:      "Time since the oldest decision about an agent the data plane has not been told about was recorded; zero when none is.",
		}, func() float64 {
			if at := instruments.oldest.Load(); at > 0 {
				return time.Since(time.Unix(0, at)).Seconds()
			}
			return 0
		}),
	)
	return instruments
}

// One series and not one per policy ever loaded: the identity is a label, and
// the previous one is cleared so a dashboard reads what is running now.
func (m *Metrics) pinned(policy *authz.Policy) {
	if m == nil || policy == nil {
		return
	}
	m.policy.Reset()
	m.policy.WithLabelValues(policy.ID().String()).Set(1)
	m.roles.Set(float64(policy.Roles()))
	m.bindings.Set(float64(policy.Bindings()))
	m.pinnedAt.Set(float64(time.Now().Unix()))
}

func (m *Metrics) reloaded(outcome string) {
	if m != nil {
		m.reloads.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) authenticated(outcome string) {
	if m != nil {
		m.authn.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) decided(decision authz.Decision) {
	if m == nil {
		return
	}
	m.authz.WithLabelValues(
		string(decision.Reason),
		string(decision.Permission.Resource),
		string(decision.Permission.Action),
	).Inc()
}

func (m *Metrics) sessionOpened(live int) {
	if m != nil {
		m.opened.Inc()
		m.sessions.Set(float64(live))
	}
}

func (m *Metrics) sessionsEnded(cause string, count, live int) {
	if m == nil {
		return
	}
	if count > 0 {
		m.revoked.WithLabelValues(cause).Add(float64(count))
	}
	m.sessions.Set(float64(live))
}

func (m *Metrics) limited() {
	if m != nil {
		m.ratelimited.Inc()
	}
}

func (m *Metrics) rulesetPublished(outcome string) {
	if m != nil {
		m.published.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) rulesetActivated(outcome string) {
	if m != nil {
		m.activated.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) alertMoved(outcome string) {
	if m != nil {
		m.moved.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) incidentMoved(outcome string) {
	if m != nil {
		m.correlated.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) agentMoved(outcome string) {
	if m != nil {
		m.registered.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) certificateIssued(outcome string) {
	if m != nil {
		m.signed.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) certificatePresented(standing string) {
	if m != nil {
		m.presented.WithLabelValues(standing).Inc()
	}
}

func (m *Metrics) certificateRenewed(outcome string) {
	if m != nil {
		m.renewed.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) agentAnnounced(outcome string) {
	if m != nil {
		m.announced.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) findingsCarried(outcome string, decisions int) {
	if m != nil {
		m.carried.WithLabelValues(outcome).Add(float64(decisions))
	}
}

func (m *Metrics) findingsOutstanding(count int) {
	if m != nil {
		m.uncarried.Set(float64(count))
	}
}

func (m *Metrics) agentsOutstanding(count int, oldest time.Time) {
	if m == nil {
		return
	}
	m.outstanding.Set(float64(count))
	if count == 0 || oldest.IsZero() {
		m.oldest.Store(0)
		return
	}
	m.oldest.Store(oldest.UnixNano())
}

func (m *Metrics) policyPublished(outcome string) {
	if m != nil {
		m.instructed.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) policyServed(outcome string) {
	if m != nil {
		m.handed.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) updatePublished(kind, outcome string) {
	if m != nil {
		m.authorized.WithLabelValues(kind, outcome).Inc()
	}
}

func (m *Metrics) updateOffered(outcome string) {
	if m != nil {
		m.offered.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) packageServed(outcome string) {
	if m != nil {
		m.downloaded.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) rolloutsInForce(count int) {
	if m != nil {
		m.inForce.Set(float64(count))
	}
}

func (m *Metrics) rolloutRead(outcome string) {
	if m != nil {
		m.readings.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) rolloutGated(step string) {
	if m != nil {
		m.gated.WithLabelValues(step).Inc()
	}
}

func (m *Metrics) disposed(outcome string) {
	if m != nil {
		m.disposals.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) enrollmentToken(outcome string) {
	if m != nil {
		m.tokens.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) enrolled(outcome string) {
	if m != nil {
		m.enrollments.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) fleetCounted(counted map[agentv1.Liveness]int) {
	if m == nil {
		return
	}
	for value := range agentv1.Liveness_name {
		liveness := agentv1.Liveness(value)
		m.fleet.WithLabelValues(agentstatus.LivenessName(liveness)).Set(float64(counted[liveness]))
	}
}

func (m *Metrics) fleetFindingsCounted(open map[string]int) {
	if m == nil {
		return
	}
	for _, kind := range agentfinding.Kinds() {
		name := agentfinding.KindName(kind)
		m.findings.WithLabelValues(name).Set(float64(open[name]))
	}
}

func (m *Metrics) fleetRead(outcome string) {
	if m != nil {
		m.fleetReads.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) audit(action, outcome string, records int) {
	if m != nil {
		m.audited.WithLabelValues(action, outcome).Add(float64(records))
	}
}

func (m *Metrics) auditAnnounced(outcome string, records int) {
	if m != nil {
		m.trailed.WithLabelValues(outcome).Add(float64(records))
	}
}

func (m *Metrics) auditOutstanding(count int) {
	if m != nil {
		m.untrailed.Set(float64(count))
	}
}
