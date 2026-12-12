package broker

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"

	"github.com/dynasmon/Seagull-backend-v2/internal/agentfinding"
	"github.com/dynasmon/Seagull-backend-v2/internal/agentstatus"
	"github.com/dynasmon/Seagull-backend-v2/internal/assessment"
	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/detection"
	"github.com/dynasmon/Seagull-backend-v2/internal/event"
	"github.com/dynasmon/Seagull-backend-v2/internal/finding"
	"github.com/dynasmon/Seagull-backend-v2/internal/inventory"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
	"github.com/dynasmon/Seagull-backend-v2/internal/vulnerability"
)

const (
	retentionKey   = "retention.ms"
	cleanupKey     = "cleanup.policy"
	compressionKey = "compression.type"
	minInSyncKey   = "min.insync.replicas"
	maxMessageKey  = "max.message.bytes"

	cleanupDelete   = "delete"
	cleanupCompact  = "compact"
	compressionZstd = "zstd"
)

type Topic struct {
	Name        string
	Partitions  int32
	Replicas    int16
	Retention   time.Duration
	Cleanup     string
	Compression string

	// With one replica in sync, acks from all of them is acks from one.
	MinInSync  int16
	Durability Durability

	MaxMessageBytes int32
}

type Topology struct {
	Events                  Topic
	Quarantine              Topic
	Detections              Topic
	DetectionsQuarantine    Topic
	Inventory               Topic
	InventoryQuarantine     Topic
	Advisories              Topic
	AdvisoriesQuarantine    Topic
	Rulesets                Topic
	Agents                  Topic
	Status                  Topic
	StatusQuarantine        Topic
	Assessments             Topic
	AssessmentsQuarantine   Topic
	Findings                Topic
	FindingsQuarantine      Topic
	AgentFindings           Topic
	AgentFindingsQuarantine Topic
	Gateways                Topic
	Refusals                Topic
	Audit                   Topic
	AuditQuarantine         Topic
}

// Refused records and detections are both kept far longer than admitted events:
// an admitted event is already in the store, and the other two are still waiting
// for something to pick them up. Detections are rarer than the telemetry they
// are made from, so the topic carrying them is narrower than the one it reads.
func LoadTopology(parser *config.Parser) Topology {
	durability := Production
	if parser.Enum(durabilityKey, Production.String(), Production.String(), Development.String()) == Development.String() {
		durability = Development
	}
	replicas := int16(parser.Int("SEAGULL_BACKBONE_REPLICAS", productionReplicas, 1, 15))
	minInSync := int16(parser.Int("SEAGULL_BACKBONE_MIN_INSYNC_REPLICAS", int(replicas)/2+1, 1, 15))
	return Topology{
		Events: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_EVENTS_TOPIC", "security.events.raw"),
			Partitions:      int32(parser.Int("SEAGULL_BACKBONE_EVENTS_PARTITIONS", 12, 1, 1_000)),
			Replicas:        replicas,
			Retention:       parser.Duration("SEAGULL_BACKBONE_EVENTS_RETENTION", 7*24*time.Hour, time.Hour, 10*365*24*time.Hour),
			Cleanup:         cleanupDelete,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: carrying(event.MaxEventBytes),
		},
		Quarantine: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_QUARANTINE_TOPIC", "security.events.quarantine"),
			Partitions:      int32(parser.Int("SEAGULL_BACKBONE_QUARANTINE_PARTITIONS", 3, 1, 1_000)),
			Replicas:        replicas,
			Retention:       parser.Duration("SEAGULL_BACKBONE_QUARANTINE_RETENTION", 30*24*time.Hour, time.Hour, 10*365*24*time.Hour),
			Cleanup:         cleanupDelete,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: quarantining(carrying(event.MaxEventBytes)),
		},
		Detections: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_DETECTIONS_TOPIC", "security.detections"),
			Partitions:      int32(parser.Int("SEAGULL_BACKBONE_DETECTIONS_PARTITIONS", 6, 1, 1_000)),
			Replicas:        replicas,
			Retention:       parser.Duration("SEAGULL_BACKBONE_DETECTIONS_RETENTION", 30*24*time.Hour, time.Hour, 10*365*24*time.Hour),
			Cleanup:         cleanupDelete,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: carrying(detection.MaxDetectionBytes),
		},
		// One quarantine per stream, not one for the platform: a refused record
		// carries the partition and offset it came from, and those only mean
		// something alongside the topic they came from.
		DetectionsQuarantine: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_DETECTIONS_QUARANTINE_TOPIC", "security.detections.quarantine"),
			Partitions:      int32(parser.Int("SEAGULL_BACKBONE_DETECTIONS_QUARANTINE_PARTITIONS", 3, 1, 1_000)),
			Replicas:        replicas,
			Retention:       parser.Duration("SEAGULL_BACKBONE_DETECTIONS_QUARANTINE_RETENTION", 30*24*time.Hour, time.Hour, 10*365*24*time.Hour),
			Cleanup:         cleanupDelete,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: quarantining(carrying(detection.MaxDetectionBytes)),
		},
		Inventory: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_INVENTORY_TOPIC", "security.inventory.raw"),
			Partitions:      int32(parser.Int("SEAGULL_BACKBONE_INVENTORY_PARTITIONS", 6, 1, 1_000)),
			Replicas:        replicas,
			Retention:       parser.Duration("SEAGULL_BACKBONE_INVENTORY_RETENTION", 30*24*time.Hour, time.Hour, 10*365*24*time.Hour),
			Cleanup:         cleanupDelete,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: carrying(inventory.MaxRecordBytes),
		},
		InventoryQuarantine: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_INVENTORY_QUARANTINE_TOPIC", "security.inventory.quarantine"),
			Partitions:      int32(parser.Int("SEAGULL_BACKBONE_INVENTORY_QUARANTINE_PARTITIONS", 3, 1, 1_000)),
			Replicas:        replicas,
			Retention:       parser.Duration("SEAGULL_BACKBONE_INVENTORY_QUARANTINE_RETENTION", 30*24*time.Hour, time.Hour, 10*365*24*time.Hour),
			Cleanup:         cleanupDelete,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: quarantining(carrying(inventory.MaxRecordBytes)),
		},
		Advisories: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_ADVISORIES_TOPIC", "security.advisories"),
			Partitions:      1,
			Replicas:        replicas,
			Cleanup:         cleanupCompact,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: carrying(vulnerability.MaxAdvisoryBytes),
		},
		AdvisoriesQuarantine: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_ADVISORIES_QUARANTINE_TOPIC", "security.advisories.quarantine"),
			Partitions:      int32(parser.Int("SEAGULL_BACKBONE_ADVISORIES_QUARANTINE_PARTITIONS", 1, 1, 1_000)),
			Replicas:        replicas,
			Retention:       parser.Duration("SEAGULL_BACKBONE_ADVISORIES_QUARANTINE_RETENTION", 30*24*time.Hour, time.Hour, 10*365*24*time.Hour),
			Cleanup:         cleanupDelete,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: quarantining(carrying(vulnerability.MaxAdvisoryBytes)),
		},
		Rulesets: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_RULESETS_TOPIC", "security.rulesets"),
			Partitions:      1,
			Replicas:        replicas,
			Cleanup:         cleanupCompact,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: defaultCarriage,
		},
		Agents: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_AGENTS_TOPIC", "security.agents"),
			Partitions:      1,
			Replicas:        replicas,
			Cleanup:         cleanupCompact,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: defaultCarriage,
		},
		Status: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_STATUS_TOPIC", "security.agents.status"),
			Partitions:      int32(parser.Int("SEAGULL_BACKBONE_STATUS_PARTITIONS", 3, 1, 1_000)),
			Replicas:        replicas,
			Cleanup:         cleanupCompact,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: carrying(agentstatus.MaxReportBytes),
		},
		StatusQuarantine: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_STATUS_QUARANTINE_TOPIC", "security.agents.status.quarantine"),
			Partitions:      int32(parser.Int("SEAGULL_BACKBONE_STATUS_QUARANTINE_PARTITIONS", 1, 1, 1_000)),
			Replicas:        replicas,
			Retention:       parser.Duration("SEAGULL_BACKBONE_STATUS_QUARANTINE_RETENTION", 30*24*time.Hour, time.Hour, 10*365*24*time.Hour),
			Cleanup:         cleanupDelete,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: quarantining(carrying(agentstatus.MaxReportBytes)),
		},
		// Every assessment and not the newest of each agent, unlike status: an
		// agent keeps an assessment until the platform holds it so that what a
		// posture was can be read back, and a compacted topic would drop that.
		Assessments: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_ASSESSMENTS_TOPIC", "security.assessments"),
			Partitions:      int32(parser.Int("SEAGULL_BACKBONE_ASSESSMENTS_PARTITIONS", 3, 1, 1_000)),
			Replicas:        replicas,
			Retention:       parser.Duration("SEAGULL_BACKBONE_ASSESSMENTS_RETENTION", 30*24*time.Hour, time.Hour, 10*365*24*time.Hour),
			Cleanup:         cleanupDelete,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: carrying(assessment.MaxAssessmentBytes),
		},
		AssessmentsQuarantine: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_ASSESSMENTS_QUARANTINE_TOPIC", "security.assessments.quarantine"),
			Partitions:      int32(parser.Int("SEAGULL_BACKBONE_ASSESSMENTS_QUARANTINE_PARTITIONS", 1, 1, 1_000)),
			Replicas:        replicas,
			Retention:       parser.Duration("SEAGULL_BACKBONE_ASSESSMENTS_QUARANTINE_RETENTION", 30*24*time.Hour, time.Hour, 10*365*24*time.Hour),
			Cleanup:         cleanupDelete,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: quarantining(carrying(assessment.MaxAssessmentBytes)),
		},
		Findings: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_FINDINGS_TOPIC", "security.findings"),
			Partitions:      int32(parser.Int("SEAGULL_BACKBONE_FINDINGS_PARTITIONS", 6, 1, 1_000)),
			Replicas:        replicas,
			Retention:       parser.Duration("SEAGULL_BACKBONE_FINDINGS_RETENTION", 30*24*time.Hour, time.Hour, 10*365*24*time.Hour),
			Cleanup:         cleanupDelete,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: carrying(finding.MaxRecordBytes),
		},
		FindingsQuarantine: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_FINDINGS_QUARANTINE_TOPIC", "security.findings.quarantine"),
			Partitions:      int32(parser.Int("SEAGULL_BACKBONE_FINDINGS_QUARANTINE_PARTITIONS", 1, 1, 1_000)),
			Replicas:        replicas,
			Retention:       parser.Duration("SEAGULL_BACKBONE_FINDINGS_QUARANTINE_RETENTION", 30*24*time.Hour, time.Hour, 10*365*24*time.Hour),
			Cleanup:         cleanupDelete,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: quarantining(carrying(finding.MaxRecordBytes)),
		},
		AgentFindings: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_AGENT_FINDINGS_TOPIC", "security.agents.findings"),
			Partitions:      int32(parser.Int("SEAGULL_BACKBONE_AGENT_FINDINGS_PARTITIONS", 3, 1, 1_000)),
			Replicas:        replicas,
			Retention:       parser.Duration("SEAGULL_BACKBONE_AGENT_FINDINGS_RETENTION", 30*24*time.Hour, 2*24*time.Hour, 10*365*24*time.Hour),
			Cleanup:         cleanupDelete,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: carrying(agentfinding.MaxFindingBytes),
		},
		AgentFindingsQuarantine: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_AGENT_FINDINGS_QUARANTINE_TOPIC", "security.agents.findings.quarantine"),
			Partitions:      int32(parser.Int("SEAGULL_BACKBONE_AGENT_FINDINGS_QUARANTINE_PARTITIONS", 1, 1, 1_000)),
			Replicas:        replicas,
			Retention:       parser.Duration("SEAGULL_BACKBONE_AGENT_FINDINGS_QUARANTINE_RETENTION", 30*24*time.Hour, time.Hour, 10*365*24*time.Hour),
			Cleanup:         cleanupDelete,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: quarantining(carrying(agentfinding.MaxFindingBytes)),
		},
		Gateways: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_GATEWAYS_TOPIC", "security.gateways"),
			Partitions:      1,
			Replicas:        replicas,
			Cleanup:         cleanupCompact,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: defaultCarriage,
		},
		Refusals: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_REFUSALS_TOPIC", "security.agents.refusals"),
			Partitions:      int32(parser.Int("SEAGULL_BACKBONE_REFUSALS_PARTITIONS", 3, 1, 1_000)),
			Replicas:        replicas,
			Retention:       parser.Duration("SEAGULL_BACKBONE_REFUSALS_RETENTION", 7*24*time.Hour, 2*24*time.Hour, 365*24*time.Hour),
			Cleanup:         cleanupDelete,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: defaultCarriage,
		},
		Audit: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_AUDIT_TOPIC", "security.audit"),
			Partitions:      int32(parser.Int("SEAGULL_BACKBONE_AUDIT_PARTITIONS", 3, 1, 1_000)),
			Replicas:        replicas,
			Retention:       parser.Duration("SEAGULL_BACKBONE_AUDIT_RETENTION", 30*24*time.Hour, 7*24*time.Hour, 10*365*24*time.Hour),
			Cleanup:         cleanupDelete,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: carrying(audit.MaxEventBytes),
		},
		AuditQuarantine: Topic{
			Name:            parser.String("SEAGULL_BACKBONE_AUDIT_QUARANTINE_TOPIC", "security.audit.quarantine"),
			Partitions:      int32(parser.Int("SEAGULL_BACKBONE_AUDIT_QUARANTINE_PARTITIONS", 1, 1, 1_000)),
			Replicas:        replicas,
			Retention:       parser.Duration("SEAGULL_BACKBONE_AUDIT_QUARANTINE_RETENTION", 30*24*time.Hour, time.Hour, 10*365*24*time.Hour),
			Cleanup:         cleanupDelete,
			Compression:     compressionZstd,
			MinInSync:       minInSync,
			Durability:      durability,
			MaxMessageBytes: quarantining(carrying(audit.MaxEventBytes)),
		},
	}
}

func (t Topology) Topics() []Topic {
	return []Topic{
		t.Events, t.Quarantine,
		t.Detections, t.DetectionsQuarantine,
		t.Inventory, t.InventoryQuarantine,
		t.Advisories, t.AdvisoriesQuarantine,
		t.Rulesets, t.Agents,
		t.Status, t.StatusQuarantine,
		t.Assessments, t.AssessmentsQuarantine,
		t.Findings, t.FindingsQuarantine,
		t.AgentFindings, t.AgentFindingsQuarantine,
		t.Gateways, t.Refusals,
		t.Audit, t.AuditQuarantine,
	}
}

func (t Topic) Validate() error {
	switch {
	case t.Name == "":
		return errors.New("a backbone topic needs a name")
	case t.Partitions < 1:
		return fmt.Errorf("%s needs at least one partition", t.Name)
	case t.Replicas < 1:
		return fmt.Errorf("%s needs at least one replica", t.Name)
	case t.Cleanup == "":
		return fmt.Errorf("%s needs a cleanup policy", t.Name)
	case t.Cleanup == cleanupDelete && t.Retention <= 0:
		return fmt.Errorf("%s needs a positive retention", t.Name)
	case t.Cleanup == cleanupCompact && t.Retention > 0:
		return fmt.Errorf("%s is compacted and keeps the latest of every key, so it declares no retention", t.Name)
	case t.Compression == "":
		return fmt.Errorf("%s needs a compression type", t.Name)
	case t.MinInSync < 1:
		return fmt.Errorf("%s needs at least one in-sync replica to acknowledge a write", t.Name)
	case t.MinInSync > t.Replicas:
		return fmt.Errorf("%s keeps %d replicas and would need %d of them in sync, so no write could ever be acknowledged",
			t.Name, t.Replicas, t.MinInSync)
	case t.MaxMessageBytes < 1:
		return fmt.Errorf("%s needs the largest record batch it carries", t.Name)
	case t.Durability != Development && t.Replicas < productionReplicas:
		return fmt.Errorf("%s keeps %d of the %d replicas a production backbone keeps, so losing a broker can lose what it acknowledged: %w; %s=%s declares a backbone that keeps fewer",
			t.Name, t.Replicas, productionReplicas, ErrBelowProductionDurability, durabilityKey, Development)
	case t.Durability != Development && t.MinInSync < productionInSync:
		return fmt.Errorf("%s acknowledges a write once %d of the %d replicas a production backbone waits for hold it: %w; %s=%s declares a backbone that waits for fewer",
			t.Name, t.MinInSync, productionInSync, ErrBelowProductionDurability, durabilityKey, Development)
	}
	return nil
}

type setting struct {
	key, value string
	contract   agreement
}

// What a difference between the broker and the topology means. Retention and
// compression cost the platform a window or some disk, and a process that
// refused to serve over one would trade the stream for the setting. The others
// are promises: a cleanup policy decides whether a record still exists,
// `acks=all` on fewer in-sync replicas than were declared reports a write
// durable that is not, and a topic carrying a smaller batch than was declared
// refuses a record the platform already admitted, which is a wrong answer rather
// than a degraded one. A value compared for being at least the declared one
// reads a negative as unbounded, which is never short of anything.
type agreement int

const (
	operational agreement = iota
	exact
	atLeast
)

func retentionOf(t Topic) string {
	if t.Retention <= 0 {
		return "-1"
	}
	return strconv.FormatInt(t.Retention.Milliseconds(), 10)
}

// Ordered, not a map: the migrator reports what it changed, and a run has to
// describe the same divergence in the same words every time.
func (t Topic) settings() []setting {
	return []setting{
		{key: retentionKey, value: retentionOf(t), contract: operational},
		{key: cleanupKey, value: t.Cleanup, contract: exact},
		{key: compressionKey, value: t.Compression, contract: operational},
		{key: minInSyncKey, value: strconv.FormatInt(int64(t.MinInSync), 10), contract: atLeast},
		{key: maxMessageKey, value: strconv.FormatInt(int64(t.MaxMessageBytes), 10), contract: atLeast},
	}
}

type difference struct {
	topic, key, held, declared string
	contract                   agreement
}

func (d difference) String() string {
	return fmt.Sprintf("%s %s is %q and the topology declares %q", d.topic, d.key, d.held, d.declared)
}

func (d difference) breaks() bool {
	switch d.contract {
	case exact:
		return true
	case atLeast:
		return shortOf(d.held, d.declared)
	default:
		return false
	}
}

func shortOf(held, declared string) bool {
	holding, err := strconv.ParseInt(held, 10, 64)
	if err != nil {
		return false
	}
	wanted, err := strconv.ParseInt(declared, 10, 64)
	if err != nil {
		return false
	}
	if holding < 0 {
		return false
	}
	return wanted < 0 || holding < wanted
}

type Provisioner struct {
	client *kgo.Client
	admin  *kadm.Client

	brokers  []string
	clientID string
	security Security
}

func NewProvisioner(brokers []string, clientID string, security Security) (*Provisioner, error) {
	if len(brokers) == 0 {
		return nil, errors.New("the backbone needs at least one broker address")
	}
	secured, err := security.options()
	if err != nil {
		return nil, err
	}
	client, err := kgo.NewClient(append([]kgo.Opt{
		kgo.SeedBrokers(brokers...),
		kgo.ClientID(clientID),
	}, secured...)...)
	if err != nil {
		return nil, fmt.Errorf("create backbone admin client: %w", err)
	}
	return &Provisioner{client: client, admin: kadm.NewClient(client), brokers: brokers, clientID: clientID, security: security}, nil
}

// Retention, cleanup and compression converge; partitions and replication are
// refused. Repartitioning moves an agent's records to a different partition and
// silently ends the per-agent ordering, so it is an operator's decision.
func (p *Provisioner) Apply(ctx context.Context, topics []Topic) ([]string, error) {
	var changed []string
	for _, topic := range topics {
		if err := topic.Validate(); err != nil {
			return changed, err
		}
	}

	for _, topic := range topics {
		held, err := describe(ctx, p.client, topic.Name)
		if err != nil {
			return changed, err
		}
		if held == nil {
			created, err := create(ctx, p.admin, topic)
			if err != nil {
				return changed, err
			}
			if created {
				changed = append(changed, "created "+topic.Name)
				continue
			}
			if held, err = describe(ctx, p.client, topic.Name); err != nil || held == nil {
				return changed, fmt.Errorf("%s was created by another run and cannot be read back", topic.Name)
			}
		}
		if err := shapeAgrees(topic, *held); err != nil {
			return changed, err
		}
		converged, err := converge(ctx, p.admin, topic)
		if err != nil {
			return changed, err
		}
		changed = append(changed, converged...)
	}
	return changed, nil
}

func (p *Provisioner) Ping(ctx context.Context) error {
	if err := reach(ctx, p.client); err != nil {
		return fmt.Errorf("reach the backbone: %w", named(err))
	}
	return nil
}

func (p *Provisioner) Close() { p.client.Close() }

func (p *Publisher) VerifyTopics(ctx context.Context, topics ...Topic) ([]string, error) {
	return verifyTopics(ctx, p.client, topics)
}

func (c *Consumer) VerifyTopics(ctx context.Context, topics ...Topic) ([]string, error) {
	return verifyTopics(ctx, c.client, topics)
}

func (d *Detections) VerifyTopics(ctx context.Context, topics ...Topic) ([]string, error) {
	return verifyTopics(ctx, d.client, topics)
}

// Readiness reaches the brokers, not the topics. A missing topic surfaces only
// when an agent's first batch fails, and a reshaped one never surfaces at all:
// one partition instead of twelve works, and only ends per-agent ordering.
func verifyTopics(ctx context.Context, client *kgo.Client, topics []Topic) ([]string, error) {
	admin := kadm.NewClient(client)
	var drift, broken []string
	for _, topic := range topics {
		if err := topic.Validate(); err != nil {
			return nil, err
		}
		held, err := describe(ctx, client, topic.Name)
		if err != nil {
			return nil, named(err)
		}
		if held == nil {
			return nil, fmt.Errorf("the backbone has no topic %s — run backbone-migrator", topic.Name)
		}
		if err := shapeAgrees(topic, *held); err != nil {
			return nil, err
		}
		diverged, err := diverging(ctx, admin, topic)
		if err != nil {
			return nil, named(err)
		}
		for _, one := range diverged {
			if one.breaks() {
				broken = append(broken, one.String())
				continue
			}
			drift = append(drift, one.String())
		}
	}
	if len(broken) > 0 {
		return nil, fmt.Errorf("the backbone no longer holds what the topology declares: %s — run backbone-migrator",
			strings.Join(broken, "; "))
	}
	return drift, nil
}

func describe(ctx context.Context, client *kgo.Client, name string) (*kmsg.MetadataResponseTopic, error) {
	asked := kmsg.NewMetadataRequestTopic()
	asked.Topic = kmsg.StringPtr(name)
	request := kmsg.NewPtrMetadataRequest()
	request.Topics = append(request.Topics, asked)
	answer, err := request.RequestWith(ctx, client)
	if err != nil {
		return nil, fmt.Errorf("read the backbone topology: %w", err)
	}
	for index, held := range answer.Topics {
		if held.Topic == nil || *held.Topic != name {
			continue
		}
		switch err := kerr.ErrorForCode(held.ErrorCode); {
		case errors.Is(err, kerr.UnknownTopicOrPartition):
			return nil, nil
		case err != nil:
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		return &answer.Topics[index], nil
	}
	return nil, nil
}

func create(ctx context.Context, admin *kadm.Client, topic Topic) (bool, error) {
	declared := make(map[string]*string, len(topic.settings()))
	for _, entry := range topic.settings() {
		declared[entry.key] = kadm.StringPtr(entry.value)
	}

	responses, err := admin.CreateTopics(ctx, topic.Partitions, topic.Replicas, declared, topic.Name)
	if err != nil {
		return false, fmt.Errorf("create %s: %w", topic.Name, err)
	}
	response, err := responses.On(topic.Name, nil)
	if err != nil {
		return false, fmt.Errorf("create %s: %w", topic.Name, err)
	}
	if errors.Is(response.Err, kerr.TopicAlreadyExists) {
		return false, nil
	}
	if response.Err != nil {
		return false, fmt.Errorf("create %s: %w", topic.Name, response.Err)
	}
	return true, nil
}

func shapeAgrees(topic Topic, held kmsg.MetadataResponseTopic) error {
	if partitions := int32(len(held.Partitions)); partitions != topic.Partitions {
		return fmt.Errorf(
			"%s has %d partitions and the topology declares %d: repartitioning ends per-agent ordering and is an explicit operation",
			topic.Name, partitions, topic.Partitions)
	}
	for _, partition := range held.Partitions {
		if replicas := int16(len(partition.Replicas)); replicas != topic.Replicas {
			return fmt.Errorf(
				"%s keeps %d replicas and the topology declares %d: changing it needs a partition reassignment",
				topic.Name, replicas, topic.Replicas)
		}
	}
	return nil
}

// Declared again on every run rather than only when something diverged, and a
// setting the broker does not report is unverifiable rather than drift: some
// accept a setting and never answer for it.
func converge(ctx context.Context, admin *kadm.Client, topic Topic) ([]string, error) {
	diverged, err := diverging(ctx, admin, topic)
	if err != nil {
		return nil, err
	}

	changed := make([]string, 0, len(diverged))
	for _, one := range diverged {
		changed = append(changed, one.String())
	}

	alters := make([]kadm.AlterConfig, 0, len(topic.settings()))
	for _, entry := range topic.settings() {
		alters = append(alters, kadm.AlterConfig{Op: kadm.SetConfig, Name: entry.key, Value: kadm.StringPtr(entry.value)})
	}

	responses, err := admin.AlterTopicConfigs(ctx, alters, topic.Name)
	if err != nil {
		return nil, fmt.Errorf("configure %s: %w", topic.Name, err)
	}
	response, err := responses.On(topic.Name, nil)
	if err != nil {
		return nil, fmt.Errorf("configure %s: %w", topic.Name, err)
	}
	if response.Err != nil {
		return nil, fmt.Errorf("configure %s: %w", topic.Name, response.Err)
	}
	return changed, nil
}

func diverging(ctx context.Context, admin *kadm.Client, topic Topic) ([]difference, error) {
	described, err := admin.DescribeTopicConfigs(ctx, topic.Name)
	if err != nil {
		return nil, fmt.Errorf("read the configuration of %s: %w", topic.Name, err)
	}
	resource, err := described.On(topic.Name, nil)
	if err != nil {
		return nil, fmt.Errorf("read the configuration of %s: %w", topic.Name, err)
	}
	if resource.Err != nil {
		return nil, fmt.Errorf("read the configuration of %s: %w", topic.Name, resource.Err)
	}

	current := make(map[string]string, len(resource.Configs))
	for _, entry := range resource.Configs {
		if entry.Value != nil {
			current[entry.Key] = *entry.Value
		}
	}

	var diverged []difference
	for _, entry := range topic.settings() {
		held, known := current[entry.key]
		if !known || held == entry.value {
			continue
		}
		diverged = append(diverged, difference{
			topic: topic.Name, key: entry.key, held: held, declared: entry.value, contract: entry.contract,
		})
	}
	return diverged, nil
}
