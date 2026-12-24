//go:build chaos || images || soak

package harness

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	chgo "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/jackc/pgx/v5"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/dynasmon/Seagull-backend-v2/internal/agent"
	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
	agentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/agent/v1"
)

const (
	StoreDatabase      = "seagull"
	storeAdministrator = "seagull"
	alertDatabase      = "seagull"
	alertUser          = "seagull"
	alertPassword      = "seagull"
)

// One declaration of the backbone, given to every process the suite starts and
// read back by the suite, as the x-backbone anchor of compose.yaml is.
func (i *Installation) Backbone() map[string]string {
	settings := map[string]string{
		"SEAGULL_BACKBONE_BROKERS":             i.brokers,
		"SEAGULL_BACKBONE_EVENTS_PARTITIONS":   "4",
		"SEAGULL_BACKBONE_DURABILITY":          "development",
		"SEAGULL_BACKBONE_REPLICAS":            "1",
		"SEAGULL_BACKBONE_MIN_INSYNC_REPLICAS": "1",
		"SEAGULL_BACKBONE_TLS":                 "false",
		"SEAGULL_BACKBONE_SASL_MECHANISM":      "none",
		"SEAGULL_LOG_LEVEL":                    "info",
	}
	maps.Copy(settings, i.backbone)
	if i.Secured != nil {
		maps.Copy(settings, map[string]string{
			"SEAGULL_BACKBONE_DURABILITY":          "production",
			"SEAGULL_BACKBONE_REPLICAS":            "3",
			"SEAGULL_BACKBONE_MIN_INSYNC_REPLICAS": "2",
			"SEAGULL_BACKBONE_TLS":                 "true",
			"SEAGULL_BACKBONE_TLS_CA":              i.Secured.Authority,
			"SEAGULL_BACKBONE_SASL_MECHANISM":      broker.MechanismScramSHA256,
		})
	}
	return settings
}

func (i *Installation) AlertStore() map[string]string {
	return map[string]string{
		"SEAGULL_ALERT_STORE_ADDRESS":  i.alerts,
		"SEAGULL_ALERT_STORE_DATABASE": alertDatabase,
		"SEAGULL_ALERT_STORE_USER":     alertUser,
		"SEAGULL_ALERT_STORE_PASSWORD": alertPassword,
		"SEAGULL_ALERT_STORE_SSLMODE":  "disable",
	}
}

func (i *Installation) StoreFor(prefix, component string) map[string]string {
	return map[string]string{
		prefix + "_ADDRESS":       i.Store,
		prefix + "_DATABASE":      StoreDatabase,
		prefix + "_PASSWORD_FILE": filepath.Join(i.Principals, component),
		prefix + "_TLS":           "false",
	}
}

func (i *Installation) WithBackbone(settings map[string]string) map[string]string {
	merged := i.Backbone()
	maps.Copy(merged, settings)
	return merged
}

func (i *Installation) declared() (broker.Topology, error) {
	return TopologyOf(i.Backbone())
}

func TopologyOf(settings map[string]string) (broker.Topology, error) {
	parser := config.New(func(name string) (string, bool) {
		value, ok := settings[name]
		return value, ok
	})
	topology := broker.LoadTopology(parser)
	return topology, parser.Err()
}

func (i *Installation) BackboneOfItsOwn(t *testing.T, scenario string, topics map[string]string) map[string]string {
	t.Helper()
	named := fmt.Sprintf("%s.%s.%s.", i.suite, i.Run, scenario)
	own := map[string]string{}
	for setting, suffix := range topics {
		own[setting] = named + suffix
	}
	settings := i.WithBackbone(own)
	admin := kadm.NewClient(i.Client(t))
	t.Cleanup(func() { dropTopics(t, admin, slices.Sorted(maps.Values(own))...) })
	if err := i.migrate("backbone-migrator", named+"backbone-migrator", settings); err != nil {
		t.Fatal(err)
	}
	for _, topic := range slices.Sorted(maps.Values(own)) {
		if err := i.writesThrough(topic); err != nil {
			t.Fatal(err)
		}
	}
	return settings
}

func dropTopics(t *testing.T, admin *kadm.Client, topics ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	deleted, err := admin.DeleteTopics(ctx, topics...)
	if err != nil {
		t.Errorf("delete the topics %v: %v", topics, err)
		return
	}
	for _, topic := range deleted.Sorted() {
		if topic.Err != nil && !errors.Is(topic.Err, kerr.UnknownTopicOrPartition) {
			t.Errorf("delete %s: %v", topic.Topic, topic.Err)
		}
	}
}

func (i *Installation) Compose(t *testing.T, arguments ...string) {
	t.Helper()
	if said, err := i.ComposeOutput(arguments...); err != nil {
		t.Fatalf("docker compose %s: %v\n%s", strings.Join(arguments, " "), err, said)
	}
}

func (i *Installation) Client(t *testing.T, options ...kgo.Opt) *kgo.Client {
	t.Helper()
	client, err := i.newClient(options...)
	if err != nil {
		t.Fatalf("reach the backbone: %v", err)
	}
	t.Cleanup(client.Close)
	return client
}

// Reachable is not enough after a broker restarts: every partition of the topic
// has to have a leader again before anything can be published to it.
func (i *Installation) AwaitBackbone(t *testing.T, within time.Duration) {
	t.Helper()
	admin := kadm.NewClient(i.Client(t))
	topic := i.Topics.Events.Name
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	var failure error
	led := AwaitCondition(ctx, 500*time.Millisecond, func() bool {
		asked, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		described, err := admin.ListTopics(asked, topic)
		failure = err
		if err != nil || described[topic].Err != nil || len(described[topic].Partitions) == 0 {
			return false
		}
		for _, partition := range described[topic].Partitions {
			if partition.Err != nil || partition.Leader < 0 {
				return false
			}
		}
		return true
	})
	if !led {
		t.Fatalf("%s had no leader for every partition within %s: %v", topic, within, failure)
	}
}

func (i *Installation) Admit(t *testing.T, agents []string) {
	t.Helper()
	i.AdmitInto(t, i.Topics.Agents, i.suite, agents)
}

func (i *Installation) AdmitInto(t *testing.T, topic broker.Topic, owner string, agents []string) {
	t.Helper()
	publisher, err := broker.NewAgents(i.Publishing(t, topic))
	if err != nil {
		t.Fatalf("build an admission publisher: %v", err)
	}
	defer publisher.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, id := range agents {
		record := &agentv1.Admission{AgentId: id, TenantId: owner, State: agent.Active.Wire(), Revision: 1}
		if err := publisher.Publish(ctx, record); err != nil {
			t.Fatalf("admit %s: %v", id, err)
		}
	}
}

func (i *Installation) Publishing(t *testing.T, topic broker.Topic) broker.Config {
	t.Helper()
	var security broker.Security
	if i.Secured != nil {
		var err error
		if security, err = i.Secured.security(); err != nil {
			t.Fatal(err)
		}
	}
	return broker.Config{
		Brokers:         strings.Split(i.brokers, ","),
		Topic:           topic.Name,
		MaxMessageBytes: topic.MaxMessageBytes,
		ClientID:        i.suite + "-suite",
		Security:        security,
	}
}

func (i *Installation) AlertInspector(t *testing.T) *pgx.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s/%s?sslmode=disable", alertUser, alertPassword, i.alerts, alertDatabase))
	if err != nil {
		t.Fatalf("connect to the alert store: %v", err)
	}
	t.Cleanup(func() { _ = connection.Close(context.Background()) })
	return connection
}

func (i *Installation) Inspector(t *testing.T) driver.Conn {
	t.Helper()
	connection, err := chgo.Open(&chgo.Options{
		Addr:        []string{i.Store},
		Auth:        chgo.Auth{Database: StoreDatabase, Username: storeAdministrator},
		DialTimeout: 5 * time.Second,
		ReadTimeout: time.Minute,
	})
	if err != nil {
		t.Fatalf("connect to the store: %v", err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	return connection
}

func (i *Installation) AwaitStore(t *testing.T, within time.Duration) {
	t.Helper()
	inspect := i.Inspector(t)
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	var failure error
	answered := AwaitCondition(ctx, 500*time.Millisecond, func() bool {
		asked, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		failure = inspect.Ping(asked)
		return failure == nil
	})
	if !answered {
		t.Fatalf("the store did not answer within %s: %v", within, failure)
	}
}
