//go:build chaos

package chaos_test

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
	storeDatabase      = "seagull"
	storeAdministrator = "seagull"
	alertDatabase      = "seagull"
	alertUser          = "seagull"
	alertPassword      = "seagull"
	tenant             = "chaos"
)

// One declaration of the backbone, given to every process the suite starts and
// read back by the suite, as the x-backbone anchor of compose.yaml is.
func (i *installation) backbone() map[string]string {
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
	if i.secured != nil {
		maps.Copy(settings, map[string]string{
			"SEAGULL_BACKBONE_DURABILITY":          "production",
			"SEAGULL_BACKBONE_REPLICAS":            "3",
			"SEAGULL_BACKBONE_MIN_INSYNC_REPLICAS": "2",
			"SEAGULL_BACKBONE_TLS":                 "true",
			"SEAGULL_BACKBONE_TLS_CA":              i.secured.authority,
			"SEAGULL_BACKBONE_SASL_MECHANISM":      broker.MechanismScramSHA256,
		})
	}
	return settings
}

func (i *installation) alertStore() map[string]string {
	return map[string]string{
		"SEAGULL_ALERT_STORE_ADDRESS":  i.alerts,
		"SEAGULL_ALERT_STORE_DATABASE": alertDatabase,
		"SEAGULL_ALERT_STORE_USER":     alertUser,
		"SEAGULL_ALERT_STORE_PASSWORD": alertPassword,
		"SEAGULL_ALERT_STORE_SSLMODE":  "disable",
	}
}

func (i *installation) storeFor(prefix, component string) map[string]string {
	return map[string]string{
		prefix + "_ADDRESS":       i.store,
		prefix + "_DATABASE":      storeDatabase,
		prefix + "_PASSWORD_FILE": filepath.Join(i.principals, component),
		prefix + "_TLS":           "false",
	}
}

func (i *installation) withBackbone(settings map[string]string) map[string]string {
	merged := i.backbone()
	maps.Copy(merged, settings)
	return merged
}

func (i *installation) declared() (broker.Topology, error) {
	return topologyOf(i.backbone())
}

func topologyOf(settings map[string]string) (broker.Topology, error) {
	parser := config.New(func(name string) (string, bool) {
		value, ok := settings[name]
		return value, ok
	})
	topology := broker.LoadTopology(parser)
	return topology, parser.Err()
}

// A scenario of the detection path reads and writes topics named for it,
// declared by the platform's own migrator, so a group's position, a read back
// and a lag are that scenario's alone however the scenarios before it ended.
// They are deleted when it ends: a broker holds as many partitions as its file
// descriptors allow, and every scenario would otherwise keep ten of them.
func (i *installation) scenarioBackbone(t *testing.T, scenario string) (map[string]string, broker.Topology) {
	t.Helper()
	settings := i.backboneOfItsOwn(t, scenario, map[string]string{
		"SEAGULL_BACKBONE_EVENTS_TOPIC":     "events",
		"SEAGULL_BACKBONE_DETECTIONS_TOPIC": "detections",
	})
	topology, err := topologyOf(settings)
	if err != nil {
		t.Fatalf("declare the topics of %s: %v", scenario, err)
	}
	return settings, topology
}

func (i *installation) backboneOfItsOwn(t *testing.T, scenario string, topics map[string]string) map[string]string {
	t.Helper()
	named := fmt.Sprintf("chaos.%s.%s.", i.run, scenario)
	own := map[string]string{}
	for setting, suffix := range topics {
		own[setting] = named + suffix
	}
	settings := i.withBackbone(own)
	admin := kadm.NewClient(i.client(t))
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

// The backbone a process reaches through the suite's link: the broker
// advertises the link's address on its linked listener, so every connection the
// process opens crosses the link, the ones metadata sends it to as well.
func (i *installation) linkedBackbone(t *testing.T, settings map[string]string) (*link, map[string]string) {
	t.Helper()
	crossing := startLink(t, i.linked, i.listener)
	linked := maps.Clone(settings)
	linked["SEAGULL_BACKBONE_BROKERS"] = i.linked
	return crossing, linked
}

func (i *installation) compose(t *testing.T, arguments ...string) {
	t.Helper()
	if said, err := i.composeOutput(arguments...); err != nil {
		t.Fatalf("docker compose %s: %v\n%s", strings.Join(arguments, " "), err, said)
	}
}

func (i *installation) client(t *testing.T, options ...kgo.Opt) *kgo.Client {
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
func (i *installation) awaitBackbone(t *testing.T, within time.Duration) {
	t.Helper()
	admin := kadm.NewClient(i.client(t))
	topic := i.topics.Events.Name
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	var failure error
	led := awaitCondition(ctx, 500*time.Millisecond, func() bool {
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

func (i *installation) admit(t *testing.T, agents []string) {
	t.Helper()
	i.admitInto(t, i.topics.Agents, tenant, agents)
}

func (i *installation) admitInto(t *testing.T, topic broker.Topic, owner string, agents []string) {
	t.Helper()
	publisher, err := broker.NewAgents(i.publishing(t, topic))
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

func (i *installation) publishing(t *testing.T, topic broker.Topic) broker.Config {
	t.Helper()
	var security broker.Security
	if i.secured != nil {
		var err error
		if security, err = i.secured.security(); err != nil {
			t.Fatal(err)
		}
	}
	return broker.Config{
		Brokers:         strings.Split(i.brokers, ","),
		Topic:           topic.Name,
		MaxMessageBytes: topic.MaxMessageBytes,
		ClientID:        "chaos-suite",
		Security:        security,
	}
}

func (i *installation) alertInspector(t *testing.T) *pgx.Conn {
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

func (i *installation) inspector(t *testing.T) driver.Conn {
	t.Helper()
	connection, err := chgo.Open(&chgo.Options{
		Addr:        []string{i.store},
		Auth:        chgo.Auth{Database: storeDatabase, Username: storeAdministrator},
		DialTimeout: 5 * time.Second,
		ReadTimeout: time.Minute,
	})
	if err != nil {
		t.Fatalf("connect to the store: %v", err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	return connection
}

func (i *installation) awaitStore(t *testing.T, within time.Duration) {
	t.Helper()
	inspect := i.inspector(t)
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	var failure error
	answered := awaitCondition(ctx, 500*time.Millisecond, func() bool {
		asked, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		failure = inspect.Ping(asked)
		return failure == nil
	})
	if !answered {
		t.Fatalf("the store did not answer within %s: %v", within, failure)
	}
}
