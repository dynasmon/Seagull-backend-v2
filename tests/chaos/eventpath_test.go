//go:build chaos

package chaos_test

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"path/filepath"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
)

const (
	fleetSize     = 4
	shortOutage   = 15 * time.Second
	hungOutage    = 20 * time.Second
	longOutage    = 45 * time.Second
	writerKills   = 2
	frozenSettle  = 300 * time.Millisecond
	publishBudget = 10 * time.Second
	answerMargin  = 2 * time.Second

	// How soon a process says a dependency is gone, by its defaults: the verdict
	// it reuses (SEAGULL_READINESS_CACHE), a probe, and one check's budget
	// (SEAGULL_READINESS_TIMEOUT), with room for a loaded runner.
	readinessBound = 5*time.Second + 500*time.Millisecond + 2*time.Second + 2500*time.Millisecond
	steadyEvents   = 10 * eventsPerBatch * fleetSize
)

// The event path of one scenario: a gateway and an event writer of their own,
// and a fleet whose agents and events carry the scenario's prefix, so what the
// platform kept of them is counted apart from every other scenario's.
type eventPath struct {
	*installation
	prefix  string
	gateway *process
	writer  *process
	fleet   *fleet
}

type linked int

const (
	unlinked linked = iota
	gatewayToBackbone
	writerToBackbone
	writerToStore
)

func startEventPath(t *testing.T, scenario string) *eventPath {
	t.Helper()
	path, _ := startEventPathAcross(t, scenario, unlinked)
	return path
}

func startEventPathAcross(t *testing.T, scenario string, across linked) (*eventPath, *link) {
	t.Helper()
	return startEventPathOn(t, need(t), scenario, across)
}

func startEventPathOn(t *testing.T, i *installation, scenario string, across linked) (*eventPath, *link) {
	t.Helper()
	path := &eventPath{installation: i, prefix: fmt.Sprintf("c%s-%s-", i.run, scenario)}
	agents := make([]string, fleetSize)
	for n := range agents {
		agents[n] = fmt.Sprintf("%sa%d", path.prefix, n+1)
	}
	i.admit(t, agents)

	gateway := i.backbone()
	writer := i.withBackbone(map[string]string{
		"SEAGULL_EVENT_STORE_ADDRESS":       i.store,
		"SEAGULL_EVENT_STORE_DATABASE":      storeDatabase,
		"SEAGULL_EVENT_STORE_PASSWORD_FILE": filepath.Join(i.principals, "event-writer"),
		"SEAGULL_EVENT_STORE_TLS":           "false",
	})
	var crossing *link
	switch across {
	case gatewayToBackbone:
		crossing, gateway = i.linkedBackbone(t, gateway)
	case writerToBackbone:
		crossing, writer = i.linkedBackbone(t, writer)
	case writerToStore:
		crossing = startLink(t, "127.0.0.1:0", i.store)
		writer["SEAGULL_EVENT_STORE_ADDRESS"] = crossing.address()
	}

	address := freeAddress(t)
	path.gateway = i.launchGateway(t, address, gateway)
	path.writer = i.launch(t, "event-writer", writer)
	path.gateway.awaitReady(t, time.Minute)
	path.writer.awaitReady(t, time.Minute)

	path.fleet = startFleet(t, i.authority, "https://"+address, agents, batchPace)
	path.fleet.awaitProgress(t, steadyEvents, time.Minute)
	return path, crossing
}

func (i *installation) launchGateway(t *testing.T, address string, backbone map[string]string) *process {
	t.Helper()
	settings := maps.Clone(backbone)
	maps.Copy(settings, map[string]string{
		"SEAGULL_GATEWAY_ADDRESS":         address,
		"SEAGULL_GATEWAY_TLS_CERT":        filepath.Join(i.material, "gateway.pem"),
		"SEAGULL_GATEWAY_TLS_KEY":         filepath.Join(i.material, "gateway-key.pem"),
		"SEAGULL_GATEWAY_AGENT_CA":        filepath.Join(i.material, "agent-ca.pem"),
		"SEAGULL_GATEWAY_PUBLISH_TIMEOUT": publishBudget.String(),
	})
	return i.launch(t, "ingest-gateway", settings)
}

func (i *installation) heal(t *testing.T, arguments ...string) {
	t.Cleanup(func() { _, _ = i.composeOutput(arguments...) })
}

func (p *eventPath) account(t *testing.T) {
	t.Helper()
	p.fleet.finish(t, 3*time.Minute)
	p.settle(t, p.writer, 3*time.Minute)
	p.audit(t, p.prefix, p.fleet)
	if longest, batch := p.fleet.longestWait(); longest > publishBudget+answerMargin {
		t.Errorf("batch %s waited %s for its answer, and the gateway's publish budget is %s", batch, longest.Round(time.Millisecond), publishBudget)
	}
}

func TestAnAcknowledgedEventSurvivesTheBrokerRestartingUnderLoad(t *testing.T) {
	path := startEventPath(t, "brs")

	path.compose(t, "stop", "redpanda")
	path.heal(t, "start", "redpanda")
	time.Sleep(shortOutage)
	path.compose(t, "start", "redpanda")
	path.awaitBackbone(t, 2*time.Minute)
	path.fleet.awaitProgress(t, steadyEvents, 2*time.Minute)

	path.account(t)
	path.backboneOutageWasSaid(t)
}

func TestAnAcknowledgedEventSurvivesTheBrokerBeingKilledUnderLoad(t *testing.T) {
	path := startEventPath(t, "brk")

	path.compose(t, "kill", "redpanda")
	path.heal(t, "start", "redpanda")
	time.Sleep(longOutage)
	path.compose(t, "start", "redpanda")
	path.awaitBackbone(t, 2*time.Minute)
	path.fleet.awaitProgress(t, steadyEvents, 2*time.Minute)

	path.account(t)
	path.backboneOutageWasSaid(t)
	path.rosterStaleWasSaid(t)
}

func TestAnAgentIsAnsweredWithinThePublishBudgetWhileTheBrokerHangs(t *testing.T) {
	path := startEventPath(t, "bhg")

	paused := time.Now()
	path.compose(t, "pause", "redpanda")
	path.heal(t, "unpause", "redpanda")
	time.Sleep(time.Until(paused.Add(hungOutage)))
	path.compose(t, "unpause", "redpanda")
	path.awaitBackbone(t, 2*time.Minute)
	path.fleet.awaitProgress(t, steadyEvents, 2*time.Minute)

	path.account(t)
	path.backboneOutageWasSaid(t)
}

func TestEventsWaitOnTheBackboneWhileTheStoreIsStopped(t *testing.T) {
	path := startEventPath(t, "sst")

	stopped := time.Now()
	path.compose(t, "stop", "clickhouse")
	path.heal(t, "start", "clickhouse")
	poison := path.poison(t, path.topics.Events.Name, path.fleet.ids(), 5)
	path.storeOutageIsSaid(t, stopped, time.Minute)
	time.Sleep(time.Until(stopped.Add(shortOutage)))
	path.compose(t, "start", "clickhouse")
	path.awaitStore(t, 2*time.Minute)
	path.fleet.awaitProgress(t, steadyEvents, time.Minute)

	path.account(t)
	path.storeOutageWasSaid(t)
	for _, placed := range poison {
		quarantined := func(entry map[string]any) bool {
			return entry["reason"] == "undecodable" &&
				entry["partition"] == float64(placed.partition) && entry["offset"] == float64(placed.offset)
		}
		if !path.writer.book.sequence("event_quarantined", quarantined) {
			t.Errorf("the record no writer can decode at partition %d offset %d was never quarantined", placed.partition, placed.offset)
		}
	}
	if counted := path.writer.metric(t, "seagull_backbone_records_quarantined_total", map[string]string{"topic": path.topics.Events.Name}); int(counted) < len(poison) {
		t.Errorf("seagull_backbone_records_quarantined_total counts %v of the %d records no writer can decode", counted, len(poison))
	}
}

func TestEventsWaitOnTheBackboneWhileTheStoreHangs(t *testing.T) {
	path := startEventPath(t, "shg")

	paused := time.Now()
	path.compose(t, "pause", "clickhouse")
	path.heal(t, "unpause", "clickhouse")
	path.storeOutageIsSaid(t, paused, 2*time.Minute)
	path.compose(t, "unpause", "clickhouse")
	path.awaitStore(t, 2*time.Minute)
	path.fleet.awaitProgress(t, steadyEvents, time.Minute)

	path.account(t)
	path.storeOutageWasSaid(t)
}

func TestAWriterKilledBetweenItsWriteAndItsCommitStoresEveryEventOnce(t *testing.T) {
	path := startEventPath(t, "wkl")
	inspect := path.inspector(t)
	admin := kadm.NewClient(path.client(t))

	began := path.writer.metric(t, "process_start_time_seconds", nil)
	for kill := 1; kill <= writerKills; kill++ {
		caught := path.killBetweenWriteAndCommit(t, inspect, admin, 3*time.Minute)
		t.Logf("kill %d: %s", kill, caught)
		path.writer.awaitReady(t, 2*time.Minute)
		if restarted := path.writer.metric(t, "process_start_time_seconds", nil); restarted <= began {
			t.Errorf("process_start_time_seconds stayed at %v across kill %d", began, kill)
		} else {
			began = restarted
		}
		path.awaitCommittedPast(t, admin, caught, 3*time.Minute)
	}
	path.fleet.awaitProgress(t, steadyEvents, time.Minute)

	path.account(t)
	starts, exits := path.writer.runs()
	if starts != writerKills+1 {
		t.Errorf("the event writer was started %d times for %d kills: %v", starts, writerKills, exits)
	}
	if configured := path.writer.book.events("service_configured"); len(configured) != starts {
		t.Errorf("service_configured was logged %d times for %d starts", len(configured), starts)
	}
}

func (p *eventPath) backboneOutageWasSaid(t *testing.T) {
	t.Helper()
	p.refusalWasSaid(t)
	p.gateway.awaitReady(t, time.Minute)
	if !p.gateway.book.sequence("readiness_changed", degraded("backbone"), ready) {
		t.Error("the gateway's readiness never said the backbone was away and then that it was back")
	}
}

func (p *eventPath) refusalWasSaid(t *testing.T) {
	t.Helper()
	if len(p.fleet.refusedBatches("503 backbone_unavailable")) == 0 {
		t.Errorf("no batch was answered 503 backbone_unavailable while the broker was away; answers: %v", p.fleet.answers())
	}
	p.refusalsWereSaid(t)
	if starts, exits := p.gateway.runs(); starts != 1 {
		t.Errorf("the gateway was started %d times to ride out a backbone that took no batch: %v", starts, exits)
	}
}

func (p *eventPath) refusalsWereSaid(t *testing.T) {
	t.Helper()
	answers := p.fleet.answers()
	refused := p.fleet.refusedBatches("503 backbone_unavailable")
	named := map[string]bool{}
	for _, entry := range p.gateway.book.events("batch_not_durable") {
		if id, ok := entry["batch_id"].(string); ok && entry["stream"] == "events" {
			named[id] = true
		}
	}
	if !maps.Equal(named, refused) {
		t.Errorf("batch_not_durable named %d batches and the fleet was answered backbone_unavailable for %d", len(named), len(refused))
	}
	if counted := p.gateway.metric(t, "seagull_ingest_batches_total", map[string]string{"outcome": "unavailable"}); int(counted) != answers["503 backbone_unavailable"] {
		t.Errorf("seagull_ingest_batches_total{outcome=\"unavailable\"} is %v and the fleet was answered backbone_unavailable %d times",
			counted, answers["503 backbone_unavailable"])
	}
}

func (p *eventPath) rosterStaleWasSaid(t *testing.T) {
	t.Helper()
	if stale := p.fleet.answers()["503 roster_stale"]; stale == 0 {
		t.Error("no batch was answered 503 roster_stale once the roster went unconfirmed past its bound")
	} else if counted := p.gateway.metric(t, "seagull_ingest_rejections_total", map[string]string{"reason": "roster_stale"}); int(counted) != stale {
		t.Errorf("seagull_ingest_rejections_total{reason=\"roster_stale\"} is %v and the fleet was answered roster_stale %d times", counted, stale)
	}
	if !p.gateway.book.sequence("agent_roster_stale", nil) {
		t.Error("the gateway never logged agent_roster_stale while it admitted nothing")
	}
}

func (p *eventPath) storeOutageIsSaid(t *testing.T, since time.Time, within time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	unready := awaitCondition(ctx, 100*time.Millisecond, func() bool {
		return p.writer.book.sequence("readiness_changed", degraded("event-store"))
	})
	if !unready {
		t.Fatalf("the event writer's event-store readiness did not fail within %s of the store going away", within)
	}
	if took := time.Since(since); took > readinessBound {
		t.Errorf("the event writer's event-store readiness failed %s after the store went away, past the %s its defaults allow", took.Round(time.Millisecond), readinessBound)
	}
	said := awaitCondition(ctx, 250*time.Millisecond, func() bool {
		lag, err := p.writer.read("seagull_backbone_consumer_lag_records", map[string]string{"topic": p.topics.Events.Name})
		return err == nil && lag > 0 && p.writer.book.sequence("event_batch_not_durable", nil)
	})
	if !said {
		t.Fatalf("within %s of the store going away the event writer did not say so by its lag and event_batch_not_durable", within)
	}
}

func (p *eventPath) storeOutageWasSaid(t *testing.T) {
	t.Helper()
	if answers := p.fleet.answers(); len(answers) != 1 {
		t.Errorf("the gateway answered %v while only the store was away", answers)
	}
	if retried := p.writer.metric(t, "seagull_eventstore_batches_total", map[string]string{"outcome": "retried"}); retried == 0 {
		t.Error("seagull_eventstore_batches_total{outcome=\"retried\"} did not grow while the store was away")
	}
	p.writer.awaitReady(t, time.Minute)
	if !p.writer.book.sequence("readiness_changed", degraded("event-store"), ready) {
		t.Error("the event writer's readiness never said the store was away and then that it was back")
	}
	if starts, exits := p.writer.runs(); starts != 1 {
		t.Errorf("the event writer was started %d times to ride out a store outage: %v", starts, exits)
	}
}

type position struct {
	partition int32
	offset    int64
}

// Records no producer of the platform would publish, keyed by the fleet's agents
// so the records around them follow them in their partitions.
func (i *installation) poison(t *testing.T, topic string, keys []string, count int) []position {
	t.Helper()
	producer := i.client(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	placed := make([]position, 0, count)
	for n := range count {
		record := &kgo.Record{Topic: topic, Key: []byte(keys[n%len(keys)]), Value: []byte{0xff, 0xff, 0xff, 0xff}}
		if err := producer.ProduceSync(ctx, record).FirstErr(); err != nil {
			t.Fatalf("publish a record nothing can decode to %s: %v", topic, err)
		}
		placed = append(placed, position{partition: record.Partition, offset: record.Offset})
	}
	return placed
}

type window struct {
	freezes   int
	partition int32
	stored    int64
	committed int64
}

func (w window) String() string {
	return fmt.Sprintf("frozen %d times before partition %d was stored to offset %d and committed to position %d",
		w.freezes, w.partition, w.stored, w.committed)
}

func (p *eventPath) killBetweenWriteAndCommit(t *testing.T, inspect driver.Conn, admin *kadm.Client, within time.Duration) window {
	t.Helper()
	caught := p.freezeBetweenWriteAndCommit(t, inspect, admin, within)
	p.writer.kill(t)
	return caught
}

// A frozen writer neither stores nor commits, so what the store and the group
// say of it can be compared: when they disagree it was stopped between the two,
// and it is left frozen there.
func (p *eventPath) freezeBetweenWriteAndCommit(t *testing.T, inspect driver.Conn, admin *kadm.Client, within time.Duration) window {
	t.Helper()
	deadline := time.Now().Add(within)
	for freezes := 1; time.Now().Before(deadline); freezes++ {
		if !p.writer.freeze() {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		time.Sleep(frozenSettle)
		if caught, found := p.frozenWindow(inspect, admin); found {
			caught.freezes = freezes
			return caught
		}
		p.writer.thaw()
		time.Sleep(time.Duration(20+rand.IntN(180)) * time.Millisecond)
	}
	t.Fatalf("the event writer was never caught between storing a batch and committing it within %s", within)
	return window{}
}

func (p *eventPath) frozenWindow(inspect driver.Conn, admin *kadm.Client) (window, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	before, err := p.committed(ctx, admin)
	if err != nil {
		return window{}, false
	}
	heads, err := storedHeads(ctx, inspect, p.prefix)
	if err != nil {
		return window{}, false
	}
	after, err := p.committed(ctx, admin)
	if err != nil || !maps.Equal(before, after) {
		return window{}, false
	}
	partition, found := disagreement(after, heads)
	if !found {
		return window{}, false
	}
	return window{partition: partition, stored: heads[partition], committed: after[partition]}, true
}

func (p *eventPath) awaitCommittedPast(t *testing.T, admin *kadm.Client, caught window, within time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	past := awaitCondition(ctx, time.Second, func() bool {
		committed, err := p.committed(ctx, admin)
		return err == nil && committed[caught.partition] > max(caught.stored, caught.committed)
	})
	if !past {
		t.Fatalf("the restarted event writer did not commit past partition %d offset %d within %s", caught.partition, caught.stored, within)
	}
}

func degraded(check string) func(map[string]any) bool {
	return func(entry map[string]any) bool {
		_, named := entry["degraded."+check]
		return named && entry["status"] == "degraded"
	}
}

func ready(entry map[string]any) bool { return entry["status"] == "ok" }
