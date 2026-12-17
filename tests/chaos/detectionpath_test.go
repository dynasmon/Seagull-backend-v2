//go:build chaos

package chaos_test

import (
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
)

const (
	detectionPace     = 250 * time.Millisecond
	engineGroup       = "analysis-engine"
	detectionWriter   = "detection-writer"
	alertWriter       = "alert-writer"
	batchesOfProgress = 4
)

// The detection path of one scenario: topics of its own, a gateway, engines
// reading what the gateway admits, and a fleet whose every batch decides one
// detection of each of the suite's rules.
type detectionPath struct {
	watch
	prefix          string
	backbone        map[string]string
	own             broker.Topology
	gateway         *harness.Process
	engines         []*harness.Process
	detectionWriter *harness.Process
	alertWriter     *harness.Process
	fleet           *fleet
	progress        int
	admitted        *tap
	decided         *tap
	poisoned        map[string][]position
}

func startDetectionPath(t *testing.T, scenario string, engines int) *detectionPath {
	t.Helper()
	return startDetectionPathOn(t, need(t), scenario, engines)
}

func startDetectionPathOn(t *testing.T, i *installation, scenario string, engines int) *detectionPath {
	t.Helper()
	backbone, own := i.scenarioBackbone(t, scenario)
	path := &detectionPath{
		watch:    watch{installation: i, admin: kadm.NewClient(i.Client(t))},
		prefix:   fmt.Sprintf("c%s-%s-", i.Run, scenario),
		backbone: backbone,
		own:      own,
		poisoned: map[string][]position{},
	}
	agents := spreadAgents(t, path.prefix, own.Events)
	path.progress = batchesOfProgress * eventsPerBatch * len(agents)
	i.Admit(t, agents)

	rules, err := filepath.Abs(filepath.Join("testdata", "rules"))
	if err != nil {
		t.Fatal(err)
	}
	address := harness.FreeAddress(t)
	path.gateway = i.launchGateway(t, address, backbone)
	for n := range engines {
		settings := maps.Clone(backbone)
		settings["SEAGULL_DETECTION_RULES"] = rules
		path.engines = append(path.engines, i.LaunchAs(t, fmt.Sprintf("analysis-engine-%d", n+1), "analysis-engine", settings))
	}
	path.gateway.AwaitReady(t, time.Minute)
	for _, engine := range path.engines {
		engine.AwaitReady(t, time.Minute)
	}

	path.fleet = startFleet(t, i.Authority, "https://"+address, agents, detectionPace)
	path.fleet.awaitProgress(t, path.progress, time.Minute)
	path.everyPartitionCarriesEvents(t)
	return path
}

func startAlertPath(t *testing.T, scenario string, engines int) *detectionPath {
	t.Helper()
	return startAlertPathOn(t, need(t), scenario, engines)
}

func startAlertPathOn(t *testing.T, i *installation, scenario string, engines int) *detectionPath {
	t.Helper()
	path := startDetectionPathOn(t, i, scenario, engines)
	path.admitted = path.startTap(t, path.own.Events.Name, readEvent)
	path.decided = path.startTap(t, path.own.Detections.Name, readDetection)
	path.detectionWriter = path.Launch(t, detectionWriter, path.withScenario(map[string]string{
		"SEAGULL_DETECTION_STORE_ADDRESS":       path.Store,
		"SEAGULL_DETECTION_STORE_DATABASE":      harness.StoreDatabase,
		"SEAGULL_DETECTION_STORE_PASSWORD_FILE": filepath.Join(path.Principals, detectionWriter),
		"SEAGULL_DETECTION_STORE_TLS":           "false",
	}))
	path.alertWriter = path.Launch(t, alertWriter, path.withScenario(path.AlertStore()))
	path.detectionWriter.AwaitReady(t, time.Minute)
	path.alertWriter.AwaitReady(t, time.Minute)
	return path
}

func (p *detectionPath) withScenario(settings map[string]string) map[string]string {
	merged := maps.Clone(p.backbone)
	maps.Copy(merged, settings)
	return merged
}

func (p *detectionPath) poisonOn(t *testing.T, topic string, count int) []position {
	t.Helper()
	placed := p.poison(t, topic, p.fleet.ids(), count)
	p.poisoned[topic] = append(p.poisoned[topic], placed...)
	return placed
}

// One agent for each partition of the events topic, found by the hash the
// gateway's producer gives a keyed record, so that whichever partitions the
// group gives an engine carry events for it to decide.
func spreadAgents(t *testing.T, prefix string, events broker.Topic) []string {
	t.Helper()
	partitioner := kgo.StickyKeyPartitioner(nil).ForTopic(events.Name)
	agents := make([]string, events.Partitions)
	for n, found := 1, int32(0); found < events.Partitions; n++ {
		if n > 10_000 {
			t.Fatalf("no %d agent names land on every partition of %s", n, events.Name)
		}
		name := fmt.Sprintf("%sa%d", prefix, n)
		if at := partitioner.Partition(&kgo.Record{Key: []byte(name)}, int(events.Partitions)); agents[at] == "" {
			agents[at] = name
			found++
		}
	}
	return agents
}

func (p *detectionPath) everyPartitionCarriesEvents(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ends, err := p.admin.ListEndOffsets(ctx, p.own.Events.Name)
	if err != nil {
		t.Fatalf("list the end of %s: %v", p.own.Events.Name, err)
	}
	var empty []int32
	for partition := range p.own.Events.Partitions {
		if end, found := ends.Lookup(p.own.Events.Name, partition); !found || end.Err != nil || end.Offset == 0 {
			empty = append(empty, partition)
		}
	}
	if len(empty) > 0 {
		t.Fatalf("partitions %v of %s carry no events: the agents were spread by the hash franz-go gives a keyed record, and the gateway no longer partitions that way",
			empty, p.own.Events.Name)
	}
}

func (p *detectionPath) membership(ctx context.Context) ([][]int32, error) {
	asked, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	described, err := p.admin.DescribeGroups(asked, engineGroup)
	if err != nil {
		return nil, err
	}
	group, found := described[engineGroup]
	switch {
	case !found:
		return nil, fmt.Errorf("the coordinator does not know group %s", engineGroup)
	case group.Err != nil:
		return nil, group.Err
	case group.State != "Stable":
		return nil, fmt.Errorf("group %s is %s", engineGroup, group.State)
	}
	var members [][]int32
	for _, member := range group.Members {
		var given []int32
		if assigned, ok := member.Assigned.AsConsumer(); ok {
			for _, topic := range assigned.Topics {
				if topic.Topic == p.own.Events.Name {
					given = append(given, topic.Partitions...)
				}
			}
		}
		joined, ok := member.Join.AsConsumer()
		if len(given) > 0 || ok && slices.Contains(joined.Topics, p.own.Events.Name) {
			members = append(members, given)
		}
	}
	return members, nil
}

func (p *detectionPath) awaitShared(t *testing.T, members int, within time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	var seen [][]int32
	var failure error
	shared := harness.AwaitCondition(ctx, 500*time.Millisecond, func() bool {
		seen, failure = p.membership(ctx)
		if failure != nil || len(seen) != members {
			return false
		}
		given := map[int32]bool{}
		for _, partitions := range seen {
			if len(partitions) == 0 {
				return false
			}
			for _, partition := range partitions {
				given[partition] = true
			}
		}
		return len(given) == int(p.own.Events.Partitions)
	})
	if !shared {
		t.Fatalf("group %s did not share the %d partitions of %s among %d members within %s: %v %v",
			engineGroup, p.own.Events.Partitions, p.own.Events.Name, members, within, seen, failure)
	}
}

func (p *detectionPath) held(t *testing.T, engine *harness.Process) int {
	t.Helper()
	return int(engine.Metric(t, "seagull_backbone_partitions_held", map[string]string{"topic": p.own.Events.Name}))
}

func (p *detectionPath) busiest(t *testing.T) *harness.Process {
	t.Helper()
	busiest := p.engines[0]
	for _, engine := range p.engines[1:] {
		if p.held(t, engine) > p.held(t, busiest) {
			busiest = engine
		}
	}
	return busiest
}

type lagReading struct {
	engine string
	lag    float64
}

// Each engine says it holds what the coordinator gave it, and the lag of every
// partition is said by the one engine reading it, and is nothing once the group
// committed the end.
func (p *detectionPath) heldIsWhatTheGroupGave(t *testing.T, within time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	var said, given []int
	var lagged map[int64][]lagReading
	var failure error
	agreed := harness.AwaitCondition(ctx, time.Second, func() bool {
		said, given, lagged, failure = nil, nil, map[int64][]lagReading{}, nil
		for _, engine := range p.engines {
			said = append(said, p.held(t, engine))
			samples, err := engine.Samples("seagull_backbone_consumer_lag_records")
			if err != nil {
				failure = err
				return false
			}
			for _, sampled := range samples {
				partition, err := strconv.ParseInt(sampled.Labels["partition"], 10, 32)
				if err == nil && sampled.Labels["topic"] == p.own.Events.Name {
					lagged[partition] = append(lagged[partition], lagReading{engine: engine.Name, lag: sampled.Value})
				}
			}
		}
		members, err := p.membership(ctx)
		if err != nil {
			failure = err
			return false
		}
		for _, partitions := range members {
			given = append(given, len(partitions))
		}
		slices.Sort(said)
		slices.Sort(given)
		if !slices.Equal(said, given) || len(lagged) != int(p.own.Events.Partitions) {
			return false
		}
		for _, readers := range lagged {
			if len(readers) != 1 || readers[0].lag != 0 {
				return false
			}
		}
		return true
	})
	if !agreed {
		t.Errorf("within %s the engines said they hold %v partitions of %s and the group gave %v; lag by partition %v; %v",
			within, said, p.own.Events.Name, given, lagged, failure)
	}
}

func (p *detectionPath) countedTheSessionItLost(t *testing.T, engine *harness.Process, held int) {
	t.Helper()
	lost := engine.Metric(t, "seagull_backbone_partitions_moved_total", map[string]string{"topic": p.own.Events.Name, "movement": "lost"})
	if lost != float64(held) {
		t.Errorf("%s counted %v partitions of %s lost with its session, want the %d it held", engine.Name, lost, p.own.Events.Name, held)
	}
	for _, series := range []string{"seagull_backbone_fetch_errors_total", "seagull_backbone_consumer_lag_records"} {
		samples, err := engine.Samples(series)
		if err != nil {
			t.Fatalf("read %s from %s: %v", series, engine.Name, err)
		}
		for _, sampled := range samples {
			if sampled.Labels["topic"] == "" {
				t.Errorf("%s exports %s%v = %v for a topic with no name", engine.Name, series, sampled.Labels, sampled.Value)
			}
		}
	}
}

func TestAnEngineFrozenPastItsSessionHoldsOnlyWhatTheGroupGivesItBack(t *testing.T) {
	path := startDetectionPath(t, "efz", 3)
	path.awaitShared(t, len(path.engines), 2*time.Minute)

	path.fleet.hold(t, time.Minute)
	path.caughtUp(t, engineGroup, path.own.Events.Name, 2*time.Minute)
	frozen := path.busiest(t)
	held := path.held(t, frozen)
	if !frozen.Freeze() {
		t.Fatalf("%s was not running when it was to be frozen", frozen.Name)
	}
	path.awaitShared(t, len(path.engines)-1, 2*time.Minute)
	frozen.Thaw()
	path.awaitShared(t, len(path.engines), 2*time.Minute)

	path.fleet.release()
	path.fleet.awaitProgress(t, path.progress, time.Minute)
	path.fleet.finish(t, 3*time.Minute)
	path.caughtUp(t, engineGroup, path.own.Events.Name, 3*time.Minute)

	if starts, exits := frozen.Runs(); starts != 1 {
		t.Fatalf("%s was started %d times (%v), so it never ran on past the session it lost", frozen.Name, starts, exits)
	}
	path.heldIsWhatTheGroupGave(t, time.Minute)
	path.countedTheSessionItLost(t, frozen, held)
}
