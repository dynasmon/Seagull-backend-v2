//go:build chaos

package chaos_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
)

const (
	smallDiskBroker = "redpanda-small-disk"
	smallDiskData   = "/var/lib/redpanda/data"
	fullFor         = 30 * time.Second
	poisonedRecords = 3
	writeBudget     = 30 * time.Second

	// The broker refuses writes within seconds of its disk falling below its
	// floor, and takes them again within seconds of there being room. An agent
	// refused at the publish budget sends its batch again after its wait, so it
	// is acknowledged within a budget and a wait of the broker taking writes. A
	// reader says a write was refused once its client stops trying it, at the
	// latest at the reader's own budget overrun by a metadata refresh.
	diskNoticed  = 30 * time.Second
	resumeBound  = publishBudget + longestRetry + answerMargin
	refusalSaid  = writeBudget + 15*time.Second
	stuckReading = 10 * time.Second
)

func TestABrokerWhoseDiskIsFullAcknowledgesNothingAndAdmitsAgainOnceThereIsRoom(t *testing.T) {
	small := need(t).onSmallDisk(t, "bdf")
	path, _ := startEventPathOn(t, small, "bdf", unlinked)
	probe := small.writeProbe(t)
	admin := kadm.NewClient(small.client(t))
	accepted := map[string]string{"outcome": "accepted"}

	if !path.writer.freeze() {
		t.Fatal("the event writer was not running when it was to be frozen")
	}
	poison := path.poison(t, path.topics.Events.Name, path.fleet.ids(), poisonedRecords)
	filled := small.fillDisk(t)
	refusing := probe.await(t, kerr.KafkaStorageError, diskNoticed)
	path.writer.thaw()
	t.Logf("the broker refused writes %s after its disk was filled", refusing.Sub(filled).Round(time.Millisecond))
	path.fleet.awaitEachAnswered(t, "503 backbone_unavailable", time.Minute)
	held, _ := path.fleet.acknowledgedEvents()
	counted := path.gateway.metric(t, "seagull_ingest_batches_total", accepted)
	time.Sleep(fullFor)
	path.writer.awaitLogged(t, "event_batch_not_durable", quarantineRefused, refusalSaid)
	probe.await(t, kerr.KafkaStorageError, diskNoticed)
	if now, _ := path.fleet.acknowledgedEvents(); now != held {
		t.Errorf("the fleet was acknowledged %d events while the broker's disk was full", now-held)
	}
	if now := path.gateway.metric(t, "seagull_ingest_batches_total", accepted); now != counted {
		t.Errorf("the gateway counted %v batches accepted while the broker's disk was full", now-counted)
	}
	path.committedNothingPast(t, admin, poison)
	path.saysItIsBehind(t, path.writer, path.topics.Events.Name)

	freed := small.makeRoom(t)
	taking := probe.await(t, nil, diskNoticed)
	resumed := path.fleet.awaitAcknowledgedPast(t, held, resumeBound+diskNoticed)
	t.Logf("the broker took writes %s after there was room, and the fleet was acknowledged %s after that",
		taking.Sub(freed).Round(time.Millisecond), resumed.Sub(taking).Round(time.Millisecond))
	if took := resumed.Sub(taking); took > resumeBound {
		t.Errorf("the fleet was acknowledged %s after the broker took writes again, past the %s an agent waits on a refusal",
			took.Round(time.Millisecond), resumeBound)
	}
	path.fleet.awaitProgress(t, steadyEvents, time.Minute)

	path.account(t)
	path.refusalWasSaid(t)
	path.quarantinedOnceThereWasRoom(t, poison, freed)
	if retried := path.writer.metric(t, "seagull_eventstore_batches_total", map[string]string{"outcome": "retried"}); retried == 0 {
		t.Error("seagull_eventstore_batches_total{outcome=\"retried\"} did not grow while the quarantine was refused")
	}
	steady(t, path.gateway, path.writer)
}

func TestAnEngineWhoseDetectionsTheBrokerRefusesPublishesEachOnceThereIsRoom(t *testing.T) {
	small := need(t).onSmallDisk(t, "bde")
	path := startAlertPathOn(t, small, "bde", 1)
	probe := small.writeProbe(t)
	engine := path.engines[0]

	if !engine.freeze() {
		t.Fatal("the analysis engine was not running when it was to be frozen")
	}
	path.fleet.awaitProgress(t, path.progress, time.Minute)
	small.fillDisk(t)
	probe.await(t, kerr.KafkaStorageError, diskNoticed)
	before := path.ends(t, path.own.Detections.Name)
	committed := path.engineCommitted(t)
	engine.thaw()
	engine.awaitLogged(t, "detections_not_durable", nil, refusalSaid)
	time.Sleep(fullFor)
	probe.await(t, kerr.KafkaStorageError, diskNoticed)
	if now := path.engineCommitted(t); !maps.Equal(now, committed) {
		t.Errorf("the engines' group moved from %v to %v while the broker refused every detection it decided", committed, now)
	}
	if now := path.ends(t, path.own.Detections.Name); !maps.Equal(now, before) {
		t.Errorf("%s grew from %v to %v while the broker's disk was full", path.own.Detections.Name, before, now)
	}
	path.saysItIsBehind(t, engine, path.own.Events.Name)

	small.makeRoom(t)
	probe.await(t, nil, diskNoticed)
	path.fleet.awaitProgress(t, path.progress, 2*time.Minute)

	path.audit(t)
	if retried := engine.metric(t, "seagull_detection_batches_total", map[string]string{"outcome": "retried"}); retried == 0 {
		t.Error("seagull_detection_batches_total{outcome=\"retried\"} did not grow while the broker refused the detections")
	}
	steady(t, path.gateway, engine, path.detectionWriter, path.alertWriter)
}

func (i *installation) onSmallDisk(t *testing.T, scenario string) *installation {
	t.Helper()
	t.Cleanup(func() { _, _ = i.composeOutput("rm", "--stop", "--force", smallDiskBroker) })
	i.compose(t, "up", "--detach", "--wait", smallDiskBroker)
	small := *i
	small.brokers = i.smallDisk
	if err := small.prepareBackbone(smallDiskBroker, fmt.Sprintf("chaos.%s.%s.backbone-migrator", i.run, scenario)); err != nil {
		t.Fatal(err)
	}
	return &small
}

// Redpanda refuses writes once the free space of its disk falls below a floor
// of its own, and aborts on a write it has no room to complete, so the disk is
// filled to half the floor: full to the broker, with room for what it writes
// to keep running.
func (i *installation) fillDisk(t *testing.T) time.Time {
	t.Helper()
	said, err := i.composeOutput("exec", "-T", smallDiskBroker, "rpk", "cluster", "config", "get", "storage_min_free_bytes")
	if err != nil {
		t.Fatalf("read the free space floor of %s: %v\n%s", smallDiskBroker, err, said)
	}
	floor, err := strconv.ParseInt(strings.TrimSpace(string(said)), 10, 64)
	if err != nil || floor < 2 {
		t.Fatalf("the free space floor of %s reads %q: %v", smallDiskBroker, said, err)
	}
	fill := `fallocate -l "$(( $(df -B1 --output=avail "$1" | tail -n 1) - $2 ))" "$1/ballast" && df -B1 --output=avail "$1" | tail -n 1`
	if said, err = i.composeOutput("exec", "-T", smallDiskBroker, "sh", "-c", fill, "fill", smallDiskData, strconv.FormatInt(floor/2, 10)); err != nil {
		t.Fatalf("fill the disk of %s: %v\n%s", smallDiskBroker, err, said)
	}
	filled := time.Now()
	free, err := strconv.ParseInt(strings.TrimSpace(string(said)), 10, 64)
	if err != nil || free >= floor {
		t.Fatalf("the disk of %s holds %q bytes free once filled, and its floor is %d: %v", smallDiskBroker, said, floor, err)
	}
	t.Logf("the disk of %s holds %d bytes free, under its floor of %d", smallDiskBroker, free, floor)
	return filled
}

func (i *installation) makeRoom(t *testing.T) time.Time {
	t.Helper()
	i.compose(t, "exec", "-T", smallDiskBroker, "rm", smallDiskData+"/ballast")
	return time.Now()
}

type writeProbe struct {
	client *kgo.Client
}

// One record to a topic of the probe's own, sent once and never again, so what
// the probe reads is what the broker answered.
func (i *installation) writeProbe(t *testing.T) *writeProbe {
	t.Helper()
	topic := fmt.Sprintf("chaos.%s.writes", i.run)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	created, err := kadm.NewClient(i.client(t)).CreateTopic(ctx, 1, 1, nil, topic)
	if err == nil {
		err = created.Err
	}
	if err != nil {
		t.Fatalf("create %s: %v", topic, err)
	}
	return &writeProbe{client: i.client(t,
		kgo.DefaultProduceTopic(topic),
		kgo.RequiredAcks(kgo.AllISRAcks()),
		kgo.DisableIdempotentWrite(),
		kgo.RecordRetries(0),
	)}
}

func (w *writeProbe) await(t *testing.T, wanted error, within time.Duration) time.Time {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	var answer error
	said := awaitCondition(ctx, 250*time.Millisecond, func() bool {
		asked, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		answer = w.client.ProduceSync(asked, &kgo.Record{Value: []byte("probe")}).FirstErr()
		return errors.Is(answer, wanted)
	})
	if !said {
		t.Fatalf("the broker did not answer a write with %v within %s; it answered %v", wanted, within, answer)
	}
	return time.Now()
}

func (f *fleet) awaitAcknowledgedPast(t *testing.T, events int, within time.Duration) time.Time {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	past := awaitCondition(ctx, 100*time.Millisecond, func() bool {
		now, _ := f.acknowledgedEvents()
		return now > events || f.failures() != nil
	})
	if err := f.failures(); err != nil {
		t.Fatalf("an agent was answered what no agent should be: %v", err)
	}
	if !past {
		t.Fatalf("the fleet was acknowledged no event past the %d it held within %s; answers: %v", events, within, f.answers())
	}
	return time.Now()
}

func (p *process) awaitLogged(t *testing.T, message string, match func(map[string]any) bool, within time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if !awaitCondition(ctx, 250*time.Millisecond, func() bool { return p.book.sequence(message, match) }) {
		t.Fatalf("%s did not log %s within %s", p.name, message, within)
	}
}

func quarantineRefused(entry map[string]any) bool {
	said, _ := entry["error"].(string)
	return strings.Contains(said, "quarantine")
}

func (p *eventPath) committedNothingPast(t *testing.T, admin *kadm.Client, poison []position) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	committed, err := p.committed(ctx, admin)
	if err != nil {
		t.Fatalf("read where the event writer's group stands: %v", err)
	}
	for _, placed := range poison {
		if at, known := committed[placed.partition]; known && at > placed.offset {
			t.Errorf("the event writer committed partition %d to %d, past the record at offset %d the quarantine had not taken",
				placed.partition, at, placed.offset)
		}
	}
}

func (p *eventPath) quarantinedOnceThereWasRoom(t *testing.T, poison []position, freed time.Time) {
	t.Helper()
	for _, placed := range poison {
		quarantined := func(entry map[string]any) bool {
			return entry["reason"] == "undecodable" &&
				entry["partition"] == float64(placed.partition) && entry["offset"] == float64(placed.offset)
		}
		if !p.writer.book.sequence("event_quarantined", loggedAfter(freed, quarantined)) {
			t.Errorf("the record at partition %d offset %d was not quarantined once there was room, or was before", placed.partition, placed.offset)
		}
	}
	if counted := p.writer.metric(t, "seagull_backbone_records_quarantined_total", map[string]string{"topic": p.topics.Events.Name}); int(counted) < len(poison) {
		t.Errorf("seagull_backbone_records_quarantined_total counts %v of the %d records no writer can decode", counted, len(poison))
	}
}

func (p *detectionPath) engineCommitted(t *testing.T) map[int32]int64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	committed, err := p.positions(ctx, p.admin, engineGroup, p.own.Events.Name)
	if err != nil {
		t.Fatalf("read where the engines' group stands: %v", err)
	}
	return committed
}

func (i *installation) saysItIsBehind(t *testing.T, reader *process, topic string) {
	t.Helper()
	ages, err := reader.matching("seagull_backbone_consumer_lag_seconds", map[string]string{"topic": topic})
	if err != nil || len(ages) == 0 || slices.Max(ages) < stuckReading.Seconds() {
		t.Errorf("%s, whose writes the broker refused for %s, says it is %v seconds behind on %s, want at least %s: %v",
			reader.name, fullFor, ages, topic, stuckReading, err)
	}
}

func steady(t *testing.T, components ...*process) {
	t.Helper()
	for _, component := range components {
		if component.book.sequence("readiness_changed", func(entry map[string]any) bool { return entry["status"] != "ok" }) {
			t.Errorf("%s said it was not ready while the broker, short of disk, still answered it", component.name)
		}
		if starts, exits := component.runs(); starts != 1 {
			t.Errorf("%s was started %d times while the broker refused only writes: %v", component.name, starts, exits)
		}
	}
}
