//go:build chaos

package chaos_test

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/jackc/pgx/v5"
	"github.com/twmb/franz-go/pkg/kadm"

	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
)

const (
	commitSampling = 200 * time.Millisecond
	steppedSettle  = 50 * time.Millisecond
)

func TestDetectionsAndAlertsWaitOnTheBackboneWhileTheAlertStoreIsStopped(t *testing.T) {
	path := startAlertPath(t, "ast", 2)

	stopped := time.Now()
	path.Compose(t, "stop", "postgres")
	path.heal(t, "start", "postgres")
	path.poisonOn(t, path.own.Events.Name, 3)
	path.poisonOn(t, path.own.Detections.Name, 3)
	path.alertStoreOutageIsSaid(t, stopped, time.Minute)
	time.Sleep(time.Until(stopped.Add(shortOutage)))
	path.Compose(t, "start", "postgres")
	path.alertWriter.AwaitReady(t, 2*time.Minute)
	path.fleet.awaitProgress(t, path.progress, time.Minute)

	path.audit(t)
	path.alertStoreOutageWasSaid(t)
	path.poisonWasSteppedOver(t)
}

func TestDetectionsAndAlertsWaitOnTheBackboneWhileTheAlertStoreHangs(t *testing.T) {
	path := startAlertPath(t, "ahg", 2)

	paused := time.Now()
	path.Compose(t, "pause", "postgres")
	path.heal(t, "unpause", "postgres")
	path.alertStoreOutageIsSaid(t, paused, 2*time.Minute)
	path.Compose(t, "unpause", "postgres")
	path.alertWriter.AwaitReady(t, 2*time.Minute)
	path.fleet.awaitProgress(t, path.progress, time.Minute)

	path.audit(t)
	path.alertStoreOutageWasSaid(t)
}

func TestAnEngineKilledBetweenPublishingAndCommittingDecidesEveryDetectionOnce(t *testing.T) {
	path := startAlertPath(t, "ekl", 1)
	commits := path.sampleCommits(t, engineGroup, path.own.Events.Name)

	path.killPastItsEffect(t, path.engines[0], engineGroup, path.own.Events.Name, path.publishedPastTheCommit)
	path.fleet.awaitProgress(t, path.progress, time.Minute)

	path.audit(t)
	if back := commits.wentBack(); len(back) > 0 {
		t.Errorf("the engines' group committed %s backwards: %v", path.own.Events.Name, back)
	}
}

func TestADetectionWriterKilledBetweenItsWriteAndItsCommitStoresEveryDetectionOnce(t *testing.T) {
	path := startAlertPath(t, "dkl", 2)

	path.killPastItsEffect(t, path.detectionWriter, detectionWriter, path.own.Detections.Name, path.storedPastTheCommit(path.Inspector(t)))
	path.fleet.awaitProgress(t, path.progress, time.Minute)

	path.audit(t)
}

func TestAnAlertWriterKilledBetweenItsWriteAndItsCommitRaisesEveryDetectionOnce(t *testing.T) {
	path := startAlertPath(t, "akl", 2)

	path.killPastItsEffect(t, path.alertWriter, alertWriter, path.own.Detections.Name, path.raisedPastTheCommit(path.AlertInspector(t)))
	path.fleet.awaitProgress(t, path.progress, time.Minute)

	path.audit(t)
}

type effectSeen func(ctx context.Context, committed map[int32]int64) (string, bool)

type watch struct {
	*installation
	admin *kadm.Client
}

func (w watch) killPastItsEffect(t *testing.T, component *harness.Process, group, topic string, seen effectSeen) {
	t.Helper()
	began := component.Metric(t, "process_start_time_seconds", nil)
	for kill := 1; kill <= writerKills; kill++ {
		caught := w.killBetweenEffectAndCommit(t, component, group, topic, seen, 3*time.Minute)
		ends := w.ends(t, topic)
		t.Logf("kill %d of %s: %s", kill, component.Name, caught)
		component.AwaitReady(t, 2*time.Minute)
		if restarted := component.Metric(t, "process_start_time_seconds", nil); restarted <= began {
			t.Errorf("process_start_time_seconds of %s stayed at %v across kill %d", component.Name, began, kill)
		} else {
			began = restarted
		}
		w.awaitCommittedTo(t, group, topic, ends, 3*time.Minute)
	}
	if starts, exits := component.Runs(); starts != writerKills+1 {
		t.Errorf("%s was started %d times for %d kills: %v", component.Name, starts, writerKills, exits)
	}
}

// A frozen reader neither acts nor commits, so what it did and where its group
// stands can be compared: once something it did lies past the commit, it was
// stopped between the two, and it is killed there. Between looks it runs a few
// milliseconds at a time, so the freezes walk through a delivery: the moment
// between its effect and its commit is shorter than one. A look waits only for a
// commit already sent to land, or the reader would run too little to keep up
// and its write budget would run out while it is frozen.
func (w watch) killBetweenEffectAndCommit(t *testing.T, component *harness.Process, group, topic string, seen effectSeen, within time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(within)
	for freezes := 1; time.Now().Before(deadline); freezes++ {
		if !component.Freeze() {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		time.Sleep(steppedSettle)
		if caught, found := w.frozenPastItsEffect(group, topic, seen); found {
			component.Kill(t)
			return fmt.Sprintf("frozen %d times before %s", freezes, caught)
		}
		component.Thaw()
		time.Sleep(time.Duration(2+rand.IntN(19)) * time.Millisecond)
	}
	t.Fatalf("%s was never caught between what it does and its commit within %s", component.Name, within)
	return ""
}

func (w watch) frozenPastItsEffect(group, topic string, seen effectSeen) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	before, err := w.positions(ctx, w.admin, group, topic)
	if err != nil {
		return "", false
	}
	caught, found := seen(ctx, before)
	if !found {
		return "", false
	}
	after, err := w.positions(ctx, w.admin, group, topic)
	if err != nil || !maps.Equal(before, after) {
		return "", false
	}
	return caught, true
}

func (p *detectionPath) publishedPastTheCommit(ctx context.Context, committed map[int32]int64) (string, bool) {
	if p.decided.awaitEnd(ctx, p.admin) != nil {
		return "", false
	}
	past := p.admitted.pastCommit(committed)
	for _, entry := range p.decided.records() {
		for _, source := range entry.sources {
			if event, found := past[source]; found {
				return fmt.Sprintf("detection %s of the event at partition %d offset %d was published past the commit at %d",
					entry.id, event.partition, event.offset, committed[event.partition]), true
			}
		}
	}
	return "", false
}

func (p *detectionPath) storedPastTheCommit(inspect driver.Conn) effectSeen {
	return func(ctx context.Context, committed map[int32]int64) (string, bool) {
		past := p.decided.pastCommit(committed)
		if len(past) == 0 {
			return "", false
		}
		var stored string
		err := inspect.QueryRow(ctx, "SELECT detection_id FROM security_detections WHERE tenant_id = ? AND has(?, detection_id) LIMIT 1",
			tenant, slices.Collect(maps.Keys(past))).Scan(&stored)
		if err != nil {
			return "", false
		}
		entry := past[stored]
		return fmt.Sprintf("detection %s at partition %d offset %d was stored past the commit at %d",
			stored, entry.partition, entry.offset, committed[entry.partition]), true
	}
}

func (p *detectionPath) raisedPastTheCommit(store *pgx.Conn) effectSeen {
	return func(ctx context.Context, committed map[int32]int64) (string, bool) {
		past := p.decided.pastCommit(committed)
		if len(past) == 0 {
			return "", false
		}
		var raised string
		err := store.QueryRow(ctx, "SELECT detection_id FROM alert_occurrences WHERE detection_id = ANY($1) LIMIT 1",
			slices.Collect(maps.Keys(past))).Scan(&raised)
		if err != nil {
			return "", false
		}
		entry := past[raised]
		return fmt.Sprintf("detection %s at partition %d offset %d was raised past the commit at %d",
			raised, entry.partition, entry.offset, committed[entry.partition]), true
	}
}

func (w watch) ends(t *testing.T, topic string) map[int32]int64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	listed, err := w.admin.ListEndOffsets(ctx, topic)
	if err != nil {
		t.Fatalf("list the end of %s: %v", topic, err)
	}
	ends := map[int32]int64{}
	listed.Each(func(end kadm.ListedOffset) { ends[end.Partition] = end.Offset })
	return ends
}

func (w watch) awaitCommittedTo(t *testing.T, group, topic string, ends map[int32]int64, within time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	var committed map[int32]int64
	reached := harness.AwaitCondition(ctx, time.Second, func() bool {
		var err error
		if committed, err = w.positions(ctx, w.admin, group, topic); err != nil {
			return false
		}
		for partition, end := range ends {
			if committed[partition] < end {
				return false
			}
		}
		return true
	})
	if !reached {
		t.Fatalf("group %s did not commit %s to %v within %s, it stands at %v", group, topic, ends, within, committed)
	}
}

// Read beside the group while it is killed and restarted, because a position
// committed backwards and then forwards again leaves nothing behind to audit.
type commitSampler struct {
	mu        sync.Mutex
	highest   map[int32]int64
	backwards []string
}

func (p *detectionPath) sampleCommits(t *testing.T, group, topic string) *commitSampler {
	t.Helper()
	sampler := &commitSampler{highest: map[int32]int64{}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(commitSampling)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			asked, stop := context.WithTimeout(ctx, 5*time.Second)
			committed, err := p.positions(asked, p.admin, group, topic)
			stop()
			if err == nil {
				sampler.observe(committed)
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return sampler
}

func (s *commitSampler) observe(committed map[int32]int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for partition, position := range committed {
		if highest, seen := s.highest[partition]; seen && position < highest {
			s.backwards = append(s.backwards, fmt.Sprintf("partition %d from %d to %d", partition, highest, position))
		}
		s.highest[partition] = max(s.highest[partition], position)
	}
}

func (s *commitSampler) wentBack() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.backwards)
}

func (p *detectionPath) alertStoreOutageIsSaid(t *testing.T, since time.Time, within time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	unready := harness.AwaitCondition(ctx, 100*time.Millisecond, func() bool {
		return p.alertWriter.Book.Sequence("readiness_changed", degraded("alert-store"))
	})
	if !unready {
		t.Fatalf("the alert writer's alert-store readiness did not fail within %s of the store going away", within)
	}
	if took := time.Since(since); took > readinessBound {
		t.Errorf("the alert writer's alert-store readiness failed %s after the store went away, past the %s its defaults allow",
			took.Round(time.Millisecond), readinessBound)
	}
	said := harness.AwaitCondition(ctx, 250*time.Millisecond, func() bool {
		lag, err := p.alertWriter.Read("seagull_backbone_consumer_lag_records", map[string]string{"topic": p.own.Detections.Name})
		return err == nil && lag > 0 && p.alertWriter.Book.Sequence("alert_batch_not_durable", nil)
	})
	if !said {
		t.Fatalf("within %s of the store going away the alert writer did not say so by its lag and alert_batch_not_durable", within)
	}
}

func (p *detectionPath) alertStoreOutageWasSaid(t *testing.T) {
	t.Helper()
	if retried := p.alertWriter.Metric(t, "seagull_alertstore_batches_total", map[string]string{"outcome": "retried"}); retried == 0 {
		t.Error("seagull_alertstore_batches_total{outcome=\"retried\"} did not grow while the store was away")
	}
	p.alertWriter.AwaitReady(t, time.Minute)
	if !p.alertWriter.Book.Sequence("readiness_changed", degraded("alert-store"), ready) {
		t.Error("the alert writer's readiness never said the store was away and then that it was back")
	}
	for _, component := range append([]*harness.Process{p.gateway, p.detectionWriter, p.alertWriter}, p.engines...) {
		if starts, exits := component.Runs(); starts != 1 {
			t.Errorf("%s was started %d times while only the alert store was away: %v", component.Name, starts, exits)
		}
	}
	if answers := p.fleet.answers(); len(answers) != 1 {
		t.Errorf("the gateway answered %v while only the alert store was away", answers)
	}
}

func (p *detectionPath) poisonWasSteppedOver(t *testing.T) {
	t.Helper()
	at := func(placed position) func(map[string]any) bool {
		return func(entry map[string]any) bool {
			return entry["reason"] == "undecodable" &&
				entry["partition"] == float64(placed.partition) && entry["offset"] == float64(placed.offset)
		}
	}
	events := p.poisoned[p.own.Events.Name]
	refused := 0.0
	for _, engine := range p.engines {
		refused += engine.Metric(t, "seagull_analysis_refusals_total", map[string]string{"reason": "undecodable"})
	}
	for _, placed := range events {
		said := func(engine *harness.Process) bool { return engine.Book.Sequence("event_not_analysable", at(placed)) }
		if !slices.ContainsFunc(p.engines, said) {
			t.Errorf("no engine said it could not analyse the record at partition %d offset %d of %s", placed.partition, placed.offset, p.own.Events.Name)
		}
	}
	if int(refused) < len(events) {
		t.Errorf("seagull_analysis_refusals_total{reason=\"undecodable\"} counts %v of the %d records no engine can decode", refused, len(events))
	}

	detections := p.poisoned[p.own.Detections.Name]
	for _, placed := range detections {
		if !p.detectionWriter.Book.Sequence("detection_quarantined", at(placed)) {
			t.Errorf("the record no writer can decode at partition %d offset %d of %s was never quarantined", placed.partition, placed.offset, p.own.Detections.Name)
		}
		if !p.alertWriter.Book.Sequence("detection_not_raised", at(placed)) {
			t.Errorf("the alert writer never said it stepped over the record at partition %d offset %d of %s", placed.partition, placed.offset, p.own.Detections.Name)
		}
	}
	if quarantined := p.detectionWriter.Metric(t, "seagull_detectionstore_detections_total", map[string]string{"outcome": "quarantined"}); int(quarantined) < len(detections) {
		t.Errorf("seagull_detectionstore_detections_total{outcome=\"quarantined\"} counts %v of the %d records no writer can decode", quarantined, len(detections))
	}
	if skipped := p.alertWriter.Metric(t, "seagull_alertstore_skipped_total", map[string]string{"reason": "undecodable"}); int(skipped) < len(detections) {
		t.Errorf("seagull_alertstore_skipped_total{reason=\"undecodable\"} counts %v of the %d records no writer can decode", skipped, len(detections))
	}
}
