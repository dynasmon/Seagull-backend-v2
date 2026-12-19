//go:build chaos

package chaos_test

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"

	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
)

const (
	// How long a process may take to exit once it logged shutdown_completed: the
	// five seconds a reader gives its group to let it go, and room for its clients
	// to close the rest on a loaded runner.
	exitBound = 10 * time.Second
	// How soon a reader the backbone stops answering ends its group session, by
	// the client's defaults: the 45 s session, a heartbeat, and room for a loaded
	// runner.
	sessionBound = 45*time.Second + 3*time.Second + 12*time.Second
	// The fleet sends some 740 events a second and they reach the store in about
	// eleven bytes each, so at this rate the writer takes about half of them and
	// falls further behind, while a batch of its largest is written well inside
	// its write timeout.
	narrowRate = 4 << 10
	narrowFor  = time.Minute
	slowLag    = 10 * time.Second
)

func TestAnAgentIsAnsweredWithinThePublishBudgetWhileTheGatewayIsCutFromTheBackbone(t *testing.T) {
	path, cut := startEventPathAcross(t, "gcb", gatewayToBackbone)

	cut.part()
	time.Sleep(longOutage)
	cut.heal()
	path.fleet.awaitProgress(t, steadyEvents, 2*time.Minute)

	path.account(t)
	path.backboneOutageWasSaid(t)
	path.rosterStaleWasSaid(t)
}

func TestABatchTheBackboneTookWhileTheGatewayHeardNothingIsStoredOnce(t *testing.T) {
	path, deaf := startEventPathAcross(t, "gdf", gatewayToBackbone)

	deaf.deafen()
	time.Sleep(hungOutage)
	deaf.heal()
	path.fleet.awaitProgress(t, steadyEvents, 2*time.Minute)

	path.account(t)
	path.backboneOutageWasSaid(t)
	twice := 0
	for _, copies := range path.held(t, path.prefix) {
		if copies > 1 {
			twice++
		}
	}
	if twice == 0 {
		t.Error("no event is on the backbone twice, so no batch the backbone took went unanswered and was sent again")
	}
}

func TestAWriterCutFromTheBackboneBetweenItsWriteAndItsCommitStoresEveryEventOnce(t *testing.T) {
	path, cut := startEventPathAcross(t, "wcc", writerToBackbone)
	inspect := path.Inspector(t)
	admin := kadm.NewClient(path.Client(t))

	caught := path.freezeBetweenWriteAndCommit(t, inspect, admin, 3*time.Minute)
	cut.part()
	parted := time.Now()
	path.writer.Thaw()
	t.Logf("cut: %s", caught)
	exited := path.writer.AwaitExit(t, 2*time.Minute)
	time.Sleep(shortOutage)
	cut.heal()
	path.writer.AwaitReady(t, 2*time.Minute)
	path.awaitCommittedPast(t, admin, caught, 3*time.Minute)
	path.fleet.awaitProgress(t, steadyEvents, time.Minute)

	path.account(t)
	began := path.writer.Book.Events("shutdown_started")
	completed := path.writer.Book.Events("shutdown_completed")
	if len(began) == 0 || len(completed) == 0 {
		t.Fatalf("the event writer exited without logging its shutdown: %d shutdown_started, %d shutdown_completed", len(began), len(completed))
	}
	if began[0]["trigger"] == "signal" {
		t.Error("the event writer began to stop on a signal, and the commit it could not make was to stop it")
	}
	if failures, _ := completed[0]["failures"].(float64); failures < 1 {
		t.Errorf("the event writer stopped with %v failures, and the commit it could not make was one", completed[0]["failures"])
	}
	if stopped, err := loggedAt(completed[0]); err != nil {
		t.Errorf("read when shutdown_completed was logged: %v", err)
	} else if took := exited.Sub(stopped); took > exitBound {
		t.Errorf("the event writer exited %s after it logged shutdown_completed, past the %s a reader takes to let its group go",
			took.Round(time.Millisecond), exitBound)
	} else {
		t.Logf("the event writer logged shutdown_completed %s after the cut and exited %s later",
			stopped.Sub(parted).Round(time.Millisecond), took.Round(time.Millisecond))
	}
	if !path.writer.Book.Sequence("readiness_changed", loggedAfter(parted, degraded("backbone")), ready) {
		t.Error("the event writer's readiness never said the backbone was away once it was cut, and then that it was back")
	}
	if starts, exits := path.writer.Runs(); starts < 2 {
		t.Errorf("the event writer was started %d times, and the commit it could not make was to stop it: %v", starts, exits)
	}
}

// The fleet rests and the writer commits the end of its topic before the cut:
// the client reads ahead, and a writer cut with a batch in hand fails its commit
// and stops, as the scenario above does. Released, the fleet's events wait on the
// backbone, where the cut writer cannot read them.
func TestAWriterCutFromTheBackboneSaysSoAndHoldsNothingOnceItsSessionEnds(t *testing.T) {
	path, cut := startEventPathAcross(t, "wci", writerToBackbone)
	topic := map[string]string{"topic": path.Topics.Events.Name}
	admin := kadm.NewClient(path.Client(t))
	path.fleet.hold(t, time.Minute)
	path.settle(t, path.writer, 2*time.Minute)
	held := path.writer.Metric(t, "seagull_backbone_partitions_held", topic)
	if held == 0 {
		t.Fatal("the event writer held no partition of its topic before it was cut")
	}

	cut.part()
	parted := time.Now()
	path.fleet.release()
	awaitDegraded(t, path.writer, "backbone", parted, time.Minute)
	path.fleet.awaitProgress(t, steadyEvents, time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if behind := path.behind(ctx, admin, writerGroup, path.Topics.Events.Name); behind == "" {
		t.Fatal("the backbone holds nothing the cut writer has not committed, so nothing waits on it")
	}
	if lag := path.writer.Metric(t, "seagull_backbone_consumer_lag_records", topic); lag != 0 {
		t.Errorf("the cut writer says it is %v records behind, and it can read neither the records nor the end of the partition", lag)
	}

	ended, stop := context.WithTimeout(context.Background(), time.Until(parted.Add(sessionBound)))
	defer stop()
	gaveBack := harness.AwaitCondition(ended, 500*time.Millisecond, func() bool {
		lost, err := path.writer.Read("seagull_backbone_partitions_moved_total", map[string]string{"topic": path.Topics.Events.Name, "movement": "lost"})
		return err == nil && lost >= held
	})
	if !gaveBack {
		t.Fatalf("the cut writer did not give back as lost the %v partitions it held within %s", held, sessionBound)
	}
	t.Logf("the cut writer gave back as lost the %v partitions it held %s after the cut", held, time.Since(parted).Round(100*time.Millisecond))
	if holding, err := path.writer.Matching("seagull_backbone_partitions_held", topic); err != nil || !slices.Equal(holding, []float64{0}) {
		t.Errorf("the writer whose session ended says it holds %v partitions of its topic, want [0]: %v", holding, err)
	}
	for _, series := range []string{"seagull_backbone_consumer_lag_records", "seagull_backbone_consumer_lag_seconds"} {
		if still, err := path.writer.Matching(series, topic); err != nil || len(still) > 0 {
			t.Errorf("the writer whose session ended still says %s of partitions it no longer holds: %v %v", series, still, err)
		}
	}
	if failed := path.writer.Metric(t, "seagull_backbone_fetch_errors_total", topic); failed != 0 {
		t.Errorf("the cut writer counted %v failed fetches, and the backbone answered none of its fetches to fail", failed)
	}
	if failed := path.writer.Metric(t, "seagull_backbone_consumer_lag_refresh_errors_total", topic); failed == 0 {
		t.Error("the cut writer never counted a failed refresh of the end of its partitions")
	}

	cut.heal()
	path.writer.AwaitHolding(t, path.Topics.Events.Name, time.Minute)
	path.fleet.awaitProgress(t, steadyEvents, time.Minute)

	path.account(t)
	if !path.writer.Book.Sequence("readiness_changed", loggedAfter(parted, degraded("backbone")), ready) {
		t.Error("the event writer's readiness never said the backbone was away once it was cut, and then that it was back")
	}
	if starts, exits := path.writer.Runs(); starts != 1 {
		t.Errorf("the event writer was started %d times while it held nothing it could commit: %v", starts, exits)
	}
}

func TestAWriterBehindASlowStoreLinkSaysHowFarBehindItIsAndCatchesUp(t *testing.T) {
	path, slow := startEventPathAcross(t, "wsl", writerToStore)
	topic := map[string]string{"topic": path.Topics.Events.Name}

	slow.narrow(narrowRate)
	narrowed := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), narrowFor)
	defer cancel()
	var oldest float64
	behind := harness.AwaitCondition(ctx, time.Second, func() bool {
		ages, err := path.writer.Matching("seagull_backbone_consumer_lag_seconds", topic)
		if err != nil || len(ages) == 0 {
			return false
		}
		oldest = slices.Max(ages)
		return oldest >= slowLag.Seconds()
	})
	if !behind {
		t.Fatalf("behind a link carrying %d bytes a second the event writer said it was at most %vs behind within %s, want %s",
			narrowRate, oldest, narrowFor, slowLag)
	}
	t.Logf("the event writer said it was %vs behind %s after its store link was narrowed", oldest, time.Since(narrowed).Round(time.Second))
	time.Sleep(time.Until(narrowed.Add(narrowFor)))
	slow.heal()
	path.fleet.awaitProgress(t, steadyEvents, time.Minute)

	path.account(t)
	caughtUp, done := context.WithTimeout(context.Background(), 30*time.Second)
	defer done()
	if !harness.AwaitCondition(caughtUp, time.Second, func() bool {
		ages, err := path.writer.Matching("seagull_backbone_consumer_lag_seconds", topic)
		return err == nil && len(ages) > 0 && slices.Max(ages) == 0
	}) {
		t.Error("the event writer reached the end of its partitions and still says it is behind in seconds")
	}
	if answers := path.fleet.answers(); len(answers) != 1 {
		t.Errorf("the gateway answered %v while only the way to the store was slow", answers)
	}
	if retried := path.writer.Metric(t, "seagull_eventstore_batches_total", map[string]string{"outcome": "retried"}); retried != 0 {
		t.Errorf("the event writer retried %v batches the slow store took within its write timeout", retried)
	}
	if path.writer.Book.Sequence("readiness_changed", degraded("event-store")) {
		t.Error("the event writer said the store was away while the way to it was only slow")
	}
	if starts, exits := path.writer.Runs(); starts != 1 {
		t.Errorf("the event writer was started %d times behind a slow store link: %v", starts, exits)
	}
}

func awaitDegraded(t *testing.T, p *harness.Process, check string, since time.Time, within time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	said := harness.AwaitCondition(ctx, 100*time.Millisecond, func() bool {
		return p.Book.Sequence("readiness_changed", loggedAfter(since, degraded(check)))
	})
	if !said {
		t.Fatalf("%s's %s readiness did not fail within %s of losing it", p.Name, check, within)
	}
	if took := time.Since(since); took > readinessBound {
		t.Errorf("%s's %s readiness failed %s after losing it, past the %s its defaults allow", p.Name, check, took.Round(time.Millisecond), readinessBound)
	}
}

func loggedAt(entry map[string]any) (time.Time, error) {
	return time.Parse(time.RFC3339Nano, fmt.Sprint(entry["time"]))
}

func loggedAfter(since time.Time, also func(map[string]any) bool) func(map[string]any) bool {
	return func(entry map[string]any) bool {
		at, err := loggedAt(entry)
		return err == nil && !at.Before(since) && also(entry)
	}
}
