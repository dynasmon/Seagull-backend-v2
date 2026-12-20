//go:build soak

package soak_test

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"

	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
)

// A leg of a comparison (BE-042) runs the reference fleet without its bursts
// and its outage, so what each process spends is measured at the fleet's steady
// rate, and loads each reader instead by stopping it while the fleet sends. A
// reader frozen past its 45 s group session has its next commit refused when it
// was caught between a write and that commit, and ends its process, so a freeze
// would restart some readers by chance: each is stopped as an orchestrator stops
// it and started again, the same way on every leg.
const (
	legWarmup    = 5 * time.Minute
	legMeasure   = 10 * time.Minute
	legHeld      = 6 * time.Minute
	legLength    = 24 * time.Minute
	stopWithin   = 45 * time.Second
	drainLook    = 100 * time.Millisecond
	drainWithin  = 10 * time.Minute
	drainedLeast = 50_000
	settledAfter = 30 * time.Second
	never        = 1_000 * time.Hour
)

var (
	legs   = []string{"A1", "B1", "A2", "B2"}
	steady = func() workload {
		w := reference
		w.BurstAt, w.OutageAt = never, never
		return w
	}()
)

type legResult struct {
	Leg       string                        `json:"leg"`
	Commit    string                        `json:"commit"`
	Started   time.Time                     `json:"started"`
	Ended     time.Time                     `json:"ended"`
	Completed bool                          `json:"completed"`
	Machine   machine                       `json:"machine"`
	Workload  map[string]string             `json:"workload"`
	Measured  measured                      `json:"measured"`
	Costs     map[string]cost               `json:"costs"`
	Drains    map[string]drain              `json:"drains"`
	Drained   map[string]map[string]float64 `json:"drained"`
	Verdicts  []verdict                     `json:"verdicts"`
}

type measured struct {
	Seconds float64 `json:"seconds"`
	Events  float64 `json:"events"`
	Batches int     `json:"batches"`
	P50     float64 `json:"acknowledged_p50_seconds"`
	P99     float64 `json:"acknowledged_p99_seconds"`
}

type cost struct {
	Cores     float64 `json:"cores"`
	CPU       float64 `json:"cpu_seconds_per_event"`
	Allocated float64 `json:"allocated_bytes_per_event"`
}

type drain struct {
	Backlog float64 `json:"backlog_at_start"`
	Settled float64 `json:"settled_records"`
	Resumed float64 `json:"first_commit_after_seconds"`
	Records float64 `json:"drained_records"`
	Seconds float64 `json:"drained_seconds"`
	Looks   int     `json:"drained_looks"`
	Rate    float64 `json:"drained_records_per_second"`
	Judged  bool    `json:"judged"`
	Detail  string  `json:"detail,omitempty"`
}

type spending struct {
	at        time.Time
	events    float64
	cpu       map[string]float64
	allocated map[string]float64
}

type position struct{ committed, lag float64 }

type look struct{ seconds, committed float64 }

func TestALegMeasuresWhatEachProcessSpendsAndHowFastEachReaderDrains(t *testing.T) {
	s := needLeg(t)
	directory := filepath.Join(s.results, s.leg)
	if err := os.MkdirAll(directory, 0o750); err != nil {
		t.Fatal(err)
	}
	result := &legResult{Leg: s.leg, Commit: s.commit, Started: time.Now().UTC(), Machine: describeMachine(), Workload: steady.described()}
	t.Cleanup(func() {
		result.Ended = time.Now().UTC()
		encoded, err := json.MarshalIndent(result, "", "  ")
		if err == nil {
			err = os.WriteFile(filepath.Join(s.results, s.leg+".json"), append(encoded, '\n'), 0o600)
		}
		if err != nil {
			t.Errorf("write the leg: %v", err)
		}
	})

	p, f, samples := startRun(t, s, steady, directory)
	f.run(t, p, f.started.Add(legWarmup))
	before, ends := p.spent(t, f), p.topicEnds(t)
	f.measure(true)
	f.run(t, p, before.at.Add(legMeasure))
	after, latencies := p.spent(t, f), f.measure(false)
	result.Measured, result.Costs = spentOnEach(t, before, after, latencies)
	result.Drains = p.drainAfterStopping(t, legHeld, p.settledRecords(t, ends, after.at.Sub(before.at)))
	f.run(t, p, f.ends)

	delivered, drained := finishRun(f, p)
	time.Sleep(settledAfter)
	result.Drained = p.holdings(t)
	samples.finish(t)
	result.Verdicts = append([]verdict{delivered, drained, judgeStarts(p), judgeQuarantine(t, s), judgeState(samples)}, judgeStores(t, s, f)...)
	for _, found := range result.Verdicts {
		if !found.Held {
			t.Errorf("%s: %s", found.Name, found.Detail)
		}
	}
	for _, group := range slices.Sorted(maps.Keys(result.Drains)) {
		t.Logf("%s: %+v", group, result.Drains[group])
	}
	t.Logf("%s of %s: %.0f events in %.0f s, acknowledged p50 %.4f s, p99 %.4f s", s.leg, s.commit, result.Measured.Events, result.Measured.Seconds, result.Measured.P50, result.Measured.P99)
	result.Completed = !t.Failed()
}

func (p *platform) spent(t *testing.T, f *fleet) spending {
	t.Helper()
	found := spending{at: time.Now(), events: f.acknowledgedOf(events), cpu: map[string]float64{}, allocated: map[string]float64{}}
	for _, process := range p.processes {
		scraped, err := process.Scrape()
		if err != nil {
			t.Fatalf("scrape what %s spent: %v", process.Name, err)
		}
		found.cpu[process.Name] = total(scraped["process_cpu_seconds_total"])
		found.allocated[process.Name] = total(scraped["go_memstats_alloc_bytes_total"])
	}
	return found
}

func spentOnEach(t *testing.T, before, after spending, latencies []time.Duration) (measured, map[string]cost) {
	t.Helper()
	seconds, events := after.at.Sub(before.at).Seconds(), after.events-before.events
	if events <= 0 || len(latencies) == 0 {
		t.Fatalf("the fleet had %.0f events and %d batches acknowledged in %.0f s of measure", events, len(latencies), seconds)
	}
	slices.Sort(latencies)
	found := measured{Seconds: seconds, Events: events, Batches: len(latencies), P50: rank(latencies, 0.50), P99: rank(latencies, 0.99)}
	costs := map[string]cost{}
	for name, cpu := range after.cpu {
		costs[name] = cost{
			Cores:     (cpu - before.cpu[name]) / seconds,
			CPU:       (cpu - before.cpu[name]) / events,
			Allocated: (after.allocated[name] - before.allocated[name]) / events,
		}
	}
	return found, costs
}

func rank(sorted []time.Duration, quantile float64) float64 {
	return sorted[max(int(math.Ceil(quantile*float64(len(sorted))))-1, 0)].Seconds()
}

func total(samples []harness.Sample) float64 {
	sum := 0.0
	for _, taken := range samples {
		sum += taken.Value
	}
	return sum
}

func (p *platform) topicEnds(t *testing.T) map[string]int64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ends, err := p.ends(ctx)
	if err != nil {
		t.Fatalf("list the end of every topic the platform reads: %v", err)
	}
	summed := map[string]int64{}
	ends.Each(func(end kadm.ListedOffset) { summed[end.Topic] += end.Offset })
	return summed
}

func (p *platform) ends(ctx context.Context) (kadm.ListedOffsets, error) {
	var topics []string
	for _, consumed := range p.consumed {
		for _, topic := range consumed {
			if !slices.Contains(topics, topic.Name) {
				topics = append(topics, topic.Name)
			}
		}
	}
	listed, err := p.admin.ListEndOffsets(ctx, topics...)
	if err == nil {
		err = listed.Error()
	}
	return listed, err
}

func (p *platform) settledRecords(t *testing.T, before map[string]int64, over time.Duration) map[string]float64 {
	t.Helper()
	after := p.topicEnds(t)
	settled := map[string]float64{}
	for group, consumed := range p.consumed {
		for _, topic := range consumed {
			settled[group] += float64(after[topic.Name]-before[topic.Name]) / over.Seconds() * settledLag.Seconds()
		}
	}
	return settled
}

// Each group is looked at every drainLook from its reader's start until its lag
// is under the records its topics take in the settled bound. Its rate is the
// least-squares slope of what it committed over every look from its first
// commit to that one, so the start of the process and of its group is not
// counted in it, and neither is where a look falls between two commits.
func (p *platform) drainAfterStopping(t *testing.T, down time.Duration, settled map[string]float64) map[string]drain {
	t.Helper()
	groups := slices.Sorted(maps.Keys(p.consumed))
	for _, group := range groups {
		if !p.readers[group].Hold() {
			t.Fatalf("%s was not running when it was to be stopped", p.readers[group].Name)
		}
		p.stopped[p.readers[group]]++
	}
	stopping, cancelStopping := context.WithTimeout(context.Background(), stopWithin)
	defer cancelStopping()
	for _, group := range groups {
		reader := p.readers[group]
		if !harness.AwaitCondition(stopping, drainLook, func() bool { _, exits := reader.Runs(); return len(exits) == p.stopped[reader] }) {
			t.Fatalf("%s did not stop within %s of being asked", reader.Name, stopWithin)
		}
		if _, exits := reader.Runs(); !strings.HasPrefix(exits[len(exits)-1], "<nil> ") {
			t.Errorf("%s stopped as %s when it was asked to", reader.Name, exits[len(exits)-1])
		}
	}
	time.Sleep(down)

	ctx, cancel := context.WithTimeout(context.Background(), drainWithin)
	defer cancel()
	start, err := p.positions(ctx, groups)
	if err != nil {
		t.Fatalf("read where every group stood while its reader was stopped: %v", err)
	}
	for _, group := range groups {
		p.readers[group].Release()
	}
	released := time.Now()

	drains := map[string]drain{}
	resumed := map[string]time.Time{}
	from := map[string]position{}
	drawn := map[string][]look{}
	for _, group := range groups {
		drains[group] = drain{Backlog: start[group].lag, Settled: settled[group], Resumed: -1}
	}
	ticker := time.NewTicker(drainLook)
	defer ticker.Stop()
	for pending := slices.Clone(groups); len(pending) > 0; {
		select {
		case <-ctx.Done():
			for _, group := range pending {
				found := drains[group]
				found.Detail = fmt.Sprintf("still over %.0f records behind %s after its start", found.Settled, drainWithin)
				drains[group] = found
				if found.Backlog >= drainedLeast {
					t.Errorf("%s did not drain within %s of its start", group, drainWithin)
				}
			}
			return drains
		case <-ticker.C:
		}
		now, err := p.positions(ctx, pending)
		looked := time.Now()
		if err != nil {
			continue
		}
		pending = slices.DeleteFunc(pending, func(group string) bool {
			at := now[group]
			if resumed[group].IsZero() && at.committed > start[group].committed {
				resumed[group], from[group] = looked, at
			}
			if !resumed[group].IsZero() {
				drawn[group] = append(drawn[group], look{looked.Sub(resumed[group]).Seconds(), at.committed})
			}
			if at.lag > settled[group] {
				return false
			}
			found := drains[group]
			if !resumed[group].IsZero() {
				found.Resumed = resumed[group].Sub(released).Seconds()
				found.Records = at.committed - from[group].committed
				found.Seconds = looked.Sub(resumed[group]).Seconds()
				found.Looks = len(drawn[group])
				found.Rate = slope(drawn[group])
			}
			found.Judged = found.Backlog >= drainedLeast && found.Rate > 0
			switch {
			case found.Backlog < drainedLeast:
				found.Detail = fmt.Sprintf("a backlog of %.0f records is too small to time a drain, under %d", found.Backlog, drainedLeast)
			case !found.Judged:
				found.Detail = "drained by its first commit, so no rate lies between two commits"
			}
			drains[group] = found
			return true
		})
	}
	return drains
}

func (p *platform) positions(ctx context.Context, groups []string) (map[string]position, error) {
	ends, err := p.ends(ctx)
	if err != nil {
		return nil, err
	}
	committed := p.admin.FetchManyOffsets(ctx, groups...)
	if err := committed.Error(); err != nil {
		return nil, err
	}
	found := map[string]position{}
	for _, group := range groups {
		var at position
		for _, topic := range p.consumed[group] {
			for partition, end := range ends[topic.Name] {
				offset := int64(0)
				if fetched, ok := committed[group].Fetched.Lookup(topic.Name, partition); ok && fetched.Err == nil && fetched.At > 0 {
					offset = fetched.At
				}
				at.committed += float64(offset)
				at.lag += float64(max(end.Offset-offset, 0))
			}
		}
		found[group] = at
	}
	return found, nil
}

func (p *platform) holdings(t *testing.T) map[string]map[string]float64 {
	t.Helper()
	found := map[string]map[string]float64{}
	for _, process := range p.processes {
		scraped, err := process.Scrape()
		if err != nil {
			t.Fatalf("scrape what %s holds once drained: %v", process.Name, err)
		}
		found[process.Name] = map[string]float64{}
		for _, name := range []string{"goroutines", "fds", "resident", "heap"} {
			found[process.Name][name] = total(scraped[gauges[name]])
		}
	}
	return found
}

func TestADrainsRateIsTheSlopeOfWhatItCommittedOverEveryLook(t *testing.T) {
	cases := []struct {
		name  string
		looks []look
		rate  float64
	}{
		{"a steady drain", []look{{0, 0}, {1, 100}, {2, 200}, {3, 300}}, 100},
		{"a last look that caught no commit", []look{{0, 0}, {1, 100}, {2, 200}, {3, 300}, {4, 300}}, 80},
		{"a first commit far ahead of the next", []look{{0, 0}, {1, 300}, {2, 400}, {3, 500}}, 160},
		{"a single look", []look{{0, 0}}, 0},
		{"two looks at one instant", []look{{2, 100}, {2, 300}}, 0},
	}
	for _, c := range cases {
		if got := slope(c.looks); math.Abs(got-c.rate) > 1e-9 {
			t.Errorf("%s %v: a rate of %v, want %v", c.name, c.looks, got, c.rate)
		}
	}
}

func slope(looks []look) float64 {
	var seconds, committed float64
	for _, taken := range looks {
		seconds += taken.seconds
		committed += taken.committed
	}
	seconds, committed = seconds/float64(len(looks)), committed/float64(len(looks))
	var together, apart float64
	for _, taken := range looks {
		together += (taken.seconds - seconds) * (taken.committed - committed)
		apart += (taken.seconds - seconds) * (taken.seconds - seconds)
	}
	if apart == 0 {
		return 0
	}
	return together / apart
}
