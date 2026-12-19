//go:build soak

package soak_test

import (
	"strings"
	"testing"
	"time"
)

const admittedAtOnce = 100

// The platform carries the reference fleet for SOAK_DURATION: every event the
// gateway acknowledged is stored once, no process grows at steady state or
// starts again, nothing is quarantined, the objectives hold, and every reader's
// lag settles after each burst and outage within the bound declared for it.
func TestThePlatformCarriesTheReferenceFleetWithoutLossGrowthOrLastingLag(t *testing.T) {
	s := need(t)
	record := openRecord(t, s, reference)
	p, f, samples := startRun(t, s, reference, record.directory)
	f.run(t, p, f.ends)

	delivered, drained := finishRun(f, p)
	samples.finish(t)
	record.judged(delivered, drained)
	if !delivered.Held || !drained.Held {
		t.Fatalf("the soak cannot be judged: %s", strings.Join([]string{delivered.Detail, drained.Detail}, "; "))
	}

	grown, grew := judgeGrowth(samples, p, f)
	recoveries, recovered := judgeRecovery(samples, f)
	verdicts := []verdict{judgeStarts(p), judgeQuarantine(t, s), judgeState(samples), grew, recovered}
	verdicts = append(verdicts, judgeObjectives(samples, s, f)...)
	verdicts = append(verdicts, judgeStores(t, s, f)...)
	record.judged(verdicts...)
	_, last := samples.last()
	record.update(func(r *result) {
		r.Growth, r.Recoveries, r.Completed = grown, recoveries, true
		r.Drained, r.Fleet = map[string]map[string]float64{}, map[string]float64{}
		for name, value := range last {
			process, series, _ := strings.Cut(name, "/")
			switch {
			case process == "fleet":
				r.Fleet[series] = value
			case series == "goroutines" || series == "fds" || series == "resident" || series == "heap":
				if r.Drained[process] == nil {
					r.Drained[process] = map[string]float64{}
				}
				r.Drained[process][series] = value
			}
		}
	})
	for _, found := range verdicts {
		switch {
		case found.Unjudged:
			t.Logf("%s: %s", found.Name, found.Detail)
		case found.Held:
			t.Logf("held: %s: %s", found.Name, found.Detail)
		default:
			t.Errorf("%s: %s", found.Name, found.Detail)
		}
	}
}

func startRun(t *testing.T, s *soak, w workload, directory string) (*platform, *fleet, *sampler) {
	t.Helper()
	ids := w.ids()
	for first := 0; first < len(ids); first += admittedAtOnce {
		s.Admit(t, ids[first:min(first+admittedAtOnce, len(ids))])
	}
	p := launchPlatform(t, s)
	f := newFleet(t, s, p.address, w)
	p.advise(t, s, f.packages)
	f.start(t, time.Now())
	samples := startSampler(t, directory, s, p, f)
	t.Logf("%d agents send to the platform from %s to %s", len(ids), f.started.UTC().Format(time.DateTime), f.ends.UTC().Format(time.DateTime))
	return p, f, samples
}

func finishRun(f *fleet, p *platform) (verdict, verdict) {
	delivered := verdict{Name: "the fleet delivered everything it sent", Held: true, Detail: "within " + drainBound.String() + " of its end"}
	if err := f.delivered(drainBound); err != nil {
		delivered = verdict{Name: delivered.Name, Detail: err.Error()}
	}
	f.closeIdle()
	drained := verdict{Name: "every reader committed the end of what it consumes", Held: true, Detail: "within " + drainBound.String()}
	if behind := p.drained(drainBound); behind != "" {
		drained = verdict{Name: drained.Name, Detail: behind}
	}
	return delivered, drained
}
