//go:build soak

package soak_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"

	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
)

const (
	warmup         = time.Hour
	window         = 15 * time.Minute
	leastWindows   = 4
	settledLag     = 30 * time.Second
	settledHold    = time.Minute
	burstRecovery  = 3 * time.Minute
	outageRecovery = 10 * time.Minute
	examples       = 10
)

type verdict struct {
	Name     string `json:"name"`
	Held     bool   `json:"held"`
	Unjudged bool   `json:"unjudged,omitempty"`
	Detail   string `json:"detail"`
}

type growth struct {
	Process string  `json:"process"`
	Series  string  `json:"series"`
	Windows int     `json:"windows"`
	Floor   float64 `json:"median_floor"`
	Growth  float64 `json:"growth"`
	Bound   float64 `json:"bound"`
	Judged  bool    `json:"judged"`
}

type recovery struct {
	disturbance
	Current float64            `json:"fleet_current_after_seconds"`
	Settled float64            `json:"settled_after_seconds"`
	Bound   float64            `json:"bound_seconds"`
	PeakLag map[string]float64 `json:"peak_lag_seconds"`
}

// Growth is judged on the floor of each quarter hour, the least a series fell
// to in it, so a heap's sawtooth and a burst's peak do not read as growth. A
// quarter hour an outage or its catching up falls in is left out, and the
// first hour, while caches fill. Theil-Sen's slope is the median of every
// pair's, so one odd quarter hour does not move it.
var growthBounds = []struct {
	series string
	share  float64
	least  float64
}{
	{"resident", 0.10, 32 << 20},
	{"heap", 0.10, 16 << 20},
	{"goroutines", 0.10, 25},
	{"fds", 0.10, 25},
}

func judgeGrowth(m *sampler, p *platform, f *fleet) ([]growth, verdict) {
	outages := f.disturbances()
	var measured []growth
	var grew []string
	judged := 0
	for _, process := range p.processes {
		for _, bound := range growthBounds {
			floors := windowFloors(m.column(process.Name+"/"+bound.series), f.started, f.ends, outages)
			found := growth{Process: process.Name, Series: bound.series, Windows: len(floors)}
			if len(floors) >= leastWindows {
				found.Judged = true
				judged++
				values := make([]float64, 0, len(floors))
				for _, floor := range floors {
					values = append(values, floor.value)
				}
				found.Floor = median(values)
				found.Growth = theilSen(floors) * floors[len(floors)-1].at.Sub(floors[0].at).Hours()
				found.Bound = max(bound.share*found.Floor, bound.least)
				if found.Growth > found.Bound {
					grew = append(grew, fmt.Sprintf("%s %s grew %.0f over %d quarter hours, past its bound of %.0f on a floor of %.0f",
						process.Name, bound.series, found.Growth, len(floors), found.Bound, found.Floor))
				}
			}
			measured = append(measured, found)
		}
	}
	name := "no process grew at steady state"
	switch {
	case judged == 0:
		return measured, verdict{Name: name, Unjudged: true, Detail: fmt.Sprintf("not judged: a run of %s leaves fewer than %d quarter hours past its first hour", f.duration, leastWindows)}
	case len(grew) > 0:
		return measured, verdict{Name: name, Detail: strings.Join(grew, "; ")}
	}
	return measured, verdict{Name: name, Held: true, Detail: fmt.Sprintf("%d series judged over the quarter hours past the first hour", judged)}
}

func windowFloors(points []point, started, ends time.Time, disturbed []disturbance) []point {
	var floors []point
	for begins := started.Add(warmup); !begins.Add(window).After(ends); begins = begins.Add(window) {
		closes := begins.Add(window)
		quiet := true
		for _, d := range disturbed {
			if d.Kind == "outage" && d.Began.Before(closes) && d.Ended.Add(outageRecovery).After(begins) {
				quiet = false
			}
		}
		floor, taken := math.Inf(1), 0
		for _, sampled := range points {
			if !sampled.at.Before(begins) && sampled.at.Before(closes) {
				floor = min(floor, sampled.value)
				taken++
			}
		}
		if quiet && taken >= int(window/sampleEvery)/2 {
			floors = append(floors, point{at: begins.Add(window / 2), value: floor})
		}
	}
	return floors
}

func theilSen(points []point) float64 {
	var slopes []float64
	for i := range points {
		for j := i + 1; j < len(points); j++ {
			slopes = append(slopes, (points[j].value-points[i].value)/points[j].at.Sub(points[i].at).Hours())
		}
	}
	return median(slopes)
}

func median(values []float64) float64 {
	sorted := slices.Sorted(slices.Values(values))
	if len(sorted) == 0 {
		return 0
	}
	middle := len(sorted) / 2
	if len(sorted)%2 == 0 {
		return (sorted[middle-1] + sorted[middle]) / 2
	}
	return sorted[middle]
}

func judgeRecovery(m *sampler, f *fleet) ([]recovery, verdict) {
	lags := m.named("", "/lag_seconds/")
	backlog := m.column("fleet/backlog/events")
	worst := m.worst(lags)
	last, _ := m.last()
	disturbances := f.disturbances()
	var recoveries []recovery
	var late []string
	for n, d := range disturbances {
		until := last
		if n+1 < len(disturbances) {
			until = disturbances[n+1].Began
		}
		bound := burstRecovery
		if d.Kind == "outage" {
			bound = outageRecovery
		}
		found := recovery{disturbance: d, Current: -1, Settled: -1, Bound: bound.Seconds(), PeakLag: map[string]float64{}}
		for _, name := range lags {
			for _, sampled := range m.column(name) {
				if !sampled.at.Before(d.Began) && sampled.at.Before(until) {
					found.PeakLag[name] = max(found.PeakLag[name], sampled.value)
				}
			}
		}
		// A disturbance that begins inside another's bound does not cut that
		// one's recovery short: it is sought until a disturbance begins after
		// the bound has run out, so a late recovery reads as its real time.
		horizon := last
		for _, later := range disturbances[n+1:] {
			if !later.Began.Before(d.Ended.Add(bound)) {
				horizon = later.Began
				break
			}
		}
		current := firstAfter(backlog, d.Ended, horizon, func(value float64) bool { return value <= float64(f.Agents) })
		if !current.IsZero() {
			found.Current = current.Sub(d.Ended).Seconds()
			if settled := settledFrom(worst, current, horizon); !settled.IsZero() {
				found.Settled = settled.Sub(d.Ended).Seconds()
			}
		}
		if found.Settled < 0 || found.Settled > found.Bound {
			late = append(late, fmt.Sprintf("the %s of %s settled after %.0fs (fleet current after %.0fs), bound %.0fs",
				d.Kind, d.Began.UTC().Format(time.TimeOnly), found.Settled, found.Current, found.Bound))
		}
		recoveries = append(recoveries, found)
	}
	name := "every reader's lag recovered after each burst and outage"
	if len(late) > 0 {
		return recoveries, verdict{Name: name, Detail: strings.Join(late, "; ")}
	}
	return recoveries, verdict{Name: name, Held: true, Detail: fmt.Sprintf("%d disturbances, each settled under %s of lag within its bound", len(recoveries), settledLag)}
}

func TestARecoveryIsSoughtUntilItsBoundThoughTheNextDisturbanceBeginsInsideIt(t *testing.T) {
	started := time.Date(2026, 12, 20, 16, 12, 21, 0, time.UTC)
	outage := disturbance{Kind: "outage", Began: started.Add(23 * time.Minute), Ended: started.Add(28 * time.Minute)}
	cases := []struct {
		name    string
		current time.Duration
		held    bool
	}{
		{"current before the next burst begins", 390 * time.Second, true},
		{"current after the next burst began, inside the bound", 480 * time.Second, true},
		{"current past the bound", 645 * time.Second, false},
	}
	for _, c := range cases {
		f := &fleet{
			workload: workload{Agents: 1_000, BurstAt: 5 * time.Minute, BurstEvery: 15 * time.Minute, BurstFor: time.Minute},
			started:  started,
			ends:     started.Add(40 * time.Minute),
			outages:  []disturbance{outage},
		}
		m := &sampler{index: map[string]int{}, encode: json.NewEncoder(io.Discard)}
		for at := started; !at.After(f.ends); at = at.Add(sampleEvery) {
			backlog := 5.0
			if !at.Before(outage.Began) && at.Before(outage.Ended.Add(c.current)) {
				backlog = 3_000
			}
			m.record(at, map[string]float64{"fleet/backlog/events": backlog, "event-writer/lag_seconds/security.events.raw": 0.4})
		}
		recoveries, judged := judgeRecovery(m, f)
		found := slices.IndexFunc(recoveries, func(r recovery) bool { return r.Kind == "outage" })
		if found < 0 {
			t.Fatalf("%s: no recovery judged for the outage in %+v", c.name, recoveries)
		}
		want := c.current.Seconds()
		if got := recoveries[found]; got.Current != want || got.Settled != want || judged.Held != c.held {
			t.Errorf("%s: the outage was current after %vs and settled after %vs, held %v (%s); want %vs and held %v",
				c.name, got.Current, got.Settled, judged.Held, judged.Detail, want, c.held)
		}
	}
}

func firstAfter(points []point, from, until time.Time, holds func(float64) bool) time.Time {
	for _, sampled := range points {
		if !sampled.at.Before(from) && sampled.at.Before(until) && holds(sampled.value) {
			return sampled.at
		}
	}
	return time.Time{}
}

func settledFrom(worst []point, from, until time.Time) time.Time {
	var since time.Time
	for _, sampled := range worst {
		if sampled.at.Before(from) {
			continue
		}
		if sampled.value > settledLag.Seconds() {
			since = time.Time{}
			continue
		}
		if since.IsZero() {
			since = sampled.at
		}
		if sampled.at.Sub(since) >= settledHold || !sampled.at.Before(until) {
			return since
		}
	}
	return time.Time{}
}

func judgeObjectives(m *sampler, s *soak, f *fleet) []verdict {
	share := func(within, total string) (float64, float64) {
		gained := func(name string) float64 {
			points := m.column(name)
			var first, last float64
			taken := false
			for _, sampled := range points {
				if sampled.at.Before(f.started) {
					continue
				}
				if !taken {
					first, taken = sampled.value, true
				}
				last = sampled.value
			}
			return last - first
		}
		return gained(within), gained(total)
	}
	objectives := []struct {
		name, within, total string
		least               float64
	}{
		{"99.9% of event batches acknowledged within 1 s", "ingest-gateway/publish/1", "ingest-gateway/publish/+Inf", 0.999},
		{"99% of events decided within 30 s", "analysis-engine/delay/" + s.Topics.Events.Name + "/30", "analysis-engine/delay/" + s.Topics.Events.Name + "/+Inf", 0.99},
		{"99% of detections raised within 30 s", "alert-writer/delay/" + s.Topics.Detections.Name + "/30", "alert-writer/delay/" + s.Topics.Detections.Name + "/+Inf", 0.99},
	}
	var verdicts []verdict
	for _, objective := range objectives {
		within, total := share(objective.within, objective.total)
		found := verdict{Name: objective.name, Detail: fmt.Sprintf("%.0f of %.0f", within, total)}
		if total > 0 {
			found.Held = within/total >= objective.least
			found.Detail = fmt.Sprintf("%.4f%%: %s", 100*within/total, found.Detail)
		}
		verdicts = append(verdicts, found)
	}
	return verdicts
}

func judgeState(m *sampler) verdict {
	engine := string(broker.AnalysisEngine)
	counted := func(series string) float64 {
		total, previous := 0.0, 0.0
		for _, sampled := range m.column(engine + "/" + series) {
			if sampled.value < previous {
				total += previous
			}
			previous = sampled.value
		}
		return total + previous
	}
	refused := 0.0
	for _, outcome := range []string{"at_capacity", "tenant_at_capacity", "rule_at_capacity"} {
		refused += counted("observations/" + outcome)
	}
	peak := func(series string) float64 {
		highest := 0.0
		for _, sampled := range m.column(engine + "/" + series) {
			highest = max(highest, sampled.value)
		}
		return highest
	}
	detail := fmt.Sprintf("at most %.0f keys held, %.0f by one rule, of ceilings %d and %d; %.0f observations came too late for their window",
		peak("state_keys"), peak("state_rule_keys"), stateKeysPerTenant, stateKeysPerRule, counted("observations/too_late"))
	name := "the detection state refused no key"
	if refused > 0 {
		return verdict{Name: name, Detail: fmt.Sprintf("%.0f observations refused; %s", refused, detail)}
	}
	return verdict{Name: name, Held: true, Detail: detail}
}

func judgeStarts(p *platform) verdict {
	var restarted []string
	for _, process := range p.processes {
		if starts, exits := process.Runs(); starts != 1+p.stopped[process] {
			restarted = append(restarted, fmt.Sprintf("%s started %d times and stopped %d times by the suite, exits %q", process.Name, starts, p.stopped[process], exits))
		}
	}
	name := "every process started once"
	if len(restarted) > 0 {
		return verdict{Name: name, Detail: strings.Join(restarted, "; ")}
	}
	detail := fmt.Sprintf("%d processes", len(p.processes))
	if len(p.stopped) > 0 {
		detail += fmt.Sprintf(", %d of them started again only after the suite stopped them", len(p.stopped))
	}
	return verdict{Name: name, Held: true, Detail: detail}
}

func judgeQuarantine(t *testing.T, s *soak) verdict {
	t.Helper()
	topology := s.Topics
	quarantines := []broker.Topic{
		topology.Quarantine, topology.DetectionsQuarantine, topology.InventoryQuarantine, topology.StatusQuarantine,
		topology.AssessmentsQuarantine, topology.FindingsQuarantine, topology.AgentFindingsQuarantine, topology.AdvisoriesQuarantine,
	}
	names := make([]string, 0, len(quarantines))
	for _, topic := range quarantines {
		names = append(names, topic.Name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ends, err := kadm.NewClient(s.Client(t)).ListEndOffsets(ctx, names...)
	name := "nothing was quarantined"
	if err != nil {
		return verdict{Name: name, Detail: err.Error()}
	}
	held := map[string]int64{}
	ends.Each(func(end kadm.ListedOffset) { held[end.Topic] += end.Offset })
	var quarantined []string
	for _, topic := range slices.Sorted(maps.Keys(held)) {
		if held[topic] > 0 {
			quarantined = append(quarantined, fmt.Sprintf("%s holds %d", topic, held[topic]))
		}
	}
	if len(quarantined) > 0 {
		return verdict{Name: name, Detail: strings.Join(quarantined, "; ")}
	}
	return verdict{Name: name, Held: true, Detail: fmt.Sprintf("%d quarantine topics are empty", len(names))}
}

func listed(problems map[string][]string) string {
	var said []string
	for _, kind := range slices.Sorted(maps.Keys(problems)) {
		found := problems[kind]
		slices.Sort(found)
		said = append(said, fmt.Sprintf("%d agents %s, among them %v", len(found), kind, found[:min(examples, len(found))]))
	}
	return strings.Join(said, "; ")
}
