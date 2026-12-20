//go:build soak

package soak_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type direction string

const (
	higherIsWorse direction = "higher"
	lowerIsWorse  direction = "lower"
)

// What a comparison judges, and how much worse the compared commit may be than
// its reference before delivery fails (BE-042): a metric is worse only when
// both legs of the compared commit are worse than both legs of the reference,
// and their mean is past the reference's by the share, or by the least where a
// metric has one, so an idle process's ratios and a handful of goroutines do
// not judge. The shares are measured first on the reference against itself.
var thresholds = []struct {
	metric string
	worse  direction
	share  float64
	least  float64
	read   func(legResult) map[string]float64
}{
	{"cpu_seconds_per_event", higherIsWorse, 0.10, 1e-6, func(l legResult) map[string]float64 {
		return byProcess(l.Costs, func(c cost) float64 { return c.CPU })
	}},
	{"allocated_bytes_per_event", higherIsWorse, 0.10, 512, func(l legResult) map[string]float64 {
		return byProcess(l.Costs, func(c cost) float64 { return c.Allocated })
	}},
	{"acknowledged_p99_seconds", higherIsWorse, 0.10, 0.002, func(l legResult) map[string]float64 {
		return map[string]float64{"fleet": l.Measured.P99}
	}},
	{"drained_records_per_second", lowerIsWorse, 0.21, 0, func(l legResult) map[string]float64 {
		rates := map[string]float64{}
		for group, found := range l.Drains {
			if found.Judged {
				rates[group] = found.Rate
			}
		}
		return rates
	}},
	{"goroutines", higherIsWorse, 0.10, 25, func(l legResult) map[string]float64 { return drainedOf(l, "goroutines") }},
	{"fds", higherIsWorse, 0.10, 25, func(l legResult) map[string]float64 { return drainedOf(l, "fds") }},
}

type judged struct {
	Metric    string     `json:"metric"`
	Subject   string     `json:"subject"`
	Worse     direction  `json:"worse_when"`
	Reference [2]float64 `json:"reference"`
	Compared  [2]float64 `json:"compared"`
	Change    float64    `json:"change"`
	Spread    float64    `json:"spread"`
	Bound     float64    `json:"bound"`
	Worsened  bool       `json:"worsened"`
}

type comparison struct {
	Reference string   `json:"reference"`
	Compared  string   `json:"compared"`
	Machine   machine  `json:"machine"`
	Judged    []judged `json:"judged"`
	Unjudged  []string `json:"unjudged"`
	Worsened  int      `json:"worsened"`
}

func TestTheComparedCommitIsNoWorseThanItsReferenceOnBothLegs(t *testing.T) {
	directory := os.Getenv("SEAGULL_SOAK_COMPARISON")
	if directory == "" {
		t.Skip("make test-soak-compare runs the legs this judges")
	}
	commits := map[byte]string{'A': os.Getenv("SEAGULL_SOAK_REFERENCE"), 'B': os.Getenv("SEAGULL_SOAK_COMPARED")}
	loaded := map[string]legResult{}
	for _, leg := range legs {
		encoded, err := os.ReadFile(filepath.Join(directory, leg+".json"))
		if err != nil {
			t.Fatalf("read leg %s: %v", leg, err)
		}
		var found legResult
		if err := json.Unmarshal(encoded, &found); err != nil {
			t.Fatalf("decode leg %s: %v", leg, err)
		}
		switch {
		case !found.Completed:
			t.Fatalf("leg %s did not complete, so nothing is compared", leg)
		case found.Commit != commits[leg[0]]:
			t.Fatalf("leg %s ran %s, not %s", leg, found.Commit, commits[leg[0]])
		case found.Machine != loaded[legs[0]].Machine && leg != legs[0]:
			t.Fatalf("leg %s ran on %+v and leg %s on %+v: a comparison is made on one machine", leg, found.Machine, legs[0], loaded[legs[0]].Machine)
		}
		loaded[leg] = found
	}

	result := compare(loaded)
	result.Reference, result.Compared, result.Machine = commits['A'], commits['B'], loaded[legs[0]].Machine
	encoded, err := json.MarshalIndent(result, "", "  ")
	if err == nil {
		err = os.WriteFile(filepath.Join(directory, "comparison.json"), append(encoded, '\n'), 0o600)
	}
	if err != nil {
		t.Fatalf("write the comparison: %v", err)
	}
	for _, found := range result.Judged {
		line := fmt.Sprintf("%s of %s: reference %.4g %.4g, compared %.4g %.4g, change %+.1f%%, spread %.1f%%, bound %.4g",
			found.Metric, found.Subject, found.Reference[0], found.Reference[1], found.Compared[0], found.Compared[1], 100*found.Change, 100*found.Spread, found.Bound)
		if found.Worsened {
			t.Errorf("worse: %s", line)
			continue
		}
		t.Log(line)
	}
	if len(result.Unjudged) > 0 {
		t.Logf("not judged: %s", strings.Join(result.Unjudged, "; "))
	}
}

func TestAComparisonCallsAMetricWorseOnlyWhenBothComparedLegsArePastItsBound(t *testing.T) {
	declared := func(metric string) (float64, float64) {
		for _, threshold := range thresholds {
			if threshold.metric == metric {
				return threshold.share, threshold.least
			}
		}
		t.Fatalf("no threshold is declared for %s", metric)
		return 0, 0
	}
	legsOf := func(cpu [4]float64) map[string]legResult {
		loaded := map[string]legResult{}
		for n, leg := range legs {
			loaded[leg] = legResult{Costs: map[string]cost{"event-writer": {CPU: cpu[n]}}}
		}
		return loaded
	}
	verdictOf := func(loaded map[string]legResult, metric string) judged {
		for _, found := range compare(loaded).Judged {
			if found.Metric == metric {
				return found
			}
		}
		t.Fatalf("%s was not judged", metric)
		return judged{}
	}
	share, least := declared("cpu_seconds_per_event")
	base, tiny, past, inside := 2*least/share, least/4, 1+2*share, 1+share/2
	cases := []struct {
		name  string
		cpu   [4]float64
		worse bool
	}{
		{"both compared legs past the share", [4]float64{base, base * past, base * 1.02, base * past * 1.02}, true},
		{"the same commit", [4]float64{base, base * 1.01, base * 1.02, base * 1.005}, false},
		{"one compared leg under a reference leg", [4]float64{base, base * past * 1.5, base * 1.05, base * 1.04}, false},
		{"both worse but inside the share", [4]float64{base, base * inside, base * 1.01, base * inside * 1.01}, false},
		{"past the share but inside the least", [4]float64{tiny, tiny * past, tiny * 1.02, tiny * past * 1.02}, false},
		{"better", [4]float64{base * past, base, base * past * 1.01, base * 1.01}, false},
	}
	for _, c := range cases {
		if got := verdictOf(legsOf(c.cpu), "cpu_seconds_per_event").Worsened; got != c.worse {
			t.Errorf("%s (A1 B1 A2 B2 %v): worse %v, want %v", c.name, c.cpu, got, c.worse)
		}
	}

	rates := func(a, b float64) map[string]legResult {
		loaded := map[string]legResult{}
		for _, leg := range legs {
			rate := a
			if leg[0] == 'B' {
				rate = b
			}
			loaded[leg] = legResult{Drains: map[string]drain{"event-writer": {Rate: rate, Judged: true}}}
		}
		return loaded
	}
	share, _ = declared("drained_records_per_second")
	for _, c := range []struct {
		a, b  float64
		worse bool
	}{{30_000, 30_000 * (1 - share) * 0.9, true}, {30_000, 30_000 * (1 - share/2), false}, {30_000, 36_000, false}} {
		if got := verdictOf(rates(c.a, c.b), "drained_records_per_second"); got.Worsened != c.worse {
			t.Errorf("a drain of %.0f records/s against %.0f: %+v, want worse %v", c.b, c.a, got, c.worse)
		}
	}
}

func compare(loaded map[string]legResult) comparison {
	var result comparison
	for _, threshold := range thresholds {
		values := map[string]map[string]float64{}
		subjects := map[string]bool{}
		for _, leg := range legs {
			values[leg] = threshold.read(loaded[leg])
			for subject := range values[leg] {
				subjects[subject] = true
			}
		}
		for _, subject := range slices.Sorted(maps.Keys(subjects)) {
			var reference, compared [2]float64
			missing := false
			for n, leg := range legs {
				value, held := values[leg][subject]
				missing = missing || !held
				if leg[0] == 'A' {
					reference[n/2] = value
				} else {
					compared[n/2] = value
				}
			}
			if missing {
				result.Unjudged = append(result.Unjudged, threshold.metric+" of "+subject+" is not in every leg")
				continue
			}
			found := judge(threshold.metric, subject, threshold.worse, threshold.share, threshold.least, reference, compared)
			if found.Worsened {
				result.Worsened++
			}
			result.Judged = append(result.Judged, found)
		}
	}
	return result
}

func judge(metric, subject string, worse direction, share, least float64, reference, compared [2]float64) judged {
	referenceMean, comparedMean := (reference[0]+reference[1])/2, (compared[0]+compared[1])/2
	all := []float64{reference[0], reference[1], compared[0], compared[1]}
	found := judged{Metric: metric, Subject: subject, Worse: worse, Reference: reference, Compared: compared, Bound: max(share*referenceMean, least)}
	if referenceMean != 0 {
		found.Change = comparedMean/referenceMean - 1
	}
	if lowest := slices.Min(all); lowest > 0 {
		found.Spread = slices.Max(all)/lowest - 1
	}
	switch worse {
	case higherIsWorse:
		found.Worsened = min(compared[0], compared[1]) > max(reference[0], reference[1]) && comparedMean-referenceMean > found.Bound
	case lowerIsWorse:
		found.Worsened = max(compared[0], compared[1]) < min(reference[0], reference[1]) && referenceMean-comparedMean > found.Bound
	}
	return found
}

func byProcess(costs map[string]cost, of func(cost) float64) map[string]float64 {
	values := map[string]float64{}
	for process, spent := range costs {
		values[process] = of(spent)
	}
	return values
}

func drainedOf(l legResult, series string) map[string]float64 {
	values := map[string]float64{}
	for process, held := range l.Drained {
		if value, found := held[series]; found {
			values[process] = value
		}
	}
	return values
}
