//go:build chaos

package chaos_test

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"
)

const (
	markedRule     = "chaos.marked_failure"
	batchRule      = "chaos.batch_of_failures"
	reportedAtMost = 5
)

type decision struct {
	rule  string
	event string
}

func (d decision) String() string { return d.rule + " of " + d.event }

func (p *detectionPath) expected() map[decision]string {
	expected := map[decision]string{}
	for _, batch := range p.fleet.keptBatches() {
		expected[decision{rule: markedRule, event: batch.marked}] = batch.agent
		expected[decision{rule: batchRule, event: batch.last}] = batch.agent
	}
	return expected
}

func (p *detectionPath) audit(t *testing.T) {
	t.Helper()
	p.fleet.finish(t, 3*time.Minute)
	p.caughtUp(t, engineGroup, p.own.Events.Name, 3*time.Minute)
	p.caughtUp(t, detectionWriter, p.own.Detections.Name, 3*time.Minute)
	p.caughtUp(t, alertWriter, p.own.Detections.Name, 3*time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := p.decided.awaitEnd(ctx, p.admin); err != nil {
		t.Fatal(err)
	}
	for _, engine := range p.engines {
		if engine.book.sequence("detection_state_at_capacity") {
			t.Errorf("%s logged detection_state_at_capacity: the fleet outgrew the state an engine holds, and a decision missing for that says nothing of the fault", engine.name)
		}
	}

	expected := p.expected()
	named := p.decidedOnce(t, expected)
	p.storedOnce(t, named)
	p.raisedOnce(t, named)
}

func (p *detectionPath) decidedOnce(t *testing.T, expected map[decision]string) map[string]decision {
	t.Helper()
	names := map[decision]map[string]bool{}
	var unreadable []position
	copies := 0
	for _, entry := range p.decided.records() {
		if !entry.readable {
			unreadable = append(unreadable, position{partition: entry.partition, offset: entry.offset})
			continue
		}
		if len(entry.sources) != 1 {
			t.Errorf("detection %s of %s names the events %v, want the one that decided it", entry.id, entry.rule, entry.sources)
			continue
		}
		decided := decision{rule: entry.rule, event: entry.sources[0]}
		if names[decided] == nil {
			names[decided] = map[string]bool{}
		}
		if names[decided][entry.id] {
			copies++
		}
		names[decided][entry.id] = true
	}
	if placed := p.poisoned[p.own.Detections.Name]; !slices.Equal(ordered(unreadable), ordered(placed)) {
		t.Errorf("%s holds records nothing can read at %v, and the scenario put them at %v", p.own.Detections.Name, unreadable, placed)
	}

	named := map[string]decision{}
	var missing, unexpected, renamed []string
	for decided := range expected {
		if len(names[decided]) == 0 {
			missing = append(missing, decided.String())
		}
	}
	for decided, ids := range names {
		if _, wanted := expected[decided]; !wanted {
			unexpected = append(unexpected, decided.String())
		}
		if len(ids) > 1 {
			renamed = append(renamed, fmt.Sprintf("%s as %v", decided, slices.Sorted(maps.Keys(ids))))
		}
		for id := range ids {
			named[id] = decided
		}
	}
	report(t, "decisions of acknowledged events no detection was published for", missing)
	report(t, "detections published for nothing the fleet had acknowledged", unexpected)
	report(t, "decisions published under more than one name", renamed)
	t.Logf("%d detections of %d acknowledged batches; %d published again under the same name", len(named), len(p.fleet.keptBatches()), copies)
	return named
}

func (p *detectionPath) storedOnce(t *testing.T, named map[string]decision) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	rows, err := p.inspector(t).Query(ctx,
		"SELECT detection_id, count() FROM security_detections FINAL WHERE tenant_id = ? AND startsWith(agent_id, ?) GROUP BY detection_id",
		tenant, p.prefix)
	if err != nil {
		t.Fatalf("read the stored detections: %v", err)
	}
	defer func() { _ = rows.Close() }()
	stored := map[string]uint64{}
	for rows.Next() {
		var id string
		var count uint64
		if err := rows.Scan(&id, &count); err != nil {
			t.Fatalf("read a stored detection: %v", err)
		}
		stored[id] = count
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read the stored detections: %v", err)
	}
	p.once(t, "stored", named, stored)
}

func (p *detectionPath) raisedOnce(t *testing.T, named map[string]decision) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	store := p.alertInspector(t)
	rows, err := store.Query(ctx,
		"SELECT o.detection_id, count(*) FROM alert_occurrences o JOIN alerts a ON a.alert_id = o.alert_id WHERE starts_with(a.agent_id, $1) GROUP BY o.detection_id",
		p.prefix)
	if err != nil {
		t.Fatalf("read the alert occurrences: %v", err)
	}
	raised := map[string]uint64{}
	for rows.Next() {
		var id string
		var count int64
		if err := rows.Scan(&id, &count); err != nil {
			t.Fatalf("read an alert occurrence: %v", err)
		}
		raised[id] = uint64(count)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read the alert occurrences: %v", err)
	}
	p.once(t, "raised", named, raised)

	batches := map[string]int64{}
	for _, batch := range p.fleet.keptBatches() {
		batches[batch.agent]++
	}
	alerts, err := store.Query(ctx,
		"SELECT rule_id, agent_id, count(*), sum(occurrences)::bigint FROM alerts WHERE starts_with(agent_id, $1) GROUP BY rule_id, agent_id",
		p.prefix)
	if err != nil {
		t.Fatalf("read the alerts: %v", err)
	}
	type raisedFor struct{ rule, agent string }
	type folding struct{ alerts, occurrences int64 }
	folded := map[raisedFor]folding{}
	for alerts.Next() {
		var key raisedFor
		var found folding
		if err := alerts.Scan(&key.rule, &key.agent, &found.alerts, &found.occurrences); err != nil {
			t.Fatalf("read an alert: %v", err)
		}
		folded[key] = found
	}
	if err := alerts.Err(); err != nil {
		t.Fatalf("read the alerts: %v", err)
	}
	for agent, sent := range batches {
		for _, rule := range []string{markedRule, batchRule} {
			if got := folded[raisedFor{rule: rule, agent: agent}]; got != (folding{alerts: 1, occurrences: sent}) {
				t.Errorf("%s has %d alerts of %s folding %d occurrences, want one folding each of its %d batches", agent, got.alerts, rule, got.occurrences, sent)
			}
		}
	}
	if len(folded) != 2*len(batches) {
		t.Errorf("alerts were raised for %d rule and agent pairs, want %d: %v", len(folded), 2*len(batches), folded)
	}
}

func (p *detectionPath) once(t *testing.T, done string, named map[string]decision, found map[string]uint64) {
	t.Helper()
	var missing, unexpected, twice []string
	for id, decided := range named {
		if found[id] == 0 {
			missing = append(missing, fmt.Sprintf("%s (%s)", id, decided))
		}
	}
	for id, count := range found {
		switch _, published := named[id]; {
		case !published:
			unexpected = append(unexpected, id)
		case count > 1:
			twice = append(twice, fmt.Sprintf("%s %d times", id, count))
		}
	}
	report(t, "published detections never "+done, missing)
	report(t, "detections "+done+" that were never published", unexpected)
	report(t, "detections "+done+" more than once", twice)
}

func report(t *testing.T, what string, found []string) {
	t.Helper()
	if len(found) == 0 {
		return
	}
	slices.Sort(found)
	t.Errorf("%d %s, among them %v", len(found), what, found[:min(len(found), reportedAtMost)])
}

func ordered(positions []position) []position {
	return slices.SortedFunc(slices.Values(positions), func(a, b position) int {
		return cmp.Or(cmp.Compare(a.partition, b.partition), cmp.Compare(a.offset, b.offset))
	})
}
