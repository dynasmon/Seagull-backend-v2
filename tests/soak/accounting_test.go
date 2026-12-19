//go:build soak

package soak_test

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// What the stores hold of what the gateway acknowledged to the fleet, counted
// by agent: a day of events is too many identities to hold one by one, so each
// agent's events are numbered and the store must hold exactly 1 to the last
// acknowledged, each once its duplicates are absorbed. A table that keeps an
// agent's latest must hold the latest acknowledged.
func judgeStores(t *testing.T, s *soak, f *fleet) []verdict {
	t.Helper()
	inspect := s.Inspector(t)
	return []verdict{
		judgeEvents(t, inspect, f),
		judgeLatest(t, inspect, f, "every agent's last acknowledged status report is its status",
			"SELECT agent_id, toString(sequence) FROM agent_status FINAL WHERE tenant_id = ?",
			func(m *member) []string {
				return []string{fmt.Sprint(m.streams[status].source.(*reportSource).acknowledged)}
			}),
		judgeLatest(t, inspect, f, "every agent's last acknowledged inventory of each kind is its inventory",
			"SELECT agent_id, record_id FROM asset_inventory_scans FINAL WHERE tenant_id = ?",
			func(m *member) []string {
				return slices.Sorted(maps.Values(m.streams[inventories].source.(*scanSource).acknowledged))
			}),
		judgeLatest(t, inspect, f, "every acknowledged assessment is held once",
			"SELECT agent_id, toString(count()) FROM agent_assessments FINAL WHERE tenant_id = ? GROUP BY agent_id",
			func(m *member) []string {
				return []string{fmt.Sprint(m.streams[assessments].source.(*assessmentSource).acknowledged)}
			}),
	}
}

func judgeEvents(t *testing.T, inspect driver.Conn, f *fleet) verdict {
	t.Helper()
	name := "every acknowledged event is stored once"
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	rows, err := inspect.Query(ctx,
		"SELECT agent_id, count(), uniqExact(sequence), max(sequence) FROM security_events FINAL WHERE tenant_id = ? GROUP BY agent_id", suite)
	if err != nil {
		return verdict{Name: name, Detail: fmt.Sprintf("count the stored events: %v", err)}
	}
	defer func() { _ = rows.Close() }()
	type holding struct{ events, sequences, last uint64 }
	stored := map[string]holding{}
	for rows.Next() {
		var agent string
		var held holding
		if err := rows.Scan(&agent, &held.events, &held.sequences, &held.last); err != nil {
			return verdict{Name: name, Detail: fmt.Sprintf("count the stored events: %v", err)}
		}
		stored[agent] = held
	}
	if err := rows.Err(); err != nil {
		return verdict{Name: name, Detail: fmt.Sprintf("count the stored events: %v", err)}
	}
	var written uint64
	if err := inspect.QueryRow(ctx, "SELECT count() FROM security_events WHERE tenant_id = ?", suite).Scan(&written); err != nil {
		return verdict{Name: name, Detail: fmt.Sprintf("count the rows held: %v", err)}
	}

	problems := map[string][]string{}
	var acknowledged, kept uint64
	for _, m := range f.members {
		through := m.streams[events].source.(*eventSource).acknowledged
		held := stored[m.id]
		acknowledged += through
		kept += held.events
		switch {
		case held.events < through:
			problems["hold fewer events than were acknowledged"] = append(problems["hold fewer events than were acknowledged"], fmt.Sprintf("%s (%d of %d)", m.id, held.events, through))
		case held.last > through:
			problems["hold events past the last acknowledged"] = append(problems["hold events past the last acknowledged"], fmt.Sprintf("%s (%d past %d)", m.id, held.last, through))
		case held.sequences != held.events || held.events != through:
			problems["hold an event more than once"] = append(problems["hold an event more than once"], fmt.Sprintf("%s (%d events of %d numbers)", m.id, held.events, held.sequences))
		}
	}
	detail := fmt.Sprintf("%d events acknowledged and %d stored once; the table holds %d rows until merges absorb the duplicates", acknowledged, kept, written)
	if len(problems) > 0 {
		return verdict{Name: name, Detail: detail + "; " + listed(problems)}
	}
	return verdict{Name: name, Held: acknowledged > 0, Detail: detail}
}

func judgeLatest(t *testing.T, inspect driver.Conn, f *fleet, name, query string, wanted func(*member) []string) verdict {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	rows, err := inspect.Query(ctx, query, suite)
	if err != nil {
		return verdict{Name: name, Detail: err.Error()}
	}
	defer func() { _ = rows.Close() }()
	held := map[string][]string{}
	for rows.Next() {
		var agent, value string
		if err := rows.Scan(&agent, &value); err != nil {
			return verdict{Name: name, Detail: err.Error()}
		}
		held[agent] = append(held[agent], value)
	}
	if err := rows.Err(); err != nil {
		return verdict{Name: name, Detail: err.Error()}
	}
	problems := map[string][]string{}
	for _, m := range f.members {
		want, have := wanted(m), slices.Sorted(slices.Values(held[m.id]))
		if !slices.Equal(want, have) {
			problems["hold other than they were acknowledged"] = append(problems["hold other than they were acknowledged"],
				fmt.Sprintf("%s (%s, acknowledged %s)", m.id, strings.Join(have, ","), strings.Join(want, ",")))
		}
	}
	if len(problems) > 0 {
		return verdict{Name: name, Detail: listed(problems)}
	}
	return verdict{Name: name, Held: true, Detail: fmt.Sprintf("%d agents", len(f.members))}
}
