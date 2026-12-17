//go:build chaos

package chaos_test

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"

	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
	eventv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/event/v1"
)

const (
	writerGroup = "event-writer"
	examples    = 10
)

// What the platform kept of what the fleet sent, counted by identity: every
// event the gateway acknowledged is on the backbone and is one row of the store
// once its duplicates are absorbed, and nothing is held that was never sent.
func (i *installation) audit(t *testing.T, prefix string, f *fleet) {
	t.Helper()
	sent, acknowledged := f.ledger()
	if len(acknowledged) == 0 {
		t.Fatal("the fleet was never acknowledged, so there is nothing to account for")
	}
	onBackbone := i.held(t, prefix)
	stored, rows := i.stored(t, prefix)

	problems := map[string][]string{}
	for id := range acknowledged {
		if onBackbone[id] == 0 {
			problems["acknowledged and not on the backbone"] = append(problems["acknowledged and not on the backbone"], id)
		}
		switch stored[id] {
		case 0:
			problems["acknowledged and not stored"] = append(problems["acknowledged and not stored"], id)
		case 1:
		default:
			problems["stored more than once"] = append(problems["stored more than once"], fmt.Sprintf("%s (%d)", id, stored[id]))
		}
	}
	for id := range stored {
		if !sent[id] {
			problems["stored and never sent"] = append(problems["stored and never sent"], id)
		}
	}
	for id := range onBackbone {
		if !sent[id] {
			problems["on the backbone and never sent"] = append(problems["on the backbone and never sent"], id)
		}
	}

	records := 0
	for _, count := range onBackbone {
		records += count
	}
	t.Logf("%d events sent and %d acknowledged; the backbone holds %d records of %d events; the store holds %d rows of %d events",
		len(sent), len(acknowledged), records, len(onBackbone), rows, len(stored))
	for _, kind := range slices.Sorted(maps.Keys(problems)) {
		found := problems[kind]
		sort.Strings(found)
		t.Errorf("%d events %s, among them %v", len(found), kind, found[:min(examples, len(found))])
	}
}

func (i *installation) held(t *testing.T, prefix string) map[string]int {
	t.Helper()
	counted := map[string]int{}
	i.eachEvent(t, i.Topics.Events.Name, func(decoded *eventv1.Event) {
		if strings.HasPrefix(decoded.GetOrigin().GetAgentId(), prefix) {
			counted[decoded.GetEventId()]++
		}
	})
	return counted
}

func (i *installation) eachEvent(t *testing.T, topic string, each func(*eventv1.Event)) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ends, err := kadm.NewClient(i.Client(t)).ListEndOffsets(ctx, topic)
	if err != nil || ends.Error() != nil {
		t.Fatalf("list the end of %s: %v %v", topic, err, ends.Error())
	}
	remaining := map[int32]int64{}
	for partition, end := range ends[topic] {
		if end.Offset > 0 {
			remaining[partition] = end.Offset
		}
	}

	reader := i.Client(t, kgo.ConsumeTopics(topic), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	for len(remaining) > 0 {
		fetches := reader.PollFetches(ctx)
		if ctx.Err() != nil {
			t.Fatalf("read %s back: partitions %v were not read to their end", topic, remaining)
		}
		for _, failure := range fetches.Errors() {
			t.Fatalf("read %s back: partition %d: %v", topic, failure.Partition, failure.Err)
		}
		fetches.EachRecord(func(record *kgo.Record) {
			if end, open := remaining[record.Partition]; open && record.Offset >= end-1 {
				delete(remaining, record.Partition)
			}
			var decoded eventv1.Event
			if proto.Unmarshal(record.Value, &decoded) == nil {
				each(&decoded)
			}
		})
	}
}

func (i *installation) stored(t *testing.T, prefix string) (map[string]uint64, uint64) {
	t.Helper()
	inspect := i.Inspector(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	result, err := inspect.Query(ctx,
		"SELECT event_id, count() FROM security_events FINAL WHERE tenant_id = ? AND startsWith(agent_id, ?) GROUP BY event_id",
		tenant, prefix)
	if err != nil {
		t.Fatalf("count the stored events: %v", err)
	}
	defer func() { _ = result.Close() }()
	counted := map[string]uint64{}
	for result.Next() {
		var id string
		var count uint64
		if err := result.Scan(&id, &count); err != nil {
			t.Fatalf("count the stored events: %v", err)
		}
		counted[id] = count
	}
	if err := result.Err(); err != nil {
		t.Fatalf("count the stored events: %v", err)
	}

	var rows uint64
	if err := inspect.QueryRow(ctx,
		"SELECT count() FROM security_events WHERE tenant_id = ? AND startsWith(agent_id, ?)",
		tenant, prefix).Scan(&rows); err != nil {
		t.Fatalf("count the stored rows: %v", err)
	}
	return counted, rows
}

// The writer's group has committed the end of every partition, and the writer
// says so itself: its lag in records is zero.
func (i *installation) settle(t *testing.T, writer *harness.Process, within time.Duration) {
	t.Helper()
	i.caughtUp(t, writerGroup, i.Topics.Events.Name, within)
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	var lag float64
	var failure error
	said := harness.AwaitCondition(ctx, time.Second, func() bool {
		lag, failure = writer.Read("seagull_backbone_consumer_lag_records", map[string]string{"topic": i.Topics.Events.Name})
		return failure == nil && lag == 0
	})
	if !said {
		t.Fatalf("the event writer caught up and still reports a lag of %v records within %s: %v", lag, within, failure)
	}
}

func (i *installation) caughtUp(t *testing.T, group, topic string, within time.Duration) {
	t.Helper()
	admin := kadm.NewClient(i.Client(t))
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	behind := ""
	settled := harness.AwaitCondition(ctx, time.Second, func() bool {
		behind = i.behind(ctx, admin, group, topic)
		return behind == ""
	})
	if !settled {
		t.Fatalf("group %s had not committed the end of %s within %s: %s", group, topic, within, behind)
	}
}

func (i *installation) behind(ctx context.Context, admin *kadm.Client, group, topic string) string {
	asked, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ends, err := admin.ListEndOffsets(asked, topic)
	if err != nil {
		return err.Error()
	}
	committed, err := i.positions(asked, admin, group, topic)
	if err != nil {
		return err.Error()
	}
	var gaps []string
	for partition, end := range ends[topic] {
		if end.Err != nil {
			gaps = append(gaps, fmt.Sprintf("partition %d: %v", partition, end.Err))
			continue
		}
		if at := committed[partition]; at < end.Offset {
			gaps = append(gaps, fmt.Sprintf("partition %d committed to %d of %d", partition, at, end.Offset))
		}
	}
	sort.Strings(gaps)
	return strings.Join(gaps, ", ")
}

func (i *installation) committed(ctx context.Context, admin *kadm.Client) (map[int32]int64, error) {
	return i.positions(ctx, admin, writerGroup, i.Topics.Events.Name)
}

func (i *installation) positions(ctx context.Context, admin *kadm.Client, group, topic string) (map[int32]int64, error) {
	fetched, err := admin.FetchOffsets(ctx, group)
	if err != nil {
		return nil, err
	}
	positions := map[int32]int64{}
	for partition, held := range fetched[topic] {
		if held.Err != nil {
			return nil, fmt.Errorf("partition %d: %w", partition, held.Err)
		}
		if held.At >= 0 {
			positions[partition] = held.At
		}
	}
	return positions, nil
}

// The furthest position of every partition the store holds a row of this
// scenario's events from: a writer that committed what it stored, and only
// that, has committed the position after it.
func storedHeads(ctx context.Context, inspect driver.Conn, prefix string) (map[int32]int64, error) {
	result, err := inspect.Query(ctx,
		"SELECT log_partition, max(log_offset) FROM security_events WHERE tenant_id = ? AND startsWith(agent_id, ?) AND log_partition >= 0 GROUP BY log_partition",
		tenant, prefix)
	if err != nil {
		return nil, err
	}
	defer func() { _ = result.Close() }()
	heads := map[int32]int64{}
	for result.Next() {
		var partition int32
		var head int64
		if err := result.Scan(&partition, &head); err != nil {
			return nil, err
		}
		heads[partition] = head
	}
	return heads, result.Err()
}

func disagreement(committed, stored map[int32]int64) (int32, bool) {
	for _, partition := range slices.Sorted(maps.Keys(stored)) {
		if position, known := committed[partition]; !known || position != stored[partition]+1 {
			return partition, true
		}
	}
	return 0, false
}
