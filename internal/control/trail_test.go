package control_test

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/control"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
	controlv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/control/v1"
)

type memoryOutbox struct {
	mu        sync.Mutex
	held      []audit.Record
	derived   map[string]bool
	unwritten error
	unread    error
	uncleared error
	forgetful bool
}

func (m *memoryOutbox) Record(_ context.Context, records ...audit.Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.unwritten != nil {
		return m.unwritten
	}
	for _, record := range records {
		if !slices.ContainsFunc(m.held, func(held audit.Record) bool { return held.EventID == record.EventID }) {
			m.held = append(m.held, record)
		}
	}
	return nil
}

func (m *memoryOutbox) Derive(ctx context.Context, records ...audit.Record) (int, error) {
	m.mu.Lock()
	if m.unwritten != nil {
		m.mu.Unlock()
		return 0, m.unwritten
	}
	if m.derived == nil {
		m.derived = map[string]bool{}
	}
	var fresh []audit.Record
	for _, record := range records {
		if !m.derived[record.EventID] {
			m.derived[record.EventID] = true
			fresh = append(fresh, record)
		}
	}
	m.mu.Unlock()
	return len(fresh), m.Record(ctx, fresh...)
}

func (m *memoryOutbox) Outstanding(_ context.Context, limit int) ([]audit.Record, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.unread != nil {
		return nil, 0, m.unread
	}
	return slices.Clone(m.held[:min(limit, len(m.held))]), len(m.held), nil
}

func (m *memoryOutbox) Announced(_ context.Context, ids []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.uncleared != nil {
		return m.uncleared
	}
	if m.forgetful {
		return nil
	}
	m.held = slices.DeleteFunc(m.held, func(held audit.Record) bool { return slices.Contains(ids, held.EventID) })
	return nil
}

func (m *memoryOutbox) events(t *testing.T) []*auditv1.Event {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	return decodedAll(t, m.held)
}

type memoryTopic struct {
	mu        sync.Mutex
	published []audit.Record
	refused   error
}

func (m *memoryTopic) Publish(_ context.Context, records ...audit.Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refused != nil {
		return m.refused
	}
	m.published = append(m.published, records...)
	return nil
}

func decodedAll(t *testing.T, records []audit.Record) []*auditv1.Event {
	t.Helper()
	events := make([]*auditv1.Event, 0, len(records))
	for _, record := range records {
		var held auditv1.Event
		if err := proto.Unmarshal(record.Event, &held); err != nil {
			t.Fatal(err)
		}
		if err := audit.Validate(&held); err != nil {
			t.Fatalf("recorded an event the audit writer would quarantine: %v", err)
		}
		events = append(events, &held)
	}
	return events
}

func testTrail(t *testing.T, instruments *control.Metrics) (*control.Trail, *memoryOutbox, *memoryTopic) {
	t.Helper()
	outbox, topic := &memoryOutbox{}, &memoryTopic{}
	trail, err := control.NewTrail(control.TrailOptions{
		Outbox:  outbox,
		Topic:   topic,
		Metrics: instruments,
		Logger:  slog.New(slog.DiscardHandler),
		Every:   time.Hour,
		Batch:   2,
	})
	if err != nil {
		t.Fatal(err)
	}
	return trail, outbox, topic
}

func audited(t *testing.T) *control.Trail {
	t.Helper()
	trail, _, _ := testTrail(t, control.NewMetrics(metrics.New("audited")))
	return trail
}

func recordOf(t *testing.T, subject string, action auditv1.Event_Action) audit.Record {
	t.Helper()
	draft := drafted(subject, action)
	recorded, err := draft.Succeeded()
	if err != nil {
		t.Fatal(err)
	}
	return recorded
}

func drafted(subject string, action auditv1.Event_Action) audit.Draft {
	return audit.Draft{
		Actor:    audit.Operator(subject, ""),
		Origin:   audit.Origin{Component: control.Component},
		At:       now,
		Action:   action,
		Resource: controlv1.Resource_RESOURCE_ALERTS,
	}
}

func TestTheTrailCarriesItsRecordsOldestFirstAndClearsOnlyWhatWasCarried(t *testing.T) {
	trail, outbox, topic := testTrail(t, control.NewMetrics(metrics.New("trail")))
	ctx := context.Background()
	var written []audit.Record
	for _, subject := range []string{"alice", "bob", "carol"} {
		record := recordOf(t, subject, auditv1.Event_ACTION_ALERT_MOVED)
		written = append(written, record)
		if err := trail.Record(ctx, auditv1.Event_ACTION_ALERT_MOVED, record); err != nil {
			t.Fatal(err)
		}
	}

	trail.Sweep(ctx)

	if len(topic.published) != 3 || len(outbox.held) != 0 {
		t.Fatalf("published %d and left %d of 3", len(topic.published), len(outbox.held))
	}
	for index := range written {
		if topic.published[index].EventID != written[index].EventID {
			t.Fatalf("record %d carried out of the order it was written", index)
		}
	}
}

func TestARecordTheTopicRefusesStaysInTheOutbox(t *testing.T) {
	trail, outbox, topic := testTrail(t, control.NewMetrics(metrics.New("trail")))
	ctx := context.Background()
	if err := trail.Record(ctx, auditv1.Event_ACTION_ALERT_MOVED, recordOf(t, "alice", auditv1.Event_ACTION_ALERT_MOVED)); err != nil {
		t.Fatal(err)
	}
	topic.refused = errors.New("the backbone is away")
	trail.Sweep(ctx)
	if len(outbox.held) != 1 {
		t.Fatal("a record the backbone never took left the outbox")
	}

	topic.refused = nil
	trail.Sweep(ctx)
	if len(outbox.held) != 0 || len(topic.published) != 1 {
		t.Fatalf("the next sweep left %d and published %d", len(outbox.held), len(topic.published))
	}
}

func TestARecordCarriedButNotClearedIsCarriedAgainUnderItsOwnIdentifier(t *testing.T) {
	trail, outbox, topic := testTrail(t, control.NewMetrics(metrics.New("trail")))
	ctx := context.Background()
	record := recordOf(t, "alice", auditv1.Event_ACTION_ALERT_MOVED)
	if err := trail.Record(ctx, auditv1.Event_ACTION_ALERT_MOVED, record); err != nil {
		t.Fatal(err)
	}
	outbox.uncleared = errors.New("the store went away after the backbone answered")
	trail.Sweep(ctx)
	outbox.uncleared = nil
	trail.Sweep(ctx)

	if len(topic.published) != 2 || topic.published[0].EventID != record.EventID || topic.published[1].EventID != record.EventID {
		t.Fatalf("carried %d records, and the writer chains one event per identifier", len(topic.published))
	}
	if len(outbox.held) != 0 {
		t.Fatal("the record stayed in the outbox once the backbone held it")
	}
}

func TestAnEventDerivedTwiceIsRecordedOnce(t *testing.T) {
	trail, outbox, _ := testTrail(t, control.NewMetrics(metrics.New("trail")))
	ctx := context.Background()
	draft := drafted("alice", auditv1.Event_ACTION_RULESET_PUBLISHED)
	draft.ID = audit.DerivedID("ruleset_published", "rs-1")
	record, err := draft.Succeeded()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := trail.Derive(ctx, auditv1.Event_ACTION_RULESET_PUBLISHED, record); err != nil {
			t.Fatal(err)
		}
		trail.Sweep(ctx)
	}
	if derived := len(outbox.derived); derived != 1 || len(outbox.held) != 0 {
		t.Fatalf("derived %d, left %d", derived, len(outbox.held))
	}
}

func TestATrailRunsAgainAsSoonAsSomethingIsRecorded(t *testing.T) {
	trail, _, topic := testTrail(t, control.NewMetrics(metrics.New("trail")))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- trail.Run(ctx) }()

	if err := trail.Record(ctx, auditv1.Event_ACTION_ALERT_MOVED, recordOf(t, "alice", auditv1.Event_ACTION_ALERT_MOVED)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		topic.mu.Lock()
		carried := len(topic.published)
		topic.mu.Unlock()
		if carried == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a recorded action waited for the hourly sweep")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestASweepTheOutboxDoesNotLetGoOfEndsRatherThanSpins(t *testing.T) {
	trail, outbox, topic := testTrail(t, control.NewMetrics(metrics.New("trail")))
	ctx := context.Background()
	for _, subject := range []string{"alice", "bob", "carol"} {
		if err := trail.Record(ctx, auditv1.Event_ACTION_ALERT_MOVED, recordOf(t, subject, auditv1.Event_ACTION_ALERT_MOVED)); err != nil {
			t.Fatal(err)
		}
	}
	outbox.forgetful = true

	swept := make(chan struct{})
	go func() {
		trail.Sweep(ctx)
		close(swept)
	}()
	select {
	case <-swept:
	case <-time.After(5 * time.Second):
		t.Fatal("a sweep carrying a batch the outbox kept handing back never ended")
	}
	topic.mu.Lock()
	defer topic.mu.Unlock()
	if len(topic.published) != 2 {
		t.Fatalf("one sweep carried %d records of a full batch it could not clear", len(topic.published))
	}
}
