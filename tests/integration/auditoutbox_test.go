//go:build integration

package integration_test

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/dynasmon/Seagull-backend-v2/internal/agent"
	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/internal/control"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
	"github.com/dynasmon/Seagull-backend-v2/internal/postgres"
	agentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/agent/v1"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
)

func outstandingEvents(t *testing.T, outbox *postgres.Audit) []*auditv1.Event {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	held, total, err := outbox.Outstanding(ctx, postgres.MaxPageSize)
	if err != nil {
		t.Fatalf("read the outbox: %v", err)
	}
	if total != len(held) {
		t.Fatalf("the outbox counts %d and gave back %d", total, len(held))
	}
	events := make([]*auditv1.Event, 0, len(held))
	for _, record := range held {
		var event auditv1.Event
		if err := proto.Unmarshal(record.Event, &event); err != nil {
			t.Fatalf("decode an outbox record: %v", err)
		}
		if record.EventID != event.GetEventId() || record.Chain != event.GetTenantId() {
			t.Fatalf("the outbox keeps %s on chain %q for event %s of %q", record.EventID, record.Chain, event.GetEventId(), event.GetTenantId())
		}
		events = append(events, &event)
	}
	return events
}

func refusalBy(t *testing.T, subject string) audit.Record {
	t.Helper()
	draft := drafted(auditv1.Event_ACTION_PERMISSION_DENIED)
	draft.Actor = audit.Operator(subject, "")
	record, err := draft.Denied("forbidden")
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func TestAChangeAndItsAuditRecordCommitTogetherOrNotAtAll(t *testing.T) {
	store, _ := ownRelationalStore(t, alertStoreAddress(t))
	registry, outbox := store.Agents(), store.Audit()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	agentID, tenant := agentIdentifier(t), isolated(t)
	at := time.Now().UTC().Truncate(time.Millisecond)

	asked := &agentv1.Registration{AgentId: agentID, TenantId: tenant, Note: "a sensor"}
	if _, err := registry.Register(ctx, asked, "dev-integration", at, audit.Draft{}); !errors.Is(err, audit.ErrUnattributed) {
		t.Fatalf("a registration nobody is named for was answered %v", err)
	}
	if _, err := registry.Agent(ctx, agentID, []string{tenant}); !errors.Is(err, agent.ErrUnknown) {
		t.Fatalf("an agent was registered without a record of it: %v", err)
	}
	if events := outstandingEvents(t, outbox); len(events) != 0 {
		t.Fatalf("the outbox holds %d records of nothing that happened", len(events))
	}

	draft := drafted(auditv1.Event_ACTION_AGENT_REGISTERED)
	draft.Reason = asked.GetNote()
	if _, err := registry.Register(ctx, asked, "dev-integration", at, draft); err != nil {
		t.Fatalf("register: %v", err)
	}
	if _, err := registry.Move(ctx, agentID, []string{tenant}, agent.Move{To: agent.Decommissioned, Actor: "dev-integration", At: at},
		drafted(auditv1.Event_ACTION_AGENT_MOVED)); err == nil {
		t.Fatal("a pending agent was decommissioned without a reason")
	}
	if _, err := registry.Move(ctx, agentID, []string{tenant}, agent.Move{To: agent.Disabled, Note: "on hold", Actor: "dev-integration", At: at.Add(time.Second)},
		drafted(auditv1.Event_ACTION_AGENT_MOVED)); err != nil {
		t.Fatalf("disable: %v", err)
	}

	events := outstandingEvents(t, outbox)
	if len(events) != 2 {
		t.Fatalf("the outbox holds %d records of two changes and one refusal", len(events))
	}
	registration, move := events[0], events[1]
	if registration.GetAction() != auditv1.Event_ACTION_AGENT_REGISTERED || registration.GetTarget().GetId() != agentID ||
		registration.GetTenantId() != tenant || registration.GetChange().GetAfter() != agent.Pending.String() || registration.GetReason() != "a sensor" {
		t.Fatalf("the registration was recorded as %v", registration)
	}
	if move.GetChange().GetBefore() != agent.Pending.String() || move.GetChange().GetAfter() != agent.Disabled.String() || move.GetTenantId() != tenant {
		t.Fatalf("the move was recorded as %v", move)
	}
}

func TestTheOutboxGivesItsRecordsBackOldestFirstAndForgetsOnlyWhatWasCarried(t *testing.T) {
	store, _ := ownRelationalStore(t, alertStoreAddress(t))
	outbox := store.Audit()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	first, second, third := refusalBy(t, "dev-one"), refusalBy(t, "dev-two"), refusalBy(t, "dev-three")
	for _, record := range []audit.Record{first, second, third, first} {
		if err := outbox.Record(ctx, record); err != nil {
			t.Fatalf("record: %v", err)
		}
	}
	held, total, err := outbox.Outstanding(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(held) != 2 || held[0].EventID != first.EventID || held[1].EventID != second.EventID {
		t.Fatalf("the outbox gave back %d of %d, starting %v", len(held), total, held)
	}

	if err := outbox.Announced(ctx, []string{second.EventID}); err != nil {
		t.Fatal(err)
	}
	held, total, err = outbox.Outstanding(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, record := range held {
		ids = append(ids, record.EventID)
	}
	if total != 2 || !slices.Equal(ids, []string{first.EventID, third.EventID}) {
		t.Fatalf("after one record was carried the outbox holds %v", ids)
	}
}

func TestAnEventDerivedFromALogIsRecordedOnceEvenAfterItLeft(t *testing.T) {
	store, _ := ownRelationalStore(t, alertStoreAddress(t))
	outbox := store.Audit()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	draft := drafted(auditv1.Event_ACTION_RULESET_PUBLISHED)
	draft.ID = audit.DerivedID("ruleset_published", "rs-"+isolated(t))
	record, err := draft.Succeeded()
	if err != nil {
		t.Fatal(err)
	}
	if derived, err := outbox.Derive(ctx, record, record); err != nil || derived != 1 {
		t.Fatalf("derived %d (%v) from one event given twice", derived, err)
	}
	if err := outbox.Announced(ctx, []string{record.EventID}); err != nil {
		t.Fatal(err)
	}
	if derived, err := outbox.Derive(ctx, record); err != nil || derived != 0 {
		t.Fatalf("an event already carried was derived again: %d (%v)", derived, err)
	}
	if events := outstandingEvents(t, outbox); len(events) != 0 {
		t.Fatalf("the outbox holds %d records of an event already carried", len(events))
	}
}

// From the transaction that made the change to the chain that keeps it: the
// trail carries the outbox to the topic as control-api composes it, and the audit
// writer chains what arrives, on the tenant's chain and on the platform's.
func TestWhatTheControlPlaneRecordsIsChainedFromItsOutbox(t *testing.T) {
	addresses := brokers(t)
	relational, _ := ownRelationalStore(t, alertStoreAddress(t))
	chains, connection := ownAuditStore(t, storeAddress(t))
	topic, quarantineTopic := temporaryTopic(t, addresses), temporaryTopic(t, addresses)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	agentID, tenant := agentIdentifier(t), isolated(t)
	if _, err := relational.Agents().Register(ctx, &agentv1.Registration{AgentId: agentID, TenantId: tenant}, "dev-integration",
		time.Now().UTC(), drafted(auditv1.Event_ACTION_AGENT_REGISTERED)); err != nil {
		t.Fatalf("register: %v", err)
	}
	refusal := refusalBy(t, "dev-stranger")
	if err := relational.Audit().Record(ctx, refusal); err != nil {
		t.Fatal(err)
	}

	carried, err := broker.NewAudit(broker.Config{Brokers: addresses, Topic: topic, MaxMessageBytes: temporaryCarriage, ClientID: "integration-test"})
	if err != nil {
		t.Fatal(err)
	}
	defer carried.Close()
	trail, err := control.NewTrail(control.TrailOptions{
		Outbox: relational.Audit(), Topic: carried, Metrics: control.NewMetrics(metrics.New("integration")),
		Logger: slog.New(slog.DiscardHandler), Every: time.Hour, Batch: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	trail.Sweep(ctx)
	if events := outstandingEvents(t, relational.Audit()); len(events) != 0 {
		t.Fatalf("the outbox still holds %d records the backbone took", len(events))
	}

	chainAudit(t, addresses, topic, quarantineTopic, chains, 2)
	registered := chainedIDs(t, connection, tenant, 1)
	if len(registered) != 1 {
		t.Fatalf("the tenant's chain holds %v", registered)
	}
	if platform := chainedIDs(t, connection, "", 1); !slices.Equal(platform, []string{refusal.EventID}) {
		t.Fatalf("the platform's chain holds %v, want the refusal %s", platform, refusal.EventID)
	}
}
