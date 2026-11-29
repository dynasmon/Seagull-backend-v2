package main

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/control"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
	"github.com/dynasmon/Seagull-backend-v2/internal/ruleset"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
	rulesetv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/ruleset/v1"
)

type ledger struct {
	derived map[string]*auditv1.Event
	order   []string
	refused error
}

func (l *ledger) Derive(_ context.Context, _ auditv1.Event_Action, records ...audit.Record) (int, error) {
	if l.refused != nil {
		return 0, l.refused
	}
	if l.derived == nil {
		l.derived = map[string]*auditv1.Event{}
	}
	fresh := 0
	for _, record := range records {
		if _, held := l.derived[record.EventID]; held {
			continue
		}
		var event auditv1.Event
		if err := proto.Unmarshal(record.Event, &event); err != nil {
			return 0, err
		}
		if err := audit.Validate(&event); err != nil {
			return 0, err
		}
		l.derived[record.EventID] = &event
		l.order = append(l.order, record.EventID)
		fresh++
	}
	return fresh, nil
}

func (l *ledger) events() []*auditv1.Event {
	events := make([]*auditv1.Event, 0, len(l.order))
	for _, id := range l.order {
		events = append(events, l.derived[id])
	}
	return events
}

func recording(t *testing.T, catalogue *ruleset.Catalogue, kept *ledger) *rulesetTrail {
	t.Helper()
	trail, err := newRulesetTrail(catalogue, kept, slog.New(slog.DiscardHandler), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return trail
}

func witnessed(subject string) audit.Draft {
	return audit.Draft{
		Actor:  audit.Operator(subject, "5e55"),
		Origin: audit.Origin{Component: control.Component, Request: "0123456789abcdef", Address: "192.0.2.10:51234"},
	}
}

func TestEveryPublicationAndActivationTheLogHoldsIsRecordedOnce(t *testing.T) {
	administrator, _ := administer(t)
	kept := &ledger{}
	administrator.trail = recording(t, administrator.catalogue, kept)
	held := documents(t)

	answer, err := administrator.Publish(context.Background(), &rulesetv1.PublishRequest{Documents: held, Note: "first"}, "dev-engineer", published, witnessed("dev-engineer"))
	if err != nil || !answer.GetPublished() {
		t.Fatalf("publish: %v", err)
	}
	if _, err := administrator.Activate(context.Background(), answer.GetRulesetId(), "go", "dev-engineer", published.Add(time.Minute), witnessed("dev-engineer")); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := administrator.trail.Reconcile(context.Background()); err != nil {
			t.Fatal(err)
		}
	}

	events := kept.events()
	if len(events) != 2 {
		t.Fatalf("recorded %d events for one publication and one activation", len(events))
	}
	publication, activation := events[0], events[1]
	switch {
	case publication.GetAction() != auditv1.Event_ACTION_RULESET_PUBLISHED,
		publication.GetTarget().GetId() != answer.GetRulesetId(),
		publication.GetChange().GetAfter() != answer.GetRulesetId(),
		publication.GetReason() != "first",
		!publication.GetOccurredAt().AsTime().Equal(published),
		publication.GetEventId() != publishedID(ruleset.ID(answer.GetRulesetId())):
		t.Fatalf("the publication was recorded as %v", publication)
	}
	if activation.GetAction() != auditv1.Event_ACTION_RULESET_ACTIVATED || activation.GetChange().GetAfter() != answer.GetRulesetId() ||
		activation.GetReason() != "go" || activation.GetChange().GetBefore() != "" {
		t.Fatalf("the activation was recorded as %v", activation)
	}
	for _, recorded := range events {
		if recorded.GetActor().GetSessionId() != "5e55" || recorded.GetOrigin().GetAddress() != "192.0.2.10:51234" {
			t.Fatalf("the request that published lent nothing to %v", recorded)
		}
	}
}

func TestWhatTheLogHoldsIsRecordedByAProcessThatNeverServedTheRequest(t *testing.T) {
	administrator, _ := administer(t)
	held := documents(t)
	answer, err := administrator.Publish(context.Background(), &rulesetv1.PublishRequest{Documents: held, Note: "before the crash"}, "dev-engineer", published, witnessed("dev-engineer"))
	if err != nil || !answer.GetPublished() {
		t.Fatalf("publish: %v", err)
	}

	kept := &ledger{}
	restarted := recording(t, administrator.catalogue, kept)
	if err := restarted.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	events := kept.events()
	if len(events) != 1 || events[0].GetEventId() != publishedID(ruleset.ID(answer.GetRulesetId())) {
		t.Fatalf("a publication the log holds was recorded as %v", events)
	}
	if actor := events[0].GetActor(); actor.GetSubject() != "dev-engineer" || actor.GetSessionId() != "" || events[0].GetOrigin().GetAddress() != "" {
		t.Fatalf("a process that never served the request recorded it as %v", events[0])
	}

	again := recording(t, administrator.catalogue, kept)
	if err := again.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(kept.events()) != 1 {
		t.Fatal("reading the log again recorded what it holds a second time")
	}
}

func TestTheRulesAnInstallationStartsFromAreThePlatformsAct(t *testing.T) {
	catalogue := ruleset.NewCatalogue()
	version, err := ruleset.NewVersion(nil, nil, ruleset.Installation, published, startingNote)
	if err != nil {
		t.Fatal(err)
	}
	if err := catalogue.Apply(version.Record()); err != nil {
		t.Fatal(err)
	}
	kept := &ledger{}
	if err := recording(t, catalogue, kept).Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	events := kept.events()
	if len(events) != 1 || events[0].GetActor().GetKind() != auditv1.Event_Actor_KIND_PLATFORM || events[0].GetActor().GetSubject() != control.Component {
		t.Fatalf("the starting rules were recorded as %v", events)
	}
}

func TestAnActivationNamesTheRulesetItReplaced(t *testing.T) {
	catalogue := ruleset.NewCatalogue()
	for index, id := range []string{"rs-1", "rs-2"} {
		if err := catalogue.Trailed(&rulesetv1.Active{RulesetId: id, ActivatedBy: "dev-engineer", ActivatedAt: timestamppb.New(published.Add(time.Duration(index) * time.Minute))}); err != nil {
			t.Fatal(err)
		}
	}
	kept := &ledger{}
	if err := recording(t, catalogue, kept).Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	events := kept.events()
	if len(events) != 2 || events[1].GetChange().GetBefore() != "rs-1" || events[1].GetChange().GetAfter() != "rs-2" {
		t.Fatalf("the activations were recorded as %v", events)
	}
}

func TestARecordTheStoreRefusedIsRecordedOnTheNextPass(t *testing.T) {
	catalogue := ruleset.NewCatalogue()
	if err := catalogue.Trailed(&rulesetv1.Active{RulesetId: "rs-1", ActivatedBy: "dev-engineer", ActivatedAt: timestamppb.New(published)}); err != nil {
		t.Fatal(err)
	}
	kept := &ledger{refused: errors.New("the store went away")}
	trail := recording(t, catalogue, kept)
	if err := trail.Reconcile(context.Background()); err == nil {
		t.Fatal("a pass the store refused reported success")
	}

	kept.refused = nil
	if err := trail.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(kept.events()) != 1 {
		t.Fatal("an activation the store refused once was never recorded")
	}
}

func TestTheWitnessesLentAreBounded(t *testing.T) {
	trail := recording(t, ruleset.NewCatalogue(), &ledger{})
	for index := range maxWitnesses * 3 {
		trail.lend(audit.DerivedID("lent", string(rune('a'+index%26)), time.Duration(index).String()), witnessed("dev-engineer"))
	}
	if held := len(trail.witnesses); held > maxWitnesses {
		t.Fatalf("held %d witnesses of publications that never reached the log", held)
	}
}

type pinnedOutbox struct {
	held      []audit.Record
	unwritten error
}

func (p *pinnedOutbox) Record(_ context.Context, records ...audit.Record) error {
	if p.unwritten != nil {
		return p.unwritten
	}
	p.held = append(p.held, records...)
	return nil
}

func (p *pinnedOutbox) Derive(context.Context, ...audit.Record) (int, error) { return 0, nil }

func (p *pinnedOutbox) Outstanding(context.Context, int) ([]audit.Record, int, error) {
	return nil, 0, nil
}

func (p *pinnedOutbox) Announced(context.Context, []string) error { return nil }

type silentTopic struct{}

func (silentTopic) Publish(context.Context, ...audit.Record) error { return nil }

func TestThePolicyAProcessIsPinnedToIsRecordedOrItDoesNotStart(t *testing.T) {
	outbox := &pinnedOutbox{}
	trail, err := control.NewTrail(control.TrailOptions{
		Outbox: outbox, Topic: silentTopic{}, Metrics: control.NewMetrics(metrics.New("pinned")),
		Logger: slog.New(slog.DiscardHandler), Every: time.Hour, Batch: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	policy := shipped(t)
	if err := pinned(context.Background(), trail, policy, time.Minute); err != nil {
		t.Fatal(err)
	}
	if len(outbox.held) != 1 {
		t.Fatalf("recorded %d events for one policy pinned", len(outbox.held))
	}
	var recorded auditv1.Event
	if err := proto.Unmarshal(outbox.held[0].Event, &recorded); err != nil {
		t.Fatal(err)
	}
	if recorded.GetAction() != auditv1.Event_ACTION_ACCESS_POLICY_LOADED || recorded.GetChange().GetAfter() != policy.ID().String() ||
		recorded.GetActor().GetKind() != auditv1.Event_Actor_KIND_PLATFORM || recorded.GetTenantId() != "" {
		t.Fatalf("the policy was recorded as %v", &recorded)
	}

	outbox.unwritten = errors.New("the store went away")
	if err := pinned(context.Background(), trail, policy, time.Minute); err == nil {
		t.Fatal("a process that could not record its policy would start")
	}
}
