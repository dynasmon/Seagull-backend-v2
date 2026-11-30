package e2e_test

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/control"
	"github.com/dynasmon/Seagull-backend-v2/internal/hunt"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
	eventv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/event/v1"
	huntv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/hunt/v1"
)

type keptOutbox struct {
	mu      sync.Mutex
	held    []audit.Record
	derived map[string]bool
}

func (k *keptOutbox) Record(_ context.Context, records ...audit.Record) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.held = append(k.held, records...)
	return nil
}

func (k *keptOutbox) Derive(ctx context.Context, records ...audit.Record) (int, error) {
	k.mu.Lock()
	if k.derived == nil {
		k.derived = map[string]bool{}
	}
	var fresh []audit.Record
	for _, record := range records {
		if !k.derived[record.EventID] {
			k.derived[record.EventID] = true
			fresh = append(fresh, record)
		}
	}
	k.mu.Unlock()
	return len(fresh), k.Record(ctx, fresh...)
}

func (k *keptOutbox) Outstanding(_ context.Context, limit int) ([]audit.Record, int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.held[:min(limit, len(k.held))]), len(k.held), nil
}

func (k *keptOutbox) Announced(_ context.Context, ids []string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.held = slices.DeleteFunc(k.held, func(held audit.Record) bool { return slices.Contains(ids, held.EventID) })
	return nil
}

type auditedTopic struct {
	mu        sync.Mutex
	published []audit.Record
}

func (a *auditedTopic) Publish(_ context.Context, records ...audit.Record) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.published = append(a.published, records...)
	return nil
}

func (a *auditedTopic) events(t *testing.T) []*auditv1.Event {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	events := make([]*auditv1.Event, 0, len(a.published))
	for _, record := range a.published {
		var held auditv1.Event
		if err := proto.Unmarshal(record.Event, &held); err != nil {
			t.Fatal(err)
		}
		if err := audit.Validate(&held); err != nil {
			t.Fatalf("published an event the audit writer would quarantine: %v", err)
		}
		if record.Chain != held.GetTenantId() {
			t.Fatalf("event %s went out on chain %q and names tenant %q", record.EventID, record.Chain, held.GetTenantId())
		}
		events = append(events, &held)
	}
	return events
}

func (a *auditedTopic) eventually(t *testing.T, wanted int) []*auditv1.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if events := a.events(t); len(events) >= wanted || time.Now().After(deadline) {
			return events
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestASessionOpenedAndATokenSpentByAnotherCallerAreOnTheAuditTopic(t *testing.T) {
	plane := startControlAPI(t, nil)
	admin := plane.caller(t, "e2e-admin")
	analyst := plane.caller(t, "e2e-analyst")
	opened := plane.open(t, admin)

	if response, _ := plane.send(t, analyst, http.MethodGet, control.SessionPath, opened.GetToken(), nil); response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a borrowed token answered %d", response.StatusCode)
	}

	events := plane.audited.eventually(t, 2)
	if len(events) != 2 {
		t.Fatalf("the audit topic holds %d events", len(events))
	}
	session, refused := events[0], events[1]
	if session.GetAction() != auditv1.Event_ACTION_SESSION_OPENED || session.GetActor().GetSubject() != "e2e-admin" ||
		session.GetTarget().GetId() != opened.GetSession().GetId() || session.GetTenantId() != "" {
		t.Fatalf("the session was recorded as %v", session)
	}
	if refused.GetAction() != auditv1.Event_ACTION_SESSION_REFUSED || refused.GetOutcome() != auditv1.Event_OUTCOME_DENIED ||
		refused.GetActor().GetSubject() != "e2e-analyst" || refused.GetCode() != control.CodeWrongCertificate ||
		refused.GetTarget().GetId() != opened.GetSession().GetId() {
		t.Fatalf("the borrowed token was recorded as %v", refused)
	}
	for _, recorded := range events {
		origin := recorded.GetOrigin()
		if origin.GetComponent() != control.Component || len(origin.GetRequestId()) != 16 || origin.GetAddress() == "" {
			t.Fatalf("recorded without where it reached the platform: %v", origin)
		}
	}
}

func TestAHuntIsOnTheAuditTopicByTheTimeItsAnswerArrives(t *testing.T) {
	plane := startQueryAPI(t, &answering{events: []*eventv1.Event{{
		EventId:    "aaaa-1111",
		EventClass: eventv1.EventClass_EVENT_CLASS_AUTHENTICATION,
		Time:       &eventv1.Timestamps{EventTime: timestamppb.New(time.Now().UTC())},
	}}})

	asked := &huntv1.Query{Range: lastHour()}
	response, body := plane.ask(t, plane.caller(t, "analyst-01", []string{"acme"}), asked)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("answered %d: %s", response.StatusCode, body)
	}

	events := plane.audited.events(t)
	if len(events) != 1 {
		t.Fatalf("an answered hunt left %d events on the audit topic", len(events))
	}
	question := events[0]
	if question.GetAction() != auditv1.Event_ACTION_QUESTION_ASKED || question.GetTenantId() != "acme" ||
		question.GetActor().GetSubject() != "analyst-01" || question.GetOrigin().GetComponent() != hunt.Component ||
		!proto.Equal(question.GetQuestion().GetRange(), asked.GetRange()) {
		t.Fatalf("the hunt was recorded as %v", question)
	}
}
