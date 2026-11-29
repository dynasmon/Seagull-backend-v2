package audit_test

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
	controlv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/control/v1"
	huntv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/hunt/v1"
)

var randomIdentifier = regexp.MustCompile(`^[0-9a-f]{32}$`)

func drafted() audit.Draft {
	return audit.Draft{
		Actor:    audit.Operator("alice", "5e5510"),
		Origin:   audit.Origin{Component: "control-api", Request: "4f1c2a9e0b7d3e21", Address: "192.0.2.10:51234"},
		At:       occurred,
		Action:   auditv1.Event_ACTION_ALERT_MOVED,
		Resource: controlv1.Resource_RESOURCE_ALERTS,
		Target:   "alert-1",
		Tenant:   "tenant-a",
		Reason:   "contained",
		Change:   audit.Change{Before: "open", After: "acknowledged"},
	}
}

func decoded(t *testing.T, recorded audit.Record) *auditv1.Event {
	t.Helper()
	var held auditv1.Event
	if err := proto.Unmarshal(recorded.Event, &held); err != nil {
		t.Fatal(err)
	}
	return &held
}

func TestADraftThatSucceededIsTheEventItDescribes(t *testing.T) {
	recorded, err := drafted().Succeeded()
	if err != nil {
		t.Fatal(err)
	}
	if !randomIdentifier.MatchString(recorded.EventID) || recorded.Chain != "tenant-a" || !recorded.At.Equal(occurred) {
		t.Fatalf("recorded as %q on chain %q at %s", recorded.EventID, recorded.Chain, recorded.At)
	}

	want := &auditv1.Event{
		SchemaVersion: audit.SchemaVersion,
		EventId:       recorded.EventID,
		TenantId:      "tenant-a",
		OccurredAt:    timestamppb.New(occurred),
		Actor:         &auditv1.Event_Actor{Kind: auditv1.Event_Actor_KIND_OPERATOR, Subject: "alice", SessionId: "5e5510"},
		Action:        auditv1.Event_ACTION_ALERT_MOVED,
		Target:        &auditv1.Event_Target{Resource: controlv1.Resource_RESOURCE_ALERTS, Id: "alert-1"},
		Outcome:       auditv1.Event_OUTCOME_SUCCEEDED,
		Reason:        "contained",
		Origin:        &auditv1.Event_Origin{Component: "control-api", RequestId: "4f1c2a9e0b7d3e21", Address: "192.0.2.10:51234"},
		Change:        &auditv1.Event_Change{Before: "open", After: "acknowledged"},
	}
	if held := decoded(t, recorded); !proto.Equal(held, want) {
		t.Fatalf("recorded %v, want %v", held, want)
	}
	if err := audit.Validate(decoded(t, recorded)); err != nil {
		t.Fatalf("the writer would refuse what was recorded: %v", err)
	}
}

func TestEveryRecordOfADraftIsAnEventOfItsOwn(t *testing.T) {
	first, err := drafted().Succeeded()
	if err != nil {
		t.Fatal(err)
	}
	second, err := drafted().Succeeded()
	if err != nil {
		t.Fatal(err)
	}
	if first.EventID == second.EventID {
		t.Fatalf("two records of one action share %s, and the writer would chain one of them", first.EventID)
	}
}

func TestARefusalCarriesItsCodeAndASuccessNone(t *testing.T) {
	for name, write := range map[string]func(audit.Draft) (audit.Record, error){
		"denied": func(d audit.Draft) (audit.Record, error) { return d.Denied("forbidden") },
		"failed": func(d audit.Draft) (audit.Record, error) { return d.Failed("forbidden") },
	} {
		t.Run(name, func(t *testing.T) {
			recorded, err := write(drafted())
			if err != nil {
				t.Fatal(err)
			}
			held := decoded(t, recorded)
			if held.GetCode() != "forbidden" || held.GetOutcome() == auditv1.Event_OUTCOME_SUCCEEDED {
				t.Fatalf("recorded %s with code %q", held.GetOutcome(), held.GetCode())
			}
		})
	}
}

func TestADerivedIdentifierNamesWhatItWasDerivedFrom(t *testing.T) {
	derived := audit.DerivedID("ruleset_published", "rs-1")
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(derived) {
		t.Fatalf("derived %q, which is not the lowercase hex an event identifier is", derived)
	}
	if again := audit.DerivedID("ruleset_published", "rs-1"); again != derived {
		t.Fatalf("derived %s and then %s from the same parts", derived, again)
	}
	for _, other := range [][]string{{"ruleset_activated", "rs-1"}, {"ruleset_published", "rs-2"}, {"ruleset_publishedrs-1"}, {"ruleset_published", "rs-", "1"}} {
		if audit.DerivedID(other...) == derived {
			t.Fatalf("%q derives the identifier of another record", other)
		}
	}

	draft := drafted()
	draft.ID = derived
	first, err := draft.Succeeded()
	if err != nil {
		t.Fatal(err)
	}
	second, err := draft.Succeeded()
	if err != nil {
		t.Fatal(err)
	}
	if first.EventID != derived || !bytes.Equal(first.Event, second.Event) {
		t.Fatal("recording a derived event again did not write the same event")
	}
}

func TestAReasonLongerThanTheContractIsCutWhereACharacterEnds(t *testing.T) {
	draft := drafted()
	draft.Reason = strings.Repeat("é", audit.MaxReasonLength)
	recorded, err := draft.Succeeded()
	if err != nil {
		t.Fatal(err)
	}
	reason := decoded(t, recorded).GetReason()
	if len(reason) > audit.MaxReasonLength || !utf8.ValidString(reason) || !strings.HasSuffix(reason, "…") {
		t.Fatalf("kept a reason of %d bytes, valid %t", len(reason), utf8.ValidString(reason))
	}
	if !strings.HasPrefix(draft.Reason, strings.TrimSuffix(reason, "…")) {
		t.Fatal("the reason kept is not the start of what the actor said")
	}
}

func TestAnActionNobodyDidIsNotRecorded(t *testing.T) {
	for name, change := range map[string]func(*audit.Draft){
		"no actor":   func(d *audit.Draft) { d.Actor = audit.Actor{} },
		"no instant": func(d *audit.Draft) { d.At = time.Time{} },
	} {
		t.Run(name, func(t *testing.T) {
			draft := drafted()
			change(&draft)
			if _, err := draft.Succeeded(); !errors.Is(err, audit.ErrUnattributed) {
				t.Fatalf("recorded an action nobody is named for: %v", err)
			}
		})
	}
}

func TestADraftOutsideTheContractIsRefusedRatherThanRecorded(t *testing.T) {
	for name, change := range map[string]func(*audit.Draft){
		"an unknown action":       func(d *audit.Draft) { d.Action = auditv1.Event_ACTION_UNSPECIFIED },
		"no resource":             func(d *audit.Draft) { d.Resource = controlv1.Resource_RESOURCE_UNSPECIFIED },
		"no component":            func(d *audit.Draft) { d.Origin.Component = "" },
		"a question not asked":    func(d *audit.Draft) { d.Question = &auditv1.Event_Question{Dataset: "events"} },
		"a target id too long":    func(d *audit.Draft) { d.Target = strings.Repeat("a", audit.MaxTargetIDLength+1) },
		"a state too long":        func(d *audit.Draft) { d.Change.After = strings.Repeat("a", audit.MaxChangeLength+1) },
		"a tenant out of bounds":  func(d *audit.Draft) { d.Tenant = strings.Repeat("t", 1024) },
		"a subject out of bounds": func(d *audit.Draft) { d.Actor.Subject = strings.Repeat("s", audit.MaxSubjectLength+1) },
	} {
		t.Run(name, func(t *testing.T) {
			draft := drafted()
			change(&draft)
			if _, err := draft.Succeeded(); err == nil {
				t.Fatal("recorded an event the audit writer would quarantine")
			}
		})
	}
}

func TestAQuestionIsRecordedWithItsDatasetAndWindow(t *testing.T) {
	draft := drafted()
	draft.Action = auditv1.Event_ACTION_QUESTION_ASKED
	draft.Resource = controlv1.Resource_RESOURCE_EVENTS
	draft.Target, draft.Reason, draft.Change = "", "", audit.Change{}
	draft.Question = &auditv1.Event_Question{
		Dataset: "events",
		Range:   &huntv1.TimeRange{Start: timestamppb.New(occurred.Add(-time.Hour)), End: timestamppb.New(occurred)},
	}
	recorded, err := draft.Succeeded()
	if err != nil {
		t.Fatal(err)
	}
	held := decoded(t, recorded)
	if held.GetChange() != nil || held.GetQuestion().GetDataset() != "events" || !held.GetQuestion().GetRange().GetEnd().AsTime().Equal(occurred) {
		t.Fatalf("recorded the question as %v", held)
	}
}

func TestTheActorsAreTheKindsTheContractNames(t *testing.T) {
	for actor, kind := range map[audit.Actor]auditv1.Event_Actor_Kind{
		audit.Operator("alice", "s"):  auditv1.Event_Actor_KIND_OPERATOR,
		audit.Agent("agent-1"):        auditv1.Event_Actor_KIND_AGENT,
		audit.Platform("control-api"): auditv1.Event_Actor_KIND_PLATFORM,
	} {
		draft := drafted()
		draft.Actor = actor
		recorded, err := draft.Succeeded()
		if err != nil {
			t.Fatal(err)
		}
		if held := decoded(t, recorded).GetActor(); held.GetKind() != kind || held.GetSubject() != actor.Subject {
			t.Fatalf("recorded %v as %v", actor, held)
		}
	}
}
