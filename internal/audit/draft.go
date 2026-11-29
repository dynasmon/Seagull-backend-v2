package audit

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
	controlv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/control/v1"
)

var ErrUnattributed = errors.New("an audited action names who did it and when, or it is not done")

type Actor struct {
	Kind    auditv1.Event_Actor_Kind
	Subject string
	Session string
}

func Operator(subject, session string) Actor {
	return Actor{Kind: auditv1.Event_Actor_KIND_OPERATOR, Subject: subject, Session: session}
}

func Agent(id string) Actor { return Actor{Kind: auditv1.Event_Actor_KIND_AGENT, Subject: id} }

func Platform(component string) Actor {
	return Actor{Kind: auditv1.Event_Actor_KIND_PLATFORM, Subject: component}
}

type Origin struct {
	Component string
	Request   string
	Address   string
}

type Change struct {
	Before string
	After  string
}

// What the component that decided an action knows of it. A store completes what
// it learns under the row it holds, such as the tenant and the state before and
// after, and writes the record in the transaction that makes the change.
type Draft struct {
	ID       string
	Actor    Actor
	Origin   Origin
	At       time.Time
	Action   auditv1.Event_Action
	Resource controlv1.Resource
	Target   string
	Tenant   string
	Reason   string
	Change   Change
	Question *auditv1.Event_Question
}

// An event as its component publishes it: encoded once, so the bytes an outbox
// keeps are the bytes the audit writer chains.
type Record struct {
	EventID string
	Chain   string
	At      time.Time
	Event   []byte
}

func (d Draft) Succeeded() (Record, error) { return d.write(auditv1.Event_OUTCOME_SUCCEEDED, "") }

func (d Draft) Failed(code string) (Record, error) {
	return d.write(auditv1.Event_OUTCOME_FAILED, code)
}

func (d Draft) Denied(code string) (Record, error) {
	return d.write(auditv1.Event_OUTCOME_DENIED, code)
}

func (d Draft) write(outcome auditv1.Event_Outcome, code string) (Record, error) {
	if d.Actor.Subject == "" || d.At.IsZero() {
		return Record{}, ErrUnattributed
	}
	id := d.ID
	if id == "" {
		drawn, err := randomID()
		if err != nil {
			return Record{}, err
		}
		id = drawn
	}

	at := d.At.UTC()
	recorded := &auditv1.Event{
		SchemaVersion: SchemaVersion,
		EventId:       id,
		TenantId:      d.Tenant,
		OccurredAt:    timestamppb.New(at),
		Actor:         &auditv1.Event_Actor{Kind: d.Actor.Kind, Subject: d.Actor.Subject, SessionId: d.Actor.Session},
		Action:        d.Action,
		Target:        &auditv1.Event_Target{Resource: d.Resource, Id: d.Target},
		Outcome:       outcome,
		Code:          code,
		Reason:        cut(d.Reason, MaxReasonLength),
		Origin: &auditv1.Event_Origin{
			Component: d.Origin.Component,
			RequestId: d.Origin.Request,
			Address:   cut(d.Origin.Address, MaxAddressLength),
		},
		Question: d.Question,
	}
	if d.Change != (Change{}) {
		recorded.Change = &auditv1.Event_Change{Before: d.Change.Before, After: d.Change.After}
	}
	if err := Validate(recorded); err != nil {
		return Record{}, fmt.Errorf("record %s: %w", ActionName(d.Action), err)
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(recorded)
	if err != nil {
		return Record{}, fmt.Errorf("encode %s: %w", ActionName(d.Action), err)
	}
	return Record{EventID: id, Chain: d.Tenant, At: at, Event: encoded}, nil
}

// An identifier derived from what is recorded, so recording it again names the
// same event and the audit writer chains it once.
func DerivedID(parts ...string) string {
	digest := sha256.New()
	digest.Write([]byte("seagull.audit.v1.Event"))
	for _, part := range parts {
		fmt.Fprintf(digest, "%d:%s", len(part), part)
	}
	return hex.EncodeToString(digest.Sum(nil))
}

func randomID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("draw an audit event identifier: %w", err)
	}
	return hex.EncodeToString(raw), nil
}

func cut(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	const mark = "…"
	end := limit - len(mark)
	for end > 0 && !utf8.RuneStart(value[end]) {
		end--
	}
	return value[:end] + mark
}
