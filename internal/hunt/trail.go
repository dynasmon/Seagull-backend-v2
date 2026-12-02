package hunt

import (
	"context"
	"net/http"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/httpx"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
	controlv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/control/v1"
	huntv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/hunt/v1"
)

const (
	Component       = "query-api"
	CodeUnrecorded  = "question_not_recorded"
	retryUnrecorded = "5"
)

// Where the read plane records what it was asked. It owns no relational store,
// so the record goes to the audit topic itself and an answer leaves only once
// the backbone holds it.
type Trail interface {
	Publish(ctx context.Context, records ...audit.Record) error
}

var askedOf = map[Dataset]controlv1.Resource{
	Events:         controlv1.Resource_RESOURCE_EVENTS,
	Detections:     controlv1.Resource_RESOURCE_DETECTIONS,
	Assets:         controlv1.Resource_RESOURCE_INVENTORY,
	Items:          controlv1.Resource_RESOURCE_INVENTORY,
	Findings:       controlv1.Resource_RESOURCE_VULNERABILITIES,
	FindingHistory: controlv1.Resource_RESOURCE_VULNERABILITIES,
	Assessments:    controlv1.Resource_RESOURCE_VULNERABILITIES,
	Advisories:     controlv1.Resource_RESOURCE_VULNERABILITIES,

	AuditEntries:      controlv1.Resource_RESOURCE_AUDIT,
	AuditCheckpoints:  controlv1.Resource_RESOURCE_AUDIT,
	AuditVerification: controlv1.Resource_RESOURCE_AUDIT,
}

func (h *Handler) drafted(r *http.Request, caller string, at time.Time, action auditv1.Event_Action) audit.Draft {
	return audit.Draft{
		Actor:    audit.Operator(caller, ""),
		Origin:   audit.Origin{Component: Component, Request: httpx.RequestID(r.Context()), Address: r.RemoteAddr},
		At:       at,
		Action:   action,
		Resource: askedOf[h.dataset],
	}
}

// One event on the chain of every tenant the question was asked within, so no
// tenant's chain names another; an advisory is intelligence of no tenant and is
// asked on the platform's, and a question of the audit trail on each chain it
// read. A listing reads what the platform holds now, so its window is the
// instant it was asked.
func (h *Handler) asked(r *http.Request, caller string, scope Scope, question proto.Message) ([]audit.Record, error) {
	at := h.now()
	window := &huntv1.TimeRange{Start: timestamppb.New(at), End: timestamppb.New(at)}
	tenants := scope.Tenants()
	switch asked := question.(type) {
	case *huntv1.Query:
		window = asked.GetRange()
	case *auditv1.AuditQuery:
		window = asked.GetRange()
		chains, err := chainsWithin(scope, asked.GetChains())
		if err != nil {
			return nil, err
		}
		tenants = chains
	case *auditv1.CheckpointQuery:
		tenants = []string{asked.GetChain()}
	case *auditv1.VerificationQuery:
		tenants = []string{asked.GetChain()}
	}
	draft := h.drafted(r, caller, at, auditv1.Event_ACTION_QUESTION_ASKED)
	draft.Question = &auditv1.Event_Question{Dataset: string(h.dataset), Range: window}

	if h.dataset == Advisories {
		tenants = []string{""}
	}
	records := make([]audit.Record, 0, len(tenants))
	for _, tenant := range tenants {
		draft.Tenant = tenant
		recorded, err := draft.Succeeded()
		if err != nil {
			return nil, err
		}
		records = append(records, recorded)
	}
	return records, nil
}

func (h *Handler) recordDenial(r *http.Request, caller, code string) {
	if caller == "" {
		return
	}
	recorded, err := h.drafted(r, caller, h.now(), auditv1.Event_ACTION_PERMISSION_DENIED).Denied(code)
	if err == nil {
		err = h.trail.Publish(r.Context(), recorded)
	}
	h.metrics.recorded(err, 1)
}
