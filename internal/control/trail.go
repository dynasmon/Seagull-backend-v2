package control

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/httpx"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
	controlv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/control/v1"
)

const Component = "control-api"

// Where the control plane keeps the record of what it decided until the audit
// topic holds it. A store that changes something writes its record in the same
// transaction; what changes nothing a store holds is recorded here alone.
type AuditOutbox interface {
	Record(ctx context.Context, records ...audit.Record) error
	Derive(ctx context.Context, records ...audit.Record) (int, error)
	Outstanding(ctx context.Context, limit int) ([]audit.Record, int, error)
	Announced(ctx context.Context, ids []string) error
}

type AuditTopic interface {
	Publish(ctx context.Context, records ...audit.Record) error
}

type TrailOptions struct {
	Outbox  AuditOutbox
	Topic   AuditTopic
	Metrics *Metrics
	Logger  *slog.Logger
	Every   time.Duration
	Batch   int
}

// What the control plane records and what carries it to the audit topic: one
// record it cannot carry stops the sweep, because the records go oldest first,
// and a record carried twice, by a crash before its row left or by two replicas,
// is chained once by the audit writer, which knows every event by its id.
type Trail struct {
	outbox  AuditOutbox
	topic   AuditTopic
	metrics *Metrics
	logger  *slog.Logger
	every   time.Duration
	batch   int
	wake    chan struct{}
}

func NewTrail(options TrailOptions) (*Trail, error) {
	switch {
	case options.Outbox == nil:
		return nil, errors.New("an audit trail needs an outbox to keep its records in")
	case options.Topic == nil:
		return nil, errors.New("an audit trail needs the topic its records are carried to")
	case options.Metrics == nil:
		return nil, errors.New("an audit trail needs metrics")
	case options.Logger == nil:
		return nil, errors.New("an audit trail needs a logger")
	case options.Every <= 0:
		return nil, errors.New("an audit trail needs a positive interval")
	case options.Batch <= 0:
		return nil, errors.New("an audit trail needs a positive batch ceiling")
	}
	return &Trail{
		outbox:  options.Outbox,
		topic:   options.Topic,
		metrics: options.Metrics,
		logger:  options.Logger,
		every:   options.Every,
		batch:   options.Batch,
		wake:    make(chan struct{}, 1),
	}, nil
}

func (t *Trail) Name() string { return "audit-announcer" }

func (t *Trail) Run(ctx context.Context) error {
	ticker := time.NewTicker(t.every)
	defer ticker.Stop()

	t.Sweep(ctx)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		case <-t.wake:
		}
		t.Sweep(ctx)
	}
}

func (t *Trail) Sweep(ctx context.Context) {
	carried := ""
	for ctx.Err() == nil {
		outstanding, total, err := t.outbox.Outstanding(ctx, t.batch)
		if err != nil {
			t.logger.Warn("audit_records_unreadable", slog.String("error", err.Error()))
			return
		}
		t.metrics.auditOutstanding(total)
		if len(outstanding) == 0 {
			return
		}
		if outstanding[0].EventID == carried {
			t.logger.Warn("audit_records_not_cleared", slog.Int("records", len(outstanding)), slog.String("first", carried))
			return
		}
		carried = outstanding[0].EventID
		if err := t.topic.Publish(ctx, outstanding...); err != nil {
			t.metrics.auditAnnounced("refused", len(outstanding))
			t.logger.Warn("audit_records_not_published",
				slog.Int("records", len(outstanding)),
				slog.String("first", outstanding[0].EventID),
				slog.String("error", err.Error()),
			)
			return
		}
		ids := make([]string, 0, len(outstanding))
		for _, record := range outstanding {
			ids = append(ids, record.EventID)
		}
		if err := t.outbox.Announced(ctx, ids); err != nil {
			t.metrics.auditAnnounced("unrecorded", len(outstanding))
			t.logger.Warn("audit_records_not_cleared", slog.Int("records", len(ids)), slog.String("error", err.Error()))
			return
		}
		t.metrics.auditAnnounced("published", len(outstanding))
		t.metrics.auditOutstanding(total - len(outstanding))
		if len(outstanding) < t.batch {
			return
		}
	}
}

func (t *Trail) Record(ctx context.Context, action auditv1.Event_Action, records ...audit.Record) error {
	if err := t.outbox.Record(ctx, records...); err != nil {
		t.metrics.audit(audit.ActionName(action), "unwritten", len(records))
		return err
	}
	t.Recorded(action, len(records))
	return nil
}

func (t *Trail) Derive(ctx context.Context, action auditv1.Event_Action, records ...audit.Record) (int, error) {
	derived, err := t.outbox.Derive(ctx, records...)
	if err != nil {
		t.metrics.audit(audit.ActionName(action), "unwritten", len(records))
		return 0, err
	}
	if derived > 0 {
		t.Recorded(action, derived)
	}
	return derived, nil
}

func (t *Trail) Recorded(action auditv1.Event_Action, records int) {
	t.metrics.audit(audit.ActionName(action), "recorded", records)
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

func (t *Trail) Refused(ctx context.Context, draft audit.Draft, code string) error {
	return t.write(ctx, draft, code, draft.Denied)
}

func (t *Trail) Failed(ctx context.Context, draft audit.Draft, code string) error {
	return t.write(ctx, draft, code, draft.Failed)
}

func (t *Trail) Succeeded(ctx context.Context, draft audit.Draft) error {
	return t.write(ctx, draft, "", func(string) (audit.Record, error) { return draft.Succeeded() })
}

func (t *Trail) write(ctx context.Context, draft audit.Draft, code string, outcome func(string) (audit.Record, error)) error {
	recorded, err := outcome(code)
	if err == nil {
		err = t.Record(ctx, draft.Action, recorded)
	}
	if err != nil {
		t.logger.ErrorContext(ctx, "audit_record_unwritten",
			slog.String("action", audit.ActionName(draft.Action)),
			slog.String("code", code),
			slog.String("error", err.Error()),
		)
	}
	return err
}

func Origin(r *http.Request) audit.Origin {
	return audit.Origin{Component: Component, Request: httpx.RequestID(r.Context()), Address: r.RemoteAddr}
}

func (s *Server) drafted(r *http.Request, caller Caller, at time.Time, action auditv1.Event_Action, resource controlv1.Resource, target, reason string) audit.Draft {
	return audit.Draft{
		Actor:    audit.Operator(caller.Subject, caller.Session.ID()),
		Origin:   Origin(r),
		At:       at,
		Action:   action,
		Resource: resource,
		Target:   target,
		Reason:   reason,
	}
}

// A refusal names the tenant it was about only when the caller holds it, so no
// caller makes a chain by naming a tenant: anything else goes on the platform's.
func (s *Server) deny(w http.ResponseWriter, r *http.Request, caller Caller, draft audit.Draft, tenant string, status int, code, detail string) {
	draft.Action = auditv1.Event_ACTION_PERMISSION_DENIED
	if caller.Grant.Within(tenant) {
		draft.Tenant = tenant
	}
	_ = s.trail.Refused(r.Context(), draft, code)
	Refuse(w, status, code, detail)
}

// A revocation is never held back by the audit store: the session ends first,
// and a record that cannot be written is logged and counted where it failed.
func (s *Server) revoked(r *http.Request, draft audit.Draft, ended int) {
	if ended > 0 {
		_ = s.trail.Succeeded(r.Context(), draft)
	}
}
