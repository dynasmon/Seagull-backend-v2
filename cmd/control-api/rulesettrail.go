package main

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/control"
	"github.com/dynasmon/Seagull-backend-v2/internal/ruleset"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
	controlv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/control/v1"
	rulesetv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/ruleset/v1"
)

const (
	maxWitnesses   = 256
	witnessHorizon = 10 * time.Minute
)

type deriving interface {
	Derive(ctx context.Context, action auditv1.Event_Action, records ...audit.Record) (int, error)
}

// The ruleset log is the outbox of its own audit records: every publication and
// activation the log holds is recorded once, under an identifier derived from
// it, by whichever process reads it, so a crash after the log took a ruleset, a
// publish the producer reported failed and the broker kept, and a publication a
// neighbouring replica made all reach the trail. The request that published one
// lends its session and address when this process served it, and only then.
type rulesetTrail struct {
	catalogue *ruleset.Catalogue
	trail     deriving
	logger    *slog.Logger
	every     time.Duration
	now       func() time.Time
	wake      chan struct{}

	mu          sync.Mutex
	witnesses   map[string]witness
	versions    int
	activations int
}

type witness struct {
	actor  audit.Actor
	origin audit.Origin
	lent   time.Time
}

func newRulesetTrail(catalogue *ruleset.Catalogue, trail deriving, logger *slog.Logger, every time.Duration) (*rulesetTrail, error) {
	switch {
	case catalogue == nil:
		return nil, errors.New("a ruleset trail needs the catalogue it records")
	case trail == nil:
		return nil, errors.New("a ruleset trail needs somewhere to record")
	case logger == nil:
		return nil, errors.New("a ruleset trail needs a logger")
	case every <= 0:
		return nil, errors.New("a ruleset trail needs a positive interval")
	}
	return &rulesetTrail{
		catalogue: catalogue,
		trail:     trail,
		logger:    logger,
		every:     every,
		now:       time.Now,
		wake:      make(chan struct{}, 1),
		witnesses: map[string]witness{},
	}, nil
}

func publishedID(id ruleset.ID) string {
	return audit.DerivedID(audit.ActionName(auditv1.Event_ACTION_RULESET_PUBLISHED), string(id))
}

func activatedID(active *rulesetv1.Active) string {
	return audit.DerivedID(audit.ActionName(auditv1.Event_ACTION_RULESET_ACTIVATED), ruleset.ActivationKey(active))
}

func (t *rulesetTrail) lend(id string, draft audit.Draft) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	for held, lent := range t.witnesses {
		if now.Sub(lent.lent) > witnessHorizon || len(t.witnesses) >= maxWitnesses {
			delete(t.witnesses, held)
		}
	}
	t.witnesses[id] = witness{actor: draft.Actor, origin: draft.Origin, lent: now}
}

func (t *rulesetTrail) poke() {
	if t == nil {
		return
	}
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

func (t *rulesetTrail) Name() string { return "ruleset-trail" }

func (t *rulesetTrail) Run(ctx context.Context) error {
	ticker := time.NewTicker(t.every)
	defer ticker.Stop()
	for {
		if err := t.Reconcile(ctx); err != nil && ctx.Err() == nil {
			t.logger.Warn("ruleset_audit_records_unwritten", slog.String("error", err.Error()))
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		case <-t.wake:
		}
	}
}

// What the catalogue gained since the last call, recorded oldest first. The
// catalogue only grows, so where the last call stopped is a count of each list.
func (t *rulesetTrail) Reconcile(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	versions := t.catalogue.Versions()
	if t.versions < len(versions) {
		records := make([]audit.Record, 0, len(versions)-t.versions)
		for _, version := range versions[t.versions:] {
			id := publishedID(version.ID())
			record, err := t.derived(id, version.PublishedBy(), version.PublishedAt(), auditv1.Event_ACTION_RULESET_PUBLISHED,
				string(version.ID()), version.Note(), audit.Change{After: string(version.ID())})
			if err != nil {
				t.logger.Error("ruleset_audit_record_refused", slog.String("ruleset", string(version.ID())), slog.String("error", err.Error()))
				continue
			}
			records = append(records, record)
		}
		if _, err := t.trail.Derive(ctx, auditv1.Event_ACTION_RULESET_PUBLISHED, records...); err != nil {
			return err
		}
		t.forget(records)
		t.versions = len(versions)
	}

	activations := t.catalogue.Activations()
	if t.activations < len(activations) {
		records := make([]audit.Record, 0, len(activations)-t.activations)
		for index := t.activations; index < len(activations); index++ {
			active, replaced := activations[index], ""
			if index > 0 {
				replaced = activations[index-1].GetRulesetId()
			}
			record, err := t.derived(activatedID(active), active.GetActivatedBy(), active.GetActivatedAt().AsTime(),
				auditv1.Event_ACTION_RULESET_ACTIVATED, active.GetRulesetId(), active.GetNote(),
				audit.Change{Before: replaced, After: active.GetRulesetId()})
			if err != nil {
				t.logger.Error("ruleset_audit_record_refused", slog.String("ruleset", active.GetRulesetId()), slog.String("error", err.Error()))
				continue
			}
			records = append(records, record)
		}
		if _, err := t.trail.Derive(ctx, auditv1.Event_ACTION_RULESET_ACTIVATED, records...); err != nil {
			return err
		}
		t.forget(records)
		t.activations = len(activations)
	}
	return nil
}

func (t *rulesetTrail) derived(id, by string, at time.Time, action auditv1.Event_Action, target, note string, change audit.Change) (audit.Record, error) {
	draft := audit.Draft{
		ID:       id,
		Actor:    audit.Operator(by, ""),
		Origin:   audit.Origin{Component: control.Component},
		At:       at,
		Action:   action,
		Resource: controlv1.Resource_RESOURCE_RULESETS,
		Target:   target,
		Reason:   note,
		Change:   change,
	}
	if by == ruleset.Installation {
		draft.Actor = audit.Platform(control.Component)
	}
	if lent, held := t.witnesses[id]; held {
		draft.Actor, draft.Origin = lent.actor, lent.origin
	}
	return draft.Succeeded()
}

func (t *rulesetTrail) forget(records []audit.Record) {
	for _, record := range records {
		delete(t.witnesses, record.EventID)
	}
}
