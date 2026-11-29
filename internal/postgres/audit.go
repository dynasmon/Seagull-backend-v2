package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
)

const (
	auditOutboxTable  = "audit_outbox"
	auditDerivedTable = "audit_derived"
)

const insertAuditRecord = `INSERT INTO audit_outbox (event_id, chain, event)
VALUES ($1, $2, $3)
ON CONFLICT (event_id) DO NOTHING`

type Audit struct {
	store *Store
}

func (s *Store) Audit() *Audit { return &Audit{store: s} }

// For an action that changed nothing this store holds, such as a refusal or a
// session: the records are their own transaction, all of them or none.
func (a *Audit) Record(ctx context.Context, records ...audit.Record) error {
	if len(records) == 0 {
		return nil
	}
	transaction, err := a.store.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin recording %d audit record(s): %w", len(records), err)
	}
	defer func() { _ = transaction.Rollback(ctx) }()

	for _, recorded := range records {
		if _, err := transaction.Exec(ctx, insertAuditRecord, recorded.EventID, recorded.Chain, recorded.Event); err != nil {
			return fmt.Errorf("record audit event %s: %w", recorded.EventID, err)
		}
	}
	if err := transaction.Commit(ctx); err != nil {
		return fmt.Errorf("commit %d audit record(s): %w", len(records), err)
	}
	return nil
}

// The ledger row and the outbox row are one transaction, so an event derived
// from a log is recorded once however often the log is read again, by this
// process or by another one sharing the store.
func (a *Audit) Derive(ctx context.Context, records ...audit.Record) (int, error) {
	if len(records) == 0 {
		return 0, nil
	}
	transaction, err := a.store.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin deriving %d audit record(s): %w", len(records), err)
	}
	defer func() { _ = transaction.Rollback(ctx) }()

	derived := 0
	for _, recorded := range records {
		tag, err := transaction.Exec(ctx,
			`INSERT INTO audit_derived (event_id) VALUES ($1) ON CONFLICT (event_id) DO NOTHING`, recorded.EventID)
		if err != nil {
			return 0, fmt.Errorf("derive audit event %s: %w", recorded.EventID, err)
		}
		if tag.RowsAffected() == 0 {
			continue
		}
		if _, err := transaction.Exec(ctx, insertAuditRecord, recorded.EventID, recorded.Chain, recorded.Event); err != nil {
			return 0, fmt.Errorf("record audit event %s: %w", recorded.EventID, err)
		}
		derived++
	}
	if err := transaction.Commit(ctx); err != nil {
		return 0, fmt.Errorf("commit %d derived audit record(s): %w", len(records), err)
	}
	return derived, nil
}

// Oldest first, with how many are waiting in all.
func (a *Audit) Outstanding(ctx context.Context, limit int) ([]audit.Record, int, error) {
	if limit <= 0 {
		limit = DefaultPageSize
	}
	rows, err := a.store.pool.Query(ctx,
		`SELECT event_id, chain, event, count(*) OVER ()
		 FROM audit_outbox ORDER BY position LIMIT $1`, min(limit, MaxPageSize))
	if err != nil {
		return nil, 0, fmt.Errorf("read the audit records the backbone has not been told: %w", err)
	}
	defer rows.Close()

	var (
		outstanding []audit.Record
		total       int64
	)
	for rows.Next() {
		var recorded audit.Record
		if err := rows.Scan(&recorded.EventID, &recorded.Chain, &recorded.Event, &total); err != nil {
			return nil, 0, fmt.Errorf("read the audit records the backbone has not been told: %w", err)
		}
		outstanding = append(outstanding, recorded)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("read the audit records the backbone has not been told: %w", err)
	}
	return outstanding, int(total), nil
}

// Exactly the records carried: a transaction holding an earlier position may
// commit after a later one was read, so nothing is removed by its position.
func (a *Audit) Announced(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	if _, err := a.store.pool.Exec(ctx, `DELETE FROM audit_outbox WHERE event_id = ANY($1)`, ids); err != nil {
		return fmt.Errorf("record that %d audit record(s) reached the backbone: %w", len(ids), err)
	}
	return nil
}

func recordAudit(ctx context.Context, transaction pgx.Tx, draft audit.Draft) error {
	recorded, err := draft.Succeeded()
	if err != nil {
		return err
	}
	if _, err := transaction.Exec(ctx, insertAuditRecord, recorded.EventID, recorded.Chain, recorded.Event); err != nil {
		return fmt.Errorf("record %s in the audit outbox: %w", audit.ActionName(draft.Action), err)
	}
	return nil
}
