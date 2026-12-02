package clickhouse

import (
	"context"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/hunt"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
)

// The trail is read newest first by when its events occurred, across the
// chains a question holds, and resumes after the last entry a page carried:
// its instant, its chain and its sequence. Two rows at one sequence are both
// listed, since one of them is evidence; a verification tells which.
func (h *Hunter) AuditEntries(ctx context.Context, asked hunt.AuditQuestion) (*auditv1.AuditPage, []string, error) {
	chains, window := asked.Chains(), asked.Range()
	conditions := []string{
		"chain IN (" + placeholders(len(chains)) + ")",
		"occurred_at >= " + instantPlaceholder,
		"occurred_at < " + instantPlaceholder,
	}
	arguments := append(valuesOf(chains), window.Start.UnixMilli(), window.End.UnixMilli())
	for _, filter := range []struct {
		column string
		values []string
	}{{"action", asked.Actions()}, {"actor_subject", asked.Actors()}, {"target_id", asked.Targets()}} {
		if len(filter.values) > 0 {
			conditions = append(conditions, filter.column+" IN ("+placeholders(len(filter.values))+")")
			arguments = append(arguments, valuesOf(filter.values)...)
		}
	}
	if after := asked.After(); len(after) > 0 {
		at, sequence, err := auditPosition(after)
		if err != nil {
			return nil, nil, err
		}
		conditions = append(conditions, "(toUnixTimestamp64Milli(occurred_at), chain, sequence) < (?, ?, ?)")
		arguments = append(arguments, at, after[1], sequence)
	}

	rows, err := h.connection.Query(budgeted(ctx, asked.Timeout(), asked.MaxRowsRead()),
		"SELECT chain, sequence, previous, digest, event, toUnixTimestamp64Milli(occurred_at) FROM "+auditEntriesTable+
			" WHERE "+strings.Join(conditions, " AND ")+
			" ORDER BY occurred_at DESC, chain DESC, sequence DESC LIMIT "+strconv.Itoa(asked.Limit()), arguments...)
	if err != nil {
		return nil, nil, fmt.Errorf("list the audit trail: %w", err)
	}
	defer func() { _ = rows.Close() }()

	page := &auditv1.AuditPage{}
	var last []string
	for rows.Next() {
		var (
			entry                   auditv1.Entry
			previous, digest, event string
			occurred                int64
		)
		if err := rows.Scan(&entry.Chain, &entry.Sequence, &previous, &digest, &event, &occurred); err != nil {
			return nil, nil, fmt.Errorf("list the audit trail: %w", err)
		}
		entry.Previous, entry.Digest, entry.Event = []byte(previous), []byte(digest), []byte(event)
		page.Entries = append(page.Entries, &entry)
		last = []string{strconv.FormatInt(occurred, 10), entry.GetChain(), strconv.FormatUint(entry.GetSequence(), 10)}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("list the audit trail: %w", err)
	}
	return page, last, nil
}

func auditPosition(after []string) (int64, uint64, error) {
	if len(after) != 3 {
		return 0, 0, fmt.Errorf("a position in the audit trail names %d values and an entry is named by 3", len(after))
	}
	at, err := strconv.ParseInt(after[0], 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("a position in the audit trail names no instant: %w", err)
	}
	sequence, err := strconv.ParseUint(after[2], 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("a position in the audit trail names no sequence: %w", err)
	}
	return at, sequence, nil
}

func (h *Hunter) AuditCheckpoints(ctx context.Context, asked hunt.CheckpointQuestion) (*auditv1.CheckpointPage, []string, error) {
	condition := "WHERE chain = ?"
	arguments := []any{asked.Chain()}
	if after := asked.After(); len(after) > 0 {
		if len(after) != 3 {
			return nil, nil, fmt.Errorf("a position among checkpoints names %d values and a checkpoint is named by 3", len(after))
		}
		sequence, err := strconv.ParseUint(after[0], 10, 64)
		if err != nil {
			return nil, nil, fmt.Errorf("a position among checkpoints names no sequence: %w", err)
		}
		signed, err := strconv.ParseInt(after[1], 10, 64)
		if err != nil {
			return nil, nil, fmt.Errorf("a position among checkpoints names no instant: %w", err)
		}
		condition += " AND sequence <= ? AND (sequence, toUnixTimestamp64Nano(signed_at), signature) < (?, ?, toFixedString(unhex(?), 64))"
		arguments = append(arguments, sequence, sequence, signed, after[2])
	}
	checkpoints, err := readCheckpoints(budgeted(ctx, asked.Timeout(), asked.MaxRowsRead()), h.connection,
		"SELECT "+strings.Join(auditCheckpointColumns, ", ")+" FROM "+auditCheckpointsTable+" "+condition+
			" ORDER BY sequence DESC, signed_at DESC, signature DESC LIMIT "+strconv.Itoa(asked.Limit()), arguments...)
	if err != nil {
		return nil, nil, err
	}
	page := &auditv1.CheckpointPage{Checkpoints: checkpoints}
	var last []string
	if len(checkpoints) > 0 {
		at := audit.PositionOf(checkpoints[len(checkpoints)-1])
		last = []string{strconv.FormatUint(at.Sequence, 10), strconv.FormatInt(at.SignedAt.UnixNano(), 10), hex.EncodeToString(at.Signature)}
	}
	return page, last, nil
}

func (h *Hunter) AuditChain(asked hunt.VerificationQuestion) audit.ChainReader {
	return auditChains{connection: h.connection, rows: asked.MaxRowsRead(), timeout: asked.Timeout()}
}
