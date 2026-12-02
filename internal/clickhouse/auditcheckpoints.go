package clickhouse

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
)

const auditCheckpointsTable = "audit_checkpoints"

// The contract's fields, in its order and nothing beside them: a checkpoint is
// kept exactly as it was signed, so reading one back verifies it.
var auditCheckpointColumns = []string{
	"chain",
	"sequence",
	"digest",
	"pruned_through",
	"signed_at",
	"previous",
	"key_id",
	"signature",
}

func auditCheckpointValues(checkpoint *auditv1.Checkpoint) []any {
	return []any{
		checkpoint.GetChain(),
		checkpoint.GetSequence(),
		checkpoint.GetDigest(),
		checkpoint.GetPrunedThrough(),
		checkpoint.GetSignedAt().AsTime(),
		checkpoint.GetPrevious(),
		checkpoint.GetKeyId(),
		checkpoint.GetSignature(),
	}
}

func (s *AuditStore) AppendCheckpoints(ctx context.Context, checkpoints []*auditv1.Checkpoint) error {
	if len(checkpoints) == 0 {
		return nil
	}
	batch, err := s.connection.PrepareBatch(ctx, s.sealing)
	if err != nil {
		return fmt.Errorf("open a batch on %s: %w", auditCheckpointsTable, err)
	}
	for _, checkpoint := range checkpoints {
		if err := batch.Append(auditCheckpointValues(checkpoint)...); err != nil {
			_ = batch.Abort()
			return fmt.Errorf("add the checkpoint at %d of a chain to the batch: %w", checkpoint.GetSequence(), err)
		}
	}
	if err := batch.Send(); err != nil {
		return fmt.Errorf("write %d rows to %s: %w", len(checkpoints), auditCheckpointsTable, err)
	}
	return nil
}

// One read per chain, each fixing the chain so the store reads the end of it
// backwards along its sorting key.
func (s *AuditStore) Sealed(ctx context.Context, chains []string) (map[string]*auditv1.Checkpoint, error) {
	sealed := make(map[string]*auditv1.Checkpoint, len(chains))
	for chunk := range slices.Chunk(chains, auditReadWidth) {
		reads := make([]string, 0, len(chunk))
		arguments := make([]any, 0, len(chunk))
		for _, chain := range chunk {
			reads = append(reads, "(SELECT "+strings.Join(auditCheckpointColumns, ", ")+" FROM "+auditCheckpointsTable+
				" WHERE chain = ?"+newestCheckpoint+")")
			arguments = append(arguments, chain)
		}
		checkpoints, err := readCheckpoints(ctx, s.connection, strings.Join(reads, " UNION ALL "), arguments...)
		if err != nil {
			return nil, fmt.Errorf("read where the audit chains were sealed: %w", err)
		}
		for _, checkpoint := range checkpoints {
			sealed[checkpoint.GetChain()] = checkpoint
		}
	}
	return sealed, nil
}

// The chains whose entries a retention may remove: every chain the trail holds,
// and when the range it prunes was first sealed, so a range is removed only
// once no writer can still be sealing the chain from a checkpoint before it.
func (s *AuditStore) Chains(ctx context.Context) ([]string, error) {
	rows, err := s.connection.Query(ctx, "SELECT DISTINCT chain FROM "+auditEntriesTable+" ORDER BY chain")
	if err != nil {
		return nil, fmt.Errorf("read the chains of the audit trail: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var chains []string
	for rows.Next() {
		var chain string
		if err := rows.Scan(&chain); err != nil {
			return nil, fmt.Errorf("read the chains of the audit trail: %w", err)
		}
		chains = append(chains, chain)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the chains of the audit trail: %w", err)
	}
	return chains, nil
}

func (s *AuditStore) PrunedSince(ctx context.Context, chain string, through uint64) (time.Time, error) {
	var since time.Time
	if err := s.connection.QueryRow(ctx, "SELECT min(signed_at) FROM "+auditCheckpointsTable+
		" WHERE chain = ? AND pruned_through >= ?", chain, through).Scan(&since); err != nil {
		return time.Time{}, fmt.Errorf("read when audit chain %q was pruned through %d: %w", chain, through, err)
	}
	return since, nil
}

// Removes the entries of a chain up to and including the one it was pruned
// through, and the checkpoints before that one, which holds the digest the
// rest of the chain is verified from. It answers how many entries it removed;
// a chain with nothing left to remove is not written to.
func (s *AuditStore) Prune(ctx context.Context, chain string, through uint64) (uint64, error) {
	var entries, checkpoints uint64
	if err := s.connection.QueryRow(ctx, "SELECT (SELECT count() FROM "+auditEntriesTable+" WHERE chain = ? AND sequence <= ?),"+
		" (SELECT count() FROM "+auditCheckpointsTable+" WHERE chain = ? AND sequence < ?)",
		chain, through, chain, through).Scan(&entries, &checkpoints); err != nil {
		return 0, fmt.Errorf("count what audit chain %q holds through %d: %w", chain, through, err)
	}
	if entries > 0 {
		if err := s.connection.Exec(ctx, "DELETE FROM "+auditEntriesTable+" WHERE chain = ? AND sequence <= ?", chain, through); err != nil {
			return 0, fmt.Errorf("remove the entries of audit chain %q through %d: %w", chain, through, err)
		}
	}
	if checkpoints > 0 {
		if err := s.connection.Exec(ctx, "DELETE FROM "+auditCheckpointsTable+" WHERE chain = ? AND sequence < ?", chain, through); err != nil {
			return 0, fmt.Errorf("remove the checkpoints of audit chain %q before %d: %w", chain, through, err)
		}
	}
	return entries, nil
}

func auditCheckpointsAgreeWithSchema() error {
	declared, err := declaredColumns(auditCheckpointsTable)
	if err != nil {
		return err
	}
	if !slices.Equal(declared, auditCheckpointColumns) {
		return fmt.Errorf("the store writes %d columns of %s and the migrated schema defines %d: %s versus %s",
			len(auditCheckpointColumns), auditCheckpointsTable, len(declared), strings.Join(auditCheckpointColumns, ", "), strings.Join(declared, ", "))
	}
	if values := len(auditCheckpointValues(&auditv1.Checkpoint{})); values != len(auditCheckpointColumns) {
		return fmt.Errorf("the store names %d columns of %s and supplies %d values", len(auditCheckpointColumns), auditCheckpointsTable, values)
	}
	return nil
}
