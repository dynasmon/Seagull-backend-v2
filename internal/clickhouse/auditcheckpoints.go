package clickhouse

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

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
// backwards along its sorting key. Of two checkpoints at the newest sequence,
// which only writers that raced leave, the earliest signed is the one the chain
// goes on from, and the smaller signature after that, so every writer agrees.
func (s *AuditStore) Sealed(ctx context.Context, chains []string) (map[string]*auditv1.Checkpoint, error) {
	sealed := make(map[string]*auditv1.Checkpoint, len(chains))
	for chunk := range slices.Chunk(chains, auditReadWidth) {
		if err := s.sealed(ctx, chunk, sealed); err != nil {
			return nil, err
		}
	}
	return sealed, nil
}

func (s *AuditStore) sealed(ctx context.Context, chains []string, sealed map[string]*auditv1.Checkpoint) error {
	reads := make([]string, 0, len(chains))
	arguments := make([]any, 0, len(chains))
	for _, chain := range chains {
		reads = append(reads, "(SELECT "+strings.Join(auditCheckpointColumns, ", ")+" FROM "+auditCheckpointsTable+
			" WHERE chain = ? ORDER BY sequence DESC, signed_at, signature LIMIT 1)")
		arguments = append(arguments, chain)
	}
	rows, err := s.connection.Query(ctx, strings.Join(reads, " UNION ALL "), arguments...)
	if err != nil {
		return fmt.Errorf("read where the audit chains were sealed: %w", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var (
			checkpoint                       auditv1.Checkpoint
			digest, previous, key, signature string
			signedAt                         time.Time
		)
		if err := rows.Scan(&checkpoint.Chain, &checkpoint.Sequence, &digest, &checkpoint.PrunedThrough, &signedAt, &previous, &key, &signature); err != nil {
			return fmt.Errorf("read where the audit chains were sealed: %w", err)
		}
		checkpoint.Digest, checkpoint.Previous = []byte(digest), []byte(previous)
		checkpoint.KeyId, checkpoint.Signature = []byte(key), []byte(signature)
		checkpoint.SignedAt = timestamppb.New(signedAt)
		sealed[checkpoint.GetChain()] = &checkpoint
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read where the audit chains were sealed: %w", err)
	}
	return nil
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
