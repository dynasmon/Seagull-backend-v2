package clickhouse

import (
	"context"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
)

// The newest checkpoint is the one every writer goes on from and the one a
// verification starts at: the highest sequence, then the one that carries the
// most pruned (a retention seals the range it prunes at the sequence the chain
// was already sealed at), then the earliest signed and the smaller signature,
// which only writers that raced over one batch leave to choose between.
const newestCheckpoint = " ORDER BY sequence DESC, pruned_through DESC, signed_at, signature LIMIT 1"

// The reads a verification makes of one chain, shared by the writer that
// verifies before it prunes and the read plane that verifies when asked. Every
// read fixes the chain and a range of its sorting key. A signature is bound as
// hex and an instant as nanoseconds, so neither depends on how a driver would
// write a binary string or a time into a statement.
type auditChains struct {
	connection driver.Conn
	rows       uint64
	timeout    time.Duration
}

func (c auditChains) bounded(ctx context.Context) context.Context {
	if c.rows == 0 {
		return ctx
	}
	return budgeted(ctx, c.timeout, c.rows)
}

func (c auditChains) Newest(ctx context.Context, chain string) (*auditv1.Checkpoint, error) {
	checkpoints, err := c.read(ctx, "WHERE chain = ?"+newestCheckpoint, chain)
	if err != nil || len(checkpoints) == 0 {
		return nil, err
	}
	return checkpoints[0], nil
}

func (c auditChains) Head(ctx context.Context, chain string) (uint64, error) {
	rows, err := c.connection.Query(c.bounded(ctx),
		"SELECT sequence FROM "+auditEntriesTable+" WHERE chain = ? ORDER BY sequence DESC LIMIT 1", chain)
	if err != nil {
		return 0, fmt.Errorf("read where audit chain %q stands: %w", chain, err)
	}
	defer func() { _ = rows.Close() }()
	var head uint64
	for rows.Next() {
		if err := rows.Scan(&head); err != nil {
			return 0, fmt.Errorf("read where audit chain %q stands: %w", chain, err)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("read where audit chain %q stands: %w", chain, err)
	}
	return head, nil
}

func (c auditChains) Before(ctx context.Context, chain string, at audit.Position, limit int) ([]*auditv1.Checkpoint, error) {
	return c.read(ctx, "WHERE chain = ? AND sequence <= ?"+
		" AND (sequence, toUnixTimestamp64Nano(signed_at), signature) < (?, ?, toFixedString(unhex(?), 64))"+
		" ORDER BY sequence DESC, signed_at DESC, signature DESC LIMIT "+strconv.Itoa(limit),
		chain, at.Sequence, at.Sequence, at.SignedAt.UnixNano(), hex.EncodeToString(at.Signature))
}

func (c auditChains) Checkpoints(ctx context.Context, chain string, after, through uint64) ([]*auditv1.Checkpoint, error) {
	return c.read(ctx, "WHERE chain = ? AND sequence > ? AND sequence <= ? ORDER BY sequence, signed_at, signature",
		chain, after, through)
}

func (c auditChains) Entries(ctx context.Context, chain string, after, through uint64) ([]*auditv1.Entry, error) {
	rows, err := c.connection.Query(c.bounded(ctx),
		"SELECT chain, sequence, previous, digest, event FROM "+auditEntriesTable+
			" WHERE chain = ? AND sequence > ? AND sequence <= ? ORDER BY sequence, digest", chain, after, through)
	if err != nil {
		return nil, fmt.Errorf("read the entries of audit chain %q: %w", chain, err)
	}
	defer func() { _ = rows.Close() }()
	var entries []*auditv1.Entry
	for rows.Next() {
		var (
			entry                   auditv1.Entry
			previous, digest, event string
		)
		if err := rows.Scan(&entry.Chain, &entry.Sequence, &previous, &digest, &event); err != nil {
			return nil, fmt.Errorf("read the entries of audit chain %q: %w", chain, err)
		}
		entry.Previous, entry.Digest, entry.Event = []byte(previous), []byte(digest), []byte(event)
		entries = append(entries, &entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the entries of audit chain %q: %w", chain, err)
	}
	return entries, nil
}

func (c auditChains) read(ctx context.Context, condition string, arguments ...any) ([]*auditv1.Checkpoint, error) {
	return readCheckpoints(c.bounded(ctx), c.connection,
		"SELECT "+strings.Join(auditCheckpointColumns, ", ")+" FROM "+auditCheckpointsTable+" "+condition, arguments...)
}

func readCheckpoints(ctx context.Context, connection driver.Conn, statement string, arguments ...any) ([]*auditv1.Checkpoint, error) {
	rows, err := connection.Query(ctx, statement, arguments...)
	if err != nil {
		return nil, fmt.Errorf("read the checkpoints of the audit trail: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var checkpoints []*auditv1.Checkpoint
	for rows.Next() {
		var (
			checkpoint                       auditv1.Checkpoint
			digest, previous, key, signature string
			signedAt                         time.Time
		)
		if err := rows.Scan(&checkpoint.Chain, &checkpoint.Sequence, &digest, &checkpoint.PrunedThrough, &signedAt, &previous, &key, &signature); err != nil {
			return nil, fmt.Errorf("read the checkpoints of the audit trail: %w", err)
		}
		checkpoint.Digest, checkpoint.Previous = []byte(digest), []byte(previous)
		checkpoint.KeyId, checkpoint.Signature = []byte(key), []byte(signature)
		checkpoint.SignedAt = timestamppb.New(signedAt)
		checkpoints = append(checkpoints, &checkpoint)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the checkpoints of the audit trail: %w", err)
	}
	return checkpoints, nil
}
