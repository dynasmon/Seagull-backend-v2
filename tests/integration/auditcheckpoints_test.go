//go:build integration

package integration_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
)

// What a verifier reads of a chain's checkpoints: every row in the order of its
// sequence and then of its signing, a row written twice by a retried insert
// being one checkpoint.
func storedCheckpoints(t *testing.T, connection driver.Conn, chain string) []*auditv1.Checkpoint {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rows, err := connection.Query(ctx,
		"SELECT sequence, digest, pruned_through, signed_at, previous, key_id, signature FROM audit_checkpoints"+
			" WHERE chain = ? ORDER BY sequence, signed_at, signature", chain)
	if err != nil {
		t.Fatalf("read the checkpoints of %q: %v", chain, err)
	}
	defer func() { _ = rows.Close() }()
	var checkpoints []*auditv1.Checkpoint
	for rows.Next() {
		var (
			checkpoint                       = &auditv1.Checkpoint{Chain: chain}
			digest, previous, key, signature string
			signedAt                         time.Time
		)
		if err := rows.Scan(&checkpoint.Sequence, &digest, &checkpoint.PrunedThrough, &signedAt, &previous, &key, &signature); err != nil {
			t.Fatalf("read the checkpoints of %q: %v", chain, err)
		}
		checkpoint.Digest, checkpoint.Previous, checkpoint.KeyId, checkpoint.Signature = []byte(digest), []byte(previous), []byte(key), []byte(signature)
		checkpoint.SignedAt = timestamppb.New(signedAt)
		if last := len(checkpoints) - 1; last >= 0 && proto.Equal(checkpoints[last], checkpoint) {
			continue
		}
		checkpoints = append(checkpoints, checkpoint)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read the checkpoints of %q: %v", chain, err)
	}
	return checkpoints
}

func checkpointRows(t *testing.T, connection driver.Conn) uint64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var rows uint64
	if err := connection.QueryRow(ctx, "SELECT count() FROM audit_checkpoints").Scan(&rows); err != nil {
		t.Fatalf("count the audit checkpoints: %v", err)
	}
	return rows
}

func TestTheAuditWriterSealsEachChainItMovesAndAReplaySealsNothing(t *testing.T) {
	addresses := brokers(t)
	store, connection := ownAuditStore(t, storeAddress(t))
	owner := tenant(t)

	topic := temporaryTopic(t, addresses)
	quarantineTopic := temporaryTopic(t, addresses)
	var records []*kgo.Record
	for index := range 7 {
		records = append(records, keyed(t, owner, auditEvent(fmt.Sprintf("%02x", index), owner)))
	}
	records = append(records, keyed(t, "", auditEvent("f0", "")), keyed(t, "", auditEvent("f1", "")))
	publishAudit(t, addresses, topic, records...)
	chainAudit(t, addresses, topic, quarantineTopic, store, int64(len(records)))

	public := auditSigningKey.Public().(ed25519.PublicKey)
	for chain, length := range map[string]uint64{owner: 7, "": 2} {
		chainedIDs(t, connection, chain, length)
		entries := storedChain(t, connection, chain)
		checkpoints := storedCheckpoints(t, connection, chain)
		if len(checkpoints) == 0 {
			t.Fatalf("chain %q was never sealed", chain)
		}
		var previous []byte
		for _, checkpoint := range checkpoints {
			if err := audit.VerifyCheckpoint(checkpoint, public, previous); err != nil {
				t.Fatalf("the checkpoint of %q at %d, read back from the store, does not verify: %v", chain, checkpoint.GetSequence(), err)
			}
			if !bytes.Equal(checkpoint.GetDigest(), entries[checkpoint.GetSequence()-1].GetDigest()) {
				t.Fatalf("the checkpoint of %q at %d seals another digest than the chain holds there", chain, checkpoint.GetSequence())
			}
			digest, err := audit.CheckpointDigest(checkpoint)
			if err != nil {
				t.Fatal(err)
			}
			previous = digest
		}
		if newest := checkpoints[len(checkpoints)-1]; newest.GetSequence() != length {
			t.Errorf("chain %q stands at %d and its newest checkpoint at %d", chain, length, newest.GetSequence())
		}
	}

	sealed := checkpointRows(t, connection)
	chainAudit(t, addresses, topic, quarantineTopic, store, int64(len(records)))
	if rows := checkpointRows(t, connection); rows != sealed {
		t.Errorf("reading the topic again sealed %d checkpoints over the %d the store held", rows-sealed, sealed)
	}
}

func TestTheAuditStoreKeepsACheckpointAsItWasSignedAndAnswersEachChainsNewest(t *testing.T) {
	store, connection := ownAuditStore(t, storeAddress(t))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	signedAt := time.Date(2026, time.November, 28, 10, 0, 0, 123_456_789, time.UTC)
	seal := func(chain string, sequence uint64, previous []byte, at time.Time) *auditv1.Checkpoint {
		t.Helper()
		head := bytes.Repeat([]byte{byte(sequence)}, 32)
		checkpoint, err := audit.Seal(audit.Chain{Name: chain, Sequence: sequence, Head: head}, 0, previous, at, auditSigningKey)
		if err != nil {
			t.Fatal(err)
		}
		return checkpoint
	}
	digest := func(checkpoint *auditv1.Checkpoint) []byte {
		t.Helper()
		sum, err := audit.CheckpointDigest(checkpoint)
		if err != nil {
			t.Fatal(err)
		}
		return sum
	}
	first := seal("tenant-a", 2, nil, signedAt)
	second := seal("tenant-a", 3, digest(first), signedAt.Add(time.Second))
	platform := seal("", 1, nil, signedAt)
	for range 2 {
		if err := store.AppendCheckpoints(ctx, []*auditv1.Checkpoint{first, second, platform}); err != nil {
			t.Fatalf("append the checkpoints: %v", err)
		}
	}
	if held := checkpointRows(t, connection); held != 3 {
		t.Errorf("an insert retried with the same checkpoints left %d rows, want 3", held)
	}

	sealed, err := store.Sealed(ctx, []string{"tenant-a", "", "tenant-unknown"})
	if err != nil {
		t.Fatalf("read where the chains were sealed: %v", err)
	}
	if !proto.Equal(sealed["tenant-a"], second) {
		t.Errorf("tenant-a was last sealed by %v, want %v", sealed["tenant-a"], second)
	}
	if err := audit.VerifyCheckpoint(sealed["tenant-a"], auditSigningKey.Public().(ed25519.PublicKey), digest(first)); err != nil {
		t.Errorf("a checkpoint read back from the store does not verify: %v", err)
	}
	if !proto.Equal(sealed[""], platform) || len(sealed) != 2 {
		t.Errorf("the store answered %v", sealed)
	}

	later := seal("tenant-a", 3, digest(first), signedAt.Add(2*time.Second))
	earlier := seal("tenant-a", 3, digest(first), signedAt.Add(500*time.Millisecond))
	for _, rival := range []struct {
		checkpoint *auditv1.Checkpoint
		newest     *auditv1.Checkpoint
	}{{later, second}, {earlier, earlier}} {
		if err := store.AppendCheckpoints(ctx, []*auditv1.Checkpoint{rival.checkpoint}); err != nil {
			t.Fatalf("append a rival checkpoint: %v", err)
		}
		sealed, err := store.Sealed(ctx, []string{"tenant-a"})
		if err != nil {
			t.Fatalf("read where the chains were sealed: %v", err)
		}
		if !proto.Equal(sealed["tenant-a"], rival.newest) {
			t.Errorf("of two checkpoints at the newest sequence the chain goes on from the one signed at %v, want the earliest, at %v",
				sealed["tenant-a"].GetSignedAt().AsTime(), rival.newest.GetSignedAt().AsTime())
		}
	}

	wide := []string{"tenant-a", ""}
	for index := range 300 {
		wide = append(wide, fmt.Sprintf("tenant-absent-%03d", index))
	}
	if sealed, err := store.Sealed(ctx, wide); err != nil || len(sealed) != 2 || sealed["tenant-a"].GetSequence() != 3 {
		t.Errorf("asked about %d chains at once, the store answered %v (%v)", len(wide), sealed, err)
	}
	var kept []uint64
	for _, checkpoint := range storedCheckpoints(t, connection, "tenant-a") {
		kept = append(kept, checkpoint.GetSequence())
	}
	if !slices.Equal(kept, []uint64{2, 3, 3, 3}) {
		t.Errorf("tenant-a holds checkpoints at %v: rival checkpoints are kept, never merged away", kept)
	}
}
