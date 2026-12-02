package auditstore_test

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/auditstore"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
)

func (m *memory) Newest(ctx context.Context, chain string) (*auditv1.Checkpoint, error) {
	sealed, err := m.Sealed(ctx, []string{chain})
	return sealed[chain], err
}

func (m *memory) Head(_ context.Context, chain string) (uint64, error) {
	var head uint64
	for _, row := range m.rows {
		if row.Chain == chain {
			head = max(head, row.Sequence)
		}
	}
	return head, nil
}

func stored(one, other *auditv1.Checkpoint) int {
	return cmp.Or(
		cmp.Compare(one.GetSequence(), other.GetSequence()),
		one.GetSignedAt().AsTime().Compare(other.GetSignedAt().AsTime()),
		bytes.Compare(one.GetSignature(), other.GetSignature()),
	)
}

func (m *memory) Before(_ context.Context, chain string, at audit.Position, limit int) ([]*auditv1.Checkpoint, error) {
	bound := &auditv1.Checkpoint{Sequence: at.Sequence, SignedAt: timestamppb.New(at.SignedAt), Signature: at.Signature}
	var before []*auditv1.Checkpoint
	for _, checkpoint := range m.checkpoints {
		if checkpoint.GetChain() == chain && stored(checkpoint, bound) < 0 {
			before = append(before, checkpoint)
		}
	}
	slices.SortFunc(before, func(one, other *auditv1.Checkpoint) int { return stored(other, one) })
	return before[:min(limit, len(before))], nil
}

func (m *memory) Entries(_ context.Context, chain string, after, through uint64) ([]*auditv1.Entry, error) {
	var entries []*auditv1.Entry
	for _, row := range m.rows {
		if row.Chain == chain && row.Sequence > after && row.Sequence <= through {
			entries = append(entries, &auditv1.Entry{Event: row.Event, Chain: row.Chain, Sequence: row.Sequence, Previous: row.Previous, Digest: row.Digest})
		}
	}
	slices.SortStableFunc(entries, func(one, other *auditv1.Entry) int { return cmp.Compare(one.GetSequence(), other.GetSequence()) })
	return entries, nil
}

func (m *memory) Checkpoints(_ context.Context, chain string, after, through uint64) ([]*auditv1.Checkpoint, error) {
	var checkpoints []*auditv1.Checkpoint
	for _, checkpoint := range m.checkpoints {
		if checkpoint.GetChain() == chain && checkpoint.GetSequence() > after && checkpoint.GetSequence() <= through {
			checkpoints = append(checkpoints, checkpoint)
		}
	}
	slices.SortFunc(checkpoints, stored)
	return checkpoints, nil
}

func (m *memory) Chains(context.Context) ([]string, error) {
	var chains []string
	for _, row := range m.rows {
		chains = append(chains, row.Chain)
	}
	slices.Sort(chains)
	return slices.Compact(chains), nil
}

func (m *memory) PrunedSince(_ context.Context, chain string, through uint64) (time.Time, error) {
	var since time.Time
	for _, checkpoint := range m.checkpoints {
		signed := checkpoint.GetSignedAt().AsTime()
		if checkpoint.GetChain() == chain && checkpoint.GetPrunedThrough() >= through && (since.IsZero() || signed.Before(since)) {
			since = signed
		}
	}
	return since, nil
}

func (m *memory) Prune(_ context.Context, chain string, through uint64) (uint64, error) {
	before := len(m.rows)
	m.rows = slices.DeleteFunc(m.rows, func(row auditstore.Row) bool { return row.Chain == chain && row.Sequence <= through })
	m.checkpoints = slices.DeleteFunc(m.checkpoints, func(checkpoint *auditv1.Checkpoint) bool {
		return checkpoint.GetChain() == chain && checkpoint.GetSequence() < through
	})
	return uint64(before - len(m.rows)), nil
}

type keeping struct {
	t        *testing.T
	store    *memory
	clock    time.Time
	offset   int64
	keeper   *auditstore.Keeper
	registry *metrics.Registry
}

const retention = 36 * time.Hour

func newKeeping(t *testing.T) *keeping {
	t.Helper()
	k := &keeping{t: t, store: &memory{}, clock: sealing, registry: metrics.New("test")}
	keeper, err := auditstore.NewKeeper(auditstore.KeeperOptions{
		Store:       k.store,
		Metrics:     auditstore.NewMetrics(k.registry),
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		SigningKey:  signingKey,
		Now:         func() time.Time { return k.clock },
		Interval:    time.Hour,
		Retention:   retention,
		PageRecords: 3,
		Timeout:     time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	k.keeper = keeper
	return k
}

// One batch of events per chain, chained and sealed by the writer at the
// keeper's clock, which then moves on by a day.
func (k *keeping) day(chains ...string) {
	k.t.Helper()
	var batch []auditstore.Record
	for _, chain := range chains {
		for range 4 {
			k.offset++
			partition := int32(len(chain))
			batch = append(batch, at(k.t, partition, k.offset, recorded(eventID(k.offset), chain)))
		}
	}
	now := k.clock
	if err := writerAt(k.t, delivered{batches: [][]auditstore.Record{batch}}, k.store, &quarantined{}, metrics.New("test"),
		func() time.Time { return now }).Run(context.Background()); err != nil {
		k.t.Fatal(err)
	}
	k.clock = k.clock.Add(24 * time.Hour)
}

func eventID(offset int64) string { return fmt.Sprintf("%032x", offset) }

func (k *keeping) pass() int {
	k.t.Helper()
	return k.keeper.Pass(context.Background())
}

func (k *keeping) entries(chain string) []uint64 {
	var held []uint64
	for _, row := range k.store.rows {
		if row.Chain == chain {
			held = append(held, row.Sequence)
		}
	}
	slices.Sort(held)
	return held
}

func TestTheKeeperFindsAnIntactTrailIntactAndAnAlteredOneBroken(t *testing.T) {
	k := newKeeping(t)
	k.day("tenant-a", "tenant-b", "")
	k.day("tenant-a", "tenant-b")

	if broken := k.pass(); broken != 0 {
		t.Fatalf("an intact trail reads %d broken chains", broken)
	}
	if intact := counted(t, k.registry, `seagull_auditstore_verifications_total{outcome="intact"}`); intact != 3 {
		t.Fatalf("%v chains verified intact, want 3", intact)
	}

	for index, row := range k.store.rows {
		if row.Chain == "tenant-b" && row.Sequence == 7 {
			k.store.rows[index].Event = []byte("an event that never happened")
		}
	}
	if broken := k.pass(); broken != 1 {
		t.Fatalf("a trail with one altered entry reads %d broken chains", broken)
	}
	if gauge := counted(t, k.registry, "seagull_auditstore_broken_chains"); gauge != 1 {
		t.Fatalf("the broken chains gauge reads %v", gauge)
	}
}

func TestARangePastItsRetentionIsSealedThenRemovedOnceTheSealSettled(t *testing.T) {
	k := newKeeping(t)
	k.day("tenant-a")
	k.day("tenant-a")
	k.day("tenant-a")
	sealedBefore := len(k.store.checkpoints)

	k.clock = k.clock.Add(-23 * time.Hour)
	if broken := k.pass(); broken != 0 {
		t.Fatalf("the trail reads %d broken chains", broken)
	}
	if len(k.store.checkpoints) != sealedBefore+1 {
		t.Fatalf("%d checkpoints after the pass, want the %d the writer sealed and one sealing the pruned range", len(k.store.checkpoints), sealedBefore)
	}
	newest, _ := k.store.Newest(context.Background(), "tenant-a")
	if newest.GetPrunedThrough() != 4 || newest.GetSequence() != 12 {
		t.Fatalf("the newest checkpoint is at %d pruned through %d, want at 12 pruned through the first day's 4", newest.GetSequence(), newest.GetPrunedThrough())
	}
	if held := k.entries("tenant-a"); len(held) != 12 {
		t.Fatalf("a range sealed this pass was removed already: %v", held)
	}

	k.clock = k.clock.Add(30 * time.Minute)
	k.pass()
	if held := k.entries("tenant-a"); len(held) != 12 {
		t.Fatalf("a range removed before its seal settled: %v", held)
	}

	k.clock = k.clock.Add(time.Hour)
	if broken := k.pass(); broken != 0 {
		t.Fatalf("the pruned trail reads %d broken chains", broken)
	}
	if held := k.entries("tenant-a"); !slices.Equal(held, []uint64{5, 6, 7, 8, 9, 10, 11, 12}) {
		t.Fatalf("the chain holds %v after its first day was pruned", held)
	}
	if removed := counted(t, k.registry, "seagull_auditstore_pruned_entries_total"); removed != 4 {
		t.Fatalf("%v entries counted removed, want 4", removed)
	}
	for _, checkpoint := range k.store.checkpoints {
		if checkpoint.GetSequence() < 4 {
			t.Fatalf("a checkpoint at %d outlived the range pruned through 4", checkpoint.GetSequence())
		}
	}

	k.day("tenant-a")
	newest, _ = k.store.Newest(context.Background(), "tenant-a")
	if newest.GetSequence() != 16 || newest.GetPrunedThrough() != 4 {
		t.Fatalf("the writer sealed at %d pruned through %d, want 16 still pruned through 4", newest.GetSequence(), newest.GetPrunedThrough())
	}
	if broken := k.pass(); broken != 0 {
		t.Fatalf("the pruned chain extended by the writer reads %d broken chains", broken)
	}
}

func TestABrokenChainIsNeverPruned(t *testing.T) {
	k := newKeeping(t)
	k.day("tenant-a")
	k.day("tenant-a")
	k.day("tenant-a")
	k.store.rows[1].Event = []byte("an event that never happened")
	sealedBefore := len(k.store.checkpoints)

	for range 3 {
		if broken := k.pass(); broken != 1 {
			t.Fatalf("the altered chain reads %d broken chains", broken)
		}
		k.clock = k.clock.Add(48 * time.Hour)
	}
	if len(k.store.checkpoints) != sealedBefore || len(k.entries("tenant-a")) != 12 {
		t.Fatal("a chain that did not verify was sealed or pruned, hiding what was altered")
	}
}

func TestTheNewestEntryOfAQuietChainIsNeverPruned(t *testing.T) {
	k := newKeeping(t)
	k.day("tenant-a")
	k.clock = k.clock.Add(400 * 24 * time.Hour)
	for range 2 {
		k.pass()
		k.clock = k.clock.Add(2 * time.Hour)
	}
	if held := k.entries("tenant-a"); len(held) != 4 {
		t.Fatalf("a quiet chain sealed once holds %v after its retention", held)
	}
}

// A keeper whose clock is behind the writer's still signs the range it prunes
// after the checkpoint it follows.
func TestARangeIsSealedAfterTheCheckpointItFollowsWhateverTheClockSays(t *testing.T) {
	k := newKeeping(t)
	k.day("tenant-a")
	k.day("tenant-a")
	k.day("tenant-a")
	followed, _ := k.store.Newest(context.Background(), "tenant-a")

	k.clock = followed.GetSignedAt().AsTime().Add(-time.Hour)
	k.pass()
	sealed, _ := k.store.Newest(context.Background(), "tenant-a")
	if sealed.GetPrunedThrough() == 0 {
		t.Fatal("nothing was sealed as pruned")
	}
	if !sealed.GetSignedAt().AsTime().After(followed.GetSignedAt().AsTime()) {
		t.Fatalf("the range was sealed at %v, before the checkpoint it follows, at %v",
			sealed.GetSignedAt().AsTime(), followed.GetSignedAt().AsTime())
	}
}

type unreadable struct{ *memory }

func (unreadable) Entries(context.Context, string, uint64, uint64) ([]*auditv1.Entry, error) {
	return nil, errors.New("the store is unavailable")
}

// A chain the store could not be read for is counted as unverified, never as
// broken: the gauge an operator is paged on is evidence of tampering alone.
func TestAChainThatCouldNotBeReadIsUnverifiedAndNotBroken(t *testing.T) {
	k := newKeeping(t)
	k.day("tenant-a")
	registry := metrics.New("test")
	keeper, err := auditstore.NewKeeper(auditstore.KeeperOptions{
		Store: unreadable{k.store}, Metrics: auditstore.NewMetrics(registry), Logger: slog.New(slog.DiscardHandler),
		SigningKey: signingKey, Now: func() time.Time { return k.clock },
		Interval: time.Hour, Retention: retention, PageRecords: 3, Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if broken := keeper.Pass(context.Background()); broken != 0 {
		t.Fatalf("a chain that could not be read was counted among %d broken", broken)
	}
	if failed := counted(t, registry, `seagull_auditstore_verifications_total{outcome="failed"}`); failed != 1 {
		t.Fatalf("%v verifications counted failed, want 1", failed)
	}
}

func TestAKeeperKeepsAChainLongerThanAPrunedRangeSettles(t *testing.T) {
	_, err := auditstore.NewKeeper(auditstore.KeeperOptions{
		Store:       &memory{},
		Metrics:     auditstore.NewMetrics(metrics.New("test")),
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		SigningKey:  signingKey,
		Interval:    time.Hour,
		Retention:   time.Minute,
		PageRecords: 1,
		Timeout:     time.Second,
	})
	if err == nil {
		t.Fatal("a keeper whose retention is shorter than a seal settles was built")
	}
}
