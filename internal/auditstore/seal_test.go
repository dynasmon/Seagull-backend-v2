package auditstore_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/auditstore"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
)

// The checkpoints of a chain in the order they landed, each held to the
// writer's key, to the checkpoint that landed before it and to the entry it
// seals.
func sealedBy(t *testing.T, store *memory, chain string) []*auditv1.Checkpoint {
	t.Helper()
	var (
		landed   []*auditv1.Checkpoint
		previous []byte
	)
	for _, checkpoint := range store.checkpoints {
		if checkpoint.GetChain() != chain {
			continue
		}
		if err := audit.VerifyCheckpoint(checkpoint, signingKey.Public().(ed25519.PublicKey), previous); err != nil {
			t.Fatalf("the checkpoint of %q at %d does not follow the one before it: %v", chain, checkpoint.GetSequence(), err)
		}
		if !store.holds(chain, checkpoint.GetSequence(), checkpoint.GetDigest()) {
			t.Fatalf("the checkpoint of %q at %d seals an entry the chain does not hold", chain, checkpoint.GetSequence())
		}
		digest, err := audit.CheckpointDigest(checkpoint)
		if err != nil {
			t.Fatal(err)
		}
		landed, previous = append(landed, checkpoint), digest
	}
	return landed
}

func sequences(checkpoints []*auditv1.Checkpoint) []uint64 {
	sealed := make([]uint64, 0, len(checkpoints))
	for _, checkpoint := range checkpoints {
		sealed = append(sealed, checkpoint.GetSequence())
	}
	return sealed
}

// Runs the writer on one batch until it has refused it twice as diverged, and
// stops it: a batch that is never decided on is retried for as long as the
// writer runs.
func stalls(t *testing.T, store auditstore.Store, batch []auditstore.Record) *metrics.Registry {
	t.Helper()
	registry := metrics.New("test")
	stalled := writer(t, delivered{batches: [][]auditstore.Record{batch}}, store, &quarantined{}, registry)
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- stalled.Run(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for counted(t, registry, `seagull_auditstore_batches_total{outcome="diverged"}`) < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-stopped; !errors.Is(err, context.Canceled) {
		t.Fatalf("the writer stopped with %v", err)
	}
	if got := counted(t, registry, `seagull_auditstore_batches_total{outcome="diverged"}`); got < 2 {
		t.Fatalf("the batch was refused as diverged %v times, want at least 2", got)
	}
	return registry
}

func TestEveryBatchEndsWithTheChainsItMovedSealedByTheWritersKey(t *testing.T) {
	store := &memory{}
	registry := run(t, store, &quarantined{},
		[]auditstore.Record{at(t, 0, 0, recorded("a1", "tenant-a")), at(t, 0, 1, recorded("b1", "tenant-b")), at(t, 0, 2, recorded("a2", "tenant-a"))},
		[]auditstore.Record{at(t, 0, 3, recorded("a3", "tenant-a"))},
	)

	if len(store.unheld) > 0 {
		t.Errorf("checkpoints landed before the entries they seal: %v", store.unheld)
	}
	sealedA := sealedBy(t, store, "tenant-a")
	if got := sequences(sealedA); !slices.Equal(got, []uint64{2, 3}) {
		t.Fatalf("tenant-a was sealed at %v, want where each batch left it: 2, then 3", got)
	}
	if got := sequences(sealedBy(t, store, "tenant-b")); !slices.Equal(got, []uint64{1}) {
		t.Errorf("tenant-b was sealed at %v, want 1", got)
	}
	if first := sealedA[0]; !first.GetSignedAt().AsTime().Equal(sealing) || first.GetPrunedThrough() != 0 {
		t.Errorf("the first checkpoint was signed at %v, pruned through %d", first.GetSignedAt().AsTime(), first.GetPrunedThrough())
	}
	if got := counted(t, registry, "seagull_auditstore_checkpoints_total"); got != 3 {
		t.Errorf("%v checkpoints were counted, want 3", got)
	}
}

func TestABatchThatMovesNoChainSealsNothing(t *testing.T) {
	store := &memory{}
	batch := []auditstore.Record{at(t, 0, 0, recorded("a1", "tenant-a")), at(t, 0, 1, recorded("a2", "tenant-a"))}
	run(t, store, &quarantined{}, batch, batch, batch[1:])

	if got := sequences(sealedBy(t, store, "tenant-a")); !slices.Equal(got, []uint64{2}) {
		t.Errorf("a batch delivered three times was sealed at %v", got)
	}
}

func TestAWriterThatStoppedBeforeSealingSealsWhenTheBatchArrivesAgain(t *testing.T) {
	store := &memory{failCheckpoints: 1}
	registry := run(t, store, &quarantined{}, []auditstore.Record{at(t, 0, 0, recorded("a1", "tenant-a")), at(t, 0, 1, recorded("a2", "tenant-a"))})

	verified(t, store, "tenant-a", 2)
	if got := sequences(sealedBy(t, store, "tenant-a")); !slices.Equal(got, []uint64{2}) {
		t.Errorf("a batch whose checkpoint failed was sealed at %v", got)
	}
	if store.appended != 1 {
		t.Errorf("the entries were appended %d times", store.appended)
	}
	if got := counted(t, registry, `seagull_auditstore_batches_total{outcome="retried"}`); got != 1 {
		t.Errorf("%v retries were counted, want 1", got)
	}
}

func TestAChainTheStoreHoldsBehindItsSealIsNotExtended(t *testing.T) {
	store := &memory{}
	run(t, store, &quarantined{}, []auditstore.Record{
		at(t, 0, 0, recorded("a1", "tenant-a")), at(t, 0, 1, recorded("a2", "tenant-a")), at(t, 0, 2, recorded("a3", "tenant-a")),
	})
	store.rows = store.rows[:1]

	stalls(t, store, []auditstore.Record{at(t, 0, 3, recorded("a4", "tenant-a"))})
	if len(store.rows) != 1 || len(store.checkpoints) != 1 {
		t.Errorf("a chain whose sealed tail was removed was extended: %d entries, %d checkpoints", len(store.rows), len(store.checkpoints))
	}
}

func TestAChainBehindItsSealIsNotExtendedPastItByOtherRecords(t *testing.T) {
	store := &memory{}
	run(t, store, &quarantined{}, []auditstore.Record{
		at(t, 0, 0, recorded("a1", "tenant-a")), at(t, 0, 1, recorded("a2", "tenant-a")), at(t, 0, 2, recorded("a3", "tenant-a")),
	})
	store.rows = store.rows[:1]

	stalls(t, store, []auditstore.Record{
		at(t, 0, 3, recorded("a4", "tenant-a")), at(t, 0, 4, recorded("a5", "tenant-a")), at(t, 0, 5, recorded("a6", "tenant-a")),
	})
	if len(store.rows) != 1 || len(store.checkpoints) != 1 {
		t.Errorf("records that were never sealed were chained over the sealed sequences: %d entries, %d checkpoints", len(store.rows), len(store.checkpoints))
	}
}

func TestAChainTheStoreHoldsApartFromItsSealIsNotExtended(t *testing.T) {
	store := &memory{}
	run(t, store, &quarantined{}, []auditstore.Record{at(t, 0, 0, recorded("a1", "tenant-a")), at(t, 0, 1, recorded("a2", "tenant-a"))})
	store.rows[1].Digest = bytes.Repeat([]byte{0xee}, 32)

	stalls(t, store, []auditstore.Record{at(t, 0, 2, recorded("a3", "tenant-a"))})
	if len(store.rows) != 2 || len(store.checkpoints) != 1 {
		t.Errorf("a chain whose sealed entry was replaced was extended: %d entries, %d checkpoints", len(store.rows), len(store.checkpoints))
	}
}

func TestReadingTheTopicAgainRestoresARemovedTailAndGoesOnPastItsSeal(t *testing.T) {
	records := []auditstore.Record{
		at(t, 0, 0, recorded("a1", "tenant-a")), at(t, 0, 1, recorded("a2", "tenant-a")), at(t, 0, 2, recorded("a3", "tenant-a")),
	}
	original := &memory{}
	run(t, original, &quarantined{}, records)

	store := &memory{rows: slices.Clone(original.rows[:1]), checkpoints: slices.Clone(original.checkpoints)}
	run(t, store, &quarantined{}, append(slices.Clone(records[1:]), at(t, 0, 3, recorded("a4", "tenant-a"))))

	if entries := verified(t, store, "tenant-a", 4); !equalEntries(entries[:3], original.chain("tenant-a")) {
		t.Error("the entries read again from the topic differ from the ones removed")
	}
	if got := sequences(sealedBy(t, store, "tenant-a")); !slices.Equal(got, []uint64{3, 4}) {
		t.Errorf("the restored chain was sealed at %v, want 3, then 4", got)
	}
}

func TestASealIsNeverSignedBeforeTheOneItFollows(t *testing.T) {
	store := &memory{}
	times := []time.Time{sealing, sealing.Add(-time.Hour)}
	clock := func() time.Time {
		now := times[0]
		if len(times) > 1 {
			times = times[1:]
		}
		return now
	}
	source := delivered{batches: [][]auditstore.Record{
		{at(t, 0, 0, recorded("a1", "tenant-a"))},
		{at(t, 0, 1, recorded("a2", "tenant-a"))},
	}}
	if err := writerAt(t, source, store, &quarantined{}, metrics.New("test"), clock).Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	sealed := sealedBy(t, store, "tenant-a")
	if len(sealed) != 2 || !sealed[1].GetSignedAt().AsTime().Equal(sealing) {
		t.Errorf("after the clock went back an hour the chain was sealed at %v", sealed)
	}
}

// A writer that lost its partition seals the batch it was deciding when its
// insert lands, after its successor sealed part of the same records: both seals
// are true, and the chain goes on from the newest.
func TestTwoWritersOnOnePartitionLeaveTrueSealsAndTheChainGoesOnFromTheNewest(t *testing.T) {
	var records []auditstore.Record
	for index := range 6 {
		records = append(records, at(t, 1, int64(index), recorded(fmt.Sprintf("%02x", index), "tenant-a")))
	}
	shared := &memory{}
	run(t, shared, &quarantined{}, records[:2])

	late := &heldBack{memory: shared}
	run(t, late, &quarantined{}, records[2:5])
	run(t, shared, &quarantined{}, records[2:4])
	shared.rows = append(shared.rows, late.pending...)
	shared.checkpoints = append(shared.checkpoints, late.pendingCheckpoints...)
	registry := run(t, shared, &quarantined{}, records[4:])

	verified(t, shared, "tenant-a", 6)
	digests := map[uint64][]byte{}
	for _, checkpoint := range shared.checkpoints {
		if err := audit.VerifyCheckpoint(checkpoint, signingKey.Public().(ed25519.PublicKey), checkpoint.GetPrevious()); err != nil {
			t.Fatalf("the checkpoint at %d is not the writer's: %v", checkpoint.GetSequence(), err)
		}
		if !shared.holds("tenant-a", checkpoint.GetSequence(), checkpoint.GetDigest()) {
			t.Fatalf("the checkpoint at %d seals an entry the chain does not hold", checkpoint.GetSequence())
		}
		digest, err := audit.CheckpointDigest(checkpoint)
		if err != nil {
			t.Fatal(err)
		}
		digests[checkpoint.GetSequence()] = digest
	}
	if got := sequences(shared.checkpoints); !slices.Equal(got, []uint64{2, 4, 5, 6}) {
		t.Fatalf("the two writers sealed at %v, want 2, 4 and 5, then 6", got)
	}
	if newest := shared.checkpoints[3]; !bytes.Equal(newest.GetPrevious(), digests[5]) {
		t.Errorf("the chain was sealed at 6 after another checkpoint than the newest, the one at 5")
	}
	if got := counted(t, registry, `seagull_auditstore_batches_total{outcome="diverged"}`); got != 0 {
		t.Errorf("a seal left by a writer that lost its partition was taken as divergence %v times", got)
	}
}

func TestASealCarriesHowMuchOfTheChainWasPruned(t *testing.T) {
	store := &memory{}
	run(t, store, &quarantined{}, []auditstore.Record{at(t, 0, 0, recorded("a1", "tenant-a")), at(t, 0, 1, recorded("a2", "tenant-a"))})
	pruned, err := audit.Seal(audit.Chain{Name: "tenant-a", Sequence: 2, Head: store.chain("tenant-a")[1].GetDigest()}, 1, nil, sealing, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	store.checkpoints = []*auditv1.Checkpoint{pruned}

	run(t, store, &quarantined{}, []auditstore.Record{at(t, 0, 2, recorded("a3", "tenant-a"))})
	sealed := sealedBy(t, store, "tenant-a")
	if len(sealed) != 2 || sealed[1].GetPrunedThrough() != 1 {
		t.Errorf("a chain pruned through 1 was sealed again as pruned through %d", sealed[len(sealed)-1].GetPrunedThrough())
	}
}

func TestASealThatLandsWhileTheChainIsReadIsNotTakenForDivergence(t *testing.T) {
	var records []auditstore.Record
	for index := range 5 {
		records = append(records, at(t, 0, int64(index), recorded(fmt.Sprintf("%02x", index), "tenant-a")))
	}
	ahead := &memory{}
	run(t, ahead, &quarantined{}, records[:2], records[2:])

	store := &memory{rows: slices.Clone(ahead.rows[:2]), checkpoints: slices.Clone(ahead.checkpoints[:1])}
	store.afterHeads = func(m *memory) {
		m.rows = append(m.rows, ahead.rows[2:]...)
		m.checkpoints = append(m.checkpoints, ahead.checkpoints[1:]...)
	}
	registry := run(t, store, &quarantined{}, records[2:4])

	if got := counted(t, registry, `seagull_auditstore_batches_total{outcome="diverged"}`); got != 0 {
		t.Errorf("another writer's seal that landed while the chain was read was taken for divergence %v times", got)
	}
	verified(t, store, "tenant-a", 5)
}

func TestAWriterNeedsAKeyToSealWith(t *testing.T) {
	for name, key := range map[string]ed25519.PrivateKey{"no key": nil, "a seed": signingKey.Seed()} {
		_, err := auditstore.NewWriter(auditstore.WriterOptions{
			Source:        delivered{},
			Store:         &memory{},
			Quarantine:    &quarantined{},
			Metrics:       auditstore.NewMetrics(metrics.New("test")),
			Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
			SigningKey:    key,
			WriteTimeout:  time.Second,
			RetryDelay:    time.Millisecond,
			MaxRetryDelay: time.Millisecond,
		})
		if err == nil {
			t.Errorf("a writer was built with %s to sign with", name)
		}
	}
}
