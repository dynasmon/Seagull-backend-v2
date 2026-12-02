//go:build integration

package integration_test

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/auditstore"
	"github.com/dynasmon/Seagull-backend-v2/internal/clickhouse"
	"github.com/dynasmon/Seagull-backend-v2/internal/hunt"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
)

// A chain as the audit writer leaves it: one batch of four entries a day, each
// sealed when it was written, at an instant with nanoseconds the store keeps.
type sealedDays struct {
	t      *testing.T
	writer *clickhouse.AuditStore
	chain  audit.Chain
	newest []byte
	start  time.Time
	days   int
}

func (d *sealedDays) day() {
	d.t.Helper()
	ctx, at := grantContext(d.t), d.start.Add(time.Duration(d.days)*24*time.Hour)
	var rows []auditstore.Row
	for index := range 4 {
		entry, next, err := d.chain.Append(fmt.Appendf(nil, "event %d of day %d", index, d.days))
		if err != nil {
			d.t.Fatal(err)
		}
		d.chain = next
		rows = append(rows, auditstore.Row{
			Chain: entry.GetChain(), Sequence: entry.GetSequence(), Previous: entry.GetPrevious(), Digest: entry.GetDigest(),
			EventID: fmt.Sprintf("%032x", entry.GetSequence()), OccurredAt: at.Add(time.Duration(index) * time.Minute),
			Action: "ACTION_QUESTION_ASKED", ActorSubject: "auditor", TargetID: "trail",
			LogOffset: int64(entry.GetSequence()), Event: entry.GetEvent(),
		})
	}
	if err := d.writer.Append(ctx, rows); err != nil {
		d.t.Fatalf("append day %d: %v", d.days, err)
	}
	checkpoint, err := audit.Seal(d.chain, 0, d.newest, at.Add(5*time.Minute+123_456_789), auditSigningKey)
	if err != nil {
		d.t.Fatal(err)
	}
	if d.newest, err = audit.CheckpointDigest(checkpoint); err != nil {
		d.t.Fatal(err)
	}
	if err := d.writer.AppendCheckpoints(ctx, []*auditv1.Checkpoint{checkpoint}); err != nil {
		d.t.Fatalf("seal day %d: %v", d.days, err)
	}
	d.days++
}

// The last page of a verification, and the first entry any of its pages read.
func verifiedThroughTheReadPlane(t *testing.T, auditor *hunt.Auditor, scope hunt.Scope, chain string) (*auditv1.Verification, uint64) {
	t.Helper()
	asked := &auditv1.VerificationQuery{Chain: chain, Limit: 2}
	var first uint64
	for range 50 {
		page, err := auditor.Verification(grantContext(t), scope, asked)
		if err != nil {
			t.Fatalf("verify %q: %v", chain, err)
		}
		if first == 0 {
			first = page.GetFirstSequence()
		}
		if page.GetNextCursor() == "" {
			return page, first
		}
		asked.Cursor = page.GetNextCursor()
	}
	t.Fatalf("the verification of %q never ended", chain)
	return nil, 0
}

// The audit writer seals a range past its retention and removes it once the
// seal settled, as itself; the read plane, as itself, then lists what is left
// and verifies it from the checkpoint the range was pruned through, page by
// page, and both find a second entry at one sequence.
func TestARetainedChainIsPrunedByTheAuditWriterAndVerifiedByTheReadPlane(t *testing.T) {
	store := principalStore(t, storeAddress(t))
	writer, err := clickhouse.NewAuditStore(store.as(clickhouse.AuditWriter))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })
	verified(t, writer)

	owner := tenant(t)
	start := time.Now().UTC().Add(-10 * 24 * time.Hour).Truncate(time.Hour)
	days := &sealedDays{t: t, writer: writer, chain: audit.Chain{Name: owner}, start: start}
	for range 3 {
		days.day()
	}

	clock := start.Add(2*24*time.Hour + time.Hour)
	registry := metrics.New("keeping")
	keeper, err := auditstore.NewKeeper(auditstore.KeeperOptions{
		Store: writer, Metrics: auditstore.NewMetrics(registry), Logger: slog.New(slog.DiscardHandler),
		SigningKey: auditSigningKey, Now: func() time.Time { return clock },
		Interval: time.Hour, Retention: 36 * time.Hour, PageRecords: 2, Timeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if broken := keeper.Pass(context.Background()); broken != 0 {
		t.Fatalf("an intact chain read as %d broken", broken)
	}
	newest, err := writer.Newest(grantContext(t), owner)
	if err != nil || newest.GetSequence() != 12 || newest.GetPrunedThrough() != 4 {
		t.Fatalf("the newest checkpoint is %v (%v), want one at 12 pruned through the first day's 4", newest, err)
	}
	if held := auditRows(t, store.admin); held != 12 {
		t.Fatalf("%d entries left by the pass that sealed the range, want all 12 until the seal settled", held)
	}

	clock = clock.Add(2 * time.Hour)
	if broken := keeper.Pass(context.Background()); broken != 0 {
		t.Fatalf("the sealed chain read as %d broken", broken)
	}
	if held := auditRows(t, store.admin); held != 8 {
		t.Fatalf("%d entries left once the range settled, want the 8 after it", held)
	}

	reader, err := clickhouse.NewHunter(store.as(clickhouse.QueryAPI))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	verified(t, reader)
	auditor, err := hunt.NewAuditor(hunt.AuditorOptions{
		Trail: reader, Compiler: huntCompiler(t), Key: auditSigningKey.Public().(ed25519.PublicKey),
		Metrics: hunt.NewMetrics(metrics.New("auditing")), Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	scope := granted(t, owner)

	intact, first := verifiedThroughTheReadPlane(t, auditor, scope, owner)
	if intact.GetVerdict() != auditv1.Verification_VERDICT_INTACT || intact.GetPrunedThrough() != 4 ||
		first != 5 || intact.GetLastSequence() != 12 || intact.GetSealedThrough() != 12 {
		t.Fatalf("the pruned chain verified from %d as %v", first, intact)
	}

	var listed []uint64
	entries := &auditv1.AuditQuery{Range: within(start.Add(-time.Hour), start.Add(4*24*time.Hour)), Limit: 3}
	for range 10 {
		page, err := auditor.Entries(grantContext(t), scope, entries)
		if err != nil {
			t.Fatalf("list the trail: %v", err)
		}
		for _, entry := range page.GetEntries() {
			listed = append(listed, entry.GetSequence())
		}
		if entries.Cursor = page.GetNextCursor(); entries.Cursor == "" {
			break
		}
	}
	if !slices.Equal(listed, []uint64{12, 11, 10, 9, 8, 7, 6, 5}) {
		t.Fatalf("the trail listed %v, want what is left of it newest first", listed)
	}

	var sealed []uint64
	checkpoints := &auditv1.CheckpointQuery{Chain: owner, Limit: 1}
	for range 10 {
		page, err := auditor.Checkpoints(grantContext(t), scope, checkpoints)
		if err != nil {
			t.Fatalf("list the checkpoints: %v", err)
		}
		for _, checkpoint := range page.GetCheckpoints() {
			sealed = append(sealed, checkpoint.GetSequence()*100+checkpoint.GetPrunedThrough())
		}
		if checkpoints.Cursor = page.GetNextCursor(); checkpoints.Cursor == "" {
			break
		}
	}
	if !slices.Equal(sealed, []uint64{1204, 1200, 800, 400}) {
		t.Fatalf("the checkpoints listed as %v, want the pruning seal, the writer's three, newest first", sealed)
	}

	forged := auditstore.Row{
		Chain: owner, Sequence: 7, Previous: make([]byte, 32), Digest: make([]byte, 32),
		EventID: fmt.Sprintf("%032x", 77), OccurredAt: start.Add(24 * time.Hour), Action: "ACTION_QUESTION_ASKED",
		LogOffset: 77, Event: []byte("an event that never happened"),
	}
	if err := writer.Append(grantContext(t), []auditstore.Row{forged}); err != nil {
		t.Fatalf("append a second entry at 7: %v", err)
	}
	broken, _ := verifiedThroughTheReadPlane(t, auditor, scope, owner)
	if broken.GetVerdict() != auditv1.Verification_VERDICT_BROKEN || broken.GetBrokenAt() != 7 ||
		broken.GetCause() != auditv1.Verification_BREAK_CONFLICTING_ENTRIES {
		t.Fatalf("a chain with two entries at 7 verified as %v", broken)
	}
	clock = clock.Add(48 * time.Hour)
	if keeper.Pass(context.Background()) != 1 {
		t.Fatal("the keeper did not find the chain broken")
	}
	if held := auditRows(t, store.admin); held != 9 {
		t.Fatalf("%d entries after a broken chain was kept, want the 9 it held: a broken chain is never pruned", held)
	}
}
