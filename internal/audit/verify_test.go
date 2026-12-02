package audit_test

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
)

type ledger struct {
	entries     []*auditv1.Entry
	checkpoints []*auditv1.Checkpoint
}

func compareCheckpoints(one, other *auditv1.Checkpoint) int {
	return cmp.Or(
		cmp.Compare(one.GetSequence(), other.GetSequence()),
		one.GetSignedAt().AsTime().Compare(other.GetSignedAt().AsTime()),
		bytes.Compare(one.GetSignature(), other.GetSignature()),
	)
}

func (l *ledger) Newest(context.Context, string) (*auditv1.Checkpoint, error) {
	if len(l.checkpoints) == 0 {
		return nil, nil
	}
	ordered := slices.Clone(l.checkpoints)
	slices.SortFunc(ordered, func(one, other *auditv1.Checkpoint) int {
		return cmp.Or(
			cmp.Compare(other.GetSequence(), one.GetSequence()),
			cmp.Compare(other.GetPrunedThrough(), one.GetPrunedThrough()),
			one.GetSignedAt().AsTime().Compare(other.GetSignedAt().AsTime()),
			bytes.Compare(one.GetSignature(), other.GetSignature()),
		)
	})
	return ordered[0], nil
}

func (l *ledger) Head(context.Context, string) (uint64, error) {
	var head uint64
	for _, entry := range l.entries {
		head = max(head, entry.GetSequence())
	}
	return head, nil
}

func (l *ledger) Before(_ context.Context, _ string, at audit.Position, limit int) ([]*auditv1.Checkpoint, error) {
	bound := &auditv1.Checkpoint{Sequence: at.Sequence, Signature: at.Signature}
	bound.SignedAt = timestamppb.New(at.SignedAt)
	var before []*auditv1.Checkpoint
	for _, checkpoint := range l.checkpoints {
		if compareCheckpoints(checkpoint, bound) < 0 {
			before = append(before, checkpoint)
		}
	}
	slices.SortFunc(before, func(one, other *auditv1.Checkpoint) int { return compareCheckpoints(other, one) })
	return before[:min(limit, len(before))], nil
}

func (l *ledger) Entries(_ context.Context, _ string, after, through uint64) ([]*auditv1.Entry, error) {
	var read []*auditv1.Entry
	for _, entry := range l.entries {
		if entry.GetSequence() > after && entry.GetSequence() <= through {
			read = append(read, entry)
		}
	}
	slices.SortStableFunc(read, func(one, other *auditv1.Entry) int {
		return cmp.Compare(one.GetSequence(), other.GetSequence())
	})
	return read, nil
}

func (l *ledger) Checkpoints(_ context.Context, _ string, after, through uint64) ([]*auditv1.Checkpoint, error) {
	var read []*auditv1.Checkpoint
	for _, checkpoint := range l.checkpoints {
		if checkpoint.GetSequence() > after && checkpoint.GetSequence() <= through {
			read = append(read, checkpoint)
		}
	}
	slices.SortFunc(read, compareCheckpoints)
	return read, nil
}

type trail struct {
	t      *testing.T
	key    ed25519.PrivateKey
	chain  audit.Chain
	newest *auditv1.Checkpoint
	clock  time.Time
	ledger ledger
}

func newTrail(t *testing.T) *trail {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &trail{t: t, key: key, chain: audit.Chain{Name: "tenant-a"}, clock: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func (tr *trail) public() ed25519.PublicKey { return tr.key.Public().(ed25519.PublicKey) }

func (tr *trail) append(count int) {
	tr.t.Helper()
	for range count {
		entry, next, err := tr.chain.Append([]byte(fmt.Sprintf("event %d", tr.chain.Sequence+1)))
		if err != nil {
			tr.t.Fatal(err)
		}
		tr.ledger.entries = append(tr.ledger.entries, entry)
		tr.chain = next
	}
}

func (tr *trail) sealFrom(at audit.Chain, previous *auditv1.Checkpoint, prunedThrough uint64) *auditv1.Checkpoint {
	tr.t.Helper()
	var digest []byte
	if previous != nil {
		var err error
		if digest, err = audit.CheckpointDigest(previous); err != nil {
			tr.t.Fatal(err)
		}
		prunedThrough = max(prunedThrough, previous.GetPrunedThrough())
	}
	tr.clock = tr.clock.Add(time.Second)
	checkpoint, err := audit.Seal(at, prunedThrough, digest, tr.clock, tr.key)
	if err != nil {
		tr.t.Fatal(err)
	}
	tr.ledger.checkpoints = append(tr.ledger.checkpoints, checkpoint)
	return checkpoint
}

func (tr *trail) seal() *auditv1.Checkpoint {
	tr.newest = tr.sealFrom(tr.chain, tr.newest, 0)
	return tr.newest
}

func (tr *trail) build(entries, every int) {
	for range entries / every {
		tr.append(every)
		tr.seal()
	}
}

func (tr *trail) checkpointAt(sequence uint64) *auditv1.Checkpoint {
	for _, checkpoint := range tr.ledger.checkpoints {
		if checkpoint.GetSequence() == sequence {
			return checkpoint
		}
	}
	tr.t.Fatalf("no checkpoint at %d", sequence)
	return nil
}

func (tr *trail) removeEntries(keep func(*auditv1.Entry) bool) {
	tr.ledger.entries = slices.DeleteFunc(tr.ledger.entries, func(entry *auditv1.Entry) bool { return !keep(entry) })
}

func (tr *trail) removeCheckpoints(keep func(*auditv1.Checkpoint) bool) {
	tr.ledger.checkpoints = slices.DeleteFunc(tr.ledger.checkpoints, func(checkpoint *auditv1.Checkpoint) bool {
		return !keep(checkpoint)
	})
}

// Every page resumes from the state the one before it handed out, as a
// request carrying a cursor does.
func verify(t *testing.T, reader audit.ChainReader, public ed25519.PublicKey, limit int) (*auditv1.Verification, []*auditv1.Verification, error) {
	t.Helper()
	verifier, err := audit.NewVerifier("tenant-a", public)
	if err != nil {
		t.Fatal(err)
	}
	var pages []*auditv1.Verification
	for range 10_000 {
		page, more, err := verifier.Next(context.Background(), reader, limit)
		if err != nil {
			return nil, pages, err
		}
		pages = append(pages, page)
		if !more {
			return page, pages, nil
		}
		if verifier, err = audit.ResumeVerifier("tenant-a", public, verifier.State()); err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("the verification did not end")
	return nil, nil, nil
}

func intact(t *testing.T, tr *trail, limit int) *auditv1.Verification {
	t.Helper()
	last, _, err := verify(t, &tr.ledger, tr.public(), limit)
	if err != nil {
		t.Fatal(err)
	}
	if last.GetVerdict() != auditv1.Verification_VERDICT_INTACT {
		t.Fatalf("the chain reads %s at %d (%s), want intact", last.GetVerdict(), last.GetBrokenAt(), last.GetCause())
	}
	return last
}

func broken(t *testing.T, tr *trail, at uint64, cause auditv1.Verification_Break) {
	t.Helper()
	for _, limit := range []int{1, 3, 1000} {
		last, _, err := verify(t, &tr.ledger, tr.public(), limit)
		if err != nil {
			t.Fatal(err)
		}
		if last.GetVerdict() != auditv1.Verification_VERDICT_BROKEN || last.GetBrokenAt() != at || last.GetCause() != cause {
			t.Fatalf("pages of %d read %s at %d (%s), want broken at %d (%s)",
				limit, last.GetVerdict(), last.GetBrokenAt(), last.GetCause(), at, cause)
		}
	}
}

func TestAnIntactChainVerifiesAPageAtATime(t *testing.T) {
	tr := newTrail(t)
	tr.build(25, 5)
	tr.append(3)

	for _, limit := range []int{1, 2, 7, 1000} {
		last, pages, err := verify(t, &tr.ledger, tr.public(), limit)
		if err != nil {
			t.Fatal(err)
		}
		if last.GetVerdict() != auditv1.Verification_VERDICT_INTACT || last.GetSealedThrough() != 25 {
			t.Fatalf("pages of %d end %s sealed through %d, want intact through 25", limit, last.GetVerdict(), last.GetSealedThrough())
		}
		var read uint64
		for _, page := range pages {
			if page.GetFirstSequence() == 0 {
				continue
			}
			if page.GetFirstSequence() != read+1 {
				t.Fatalf("pages of %d: a page starts at %d after %d", limit, page.GetFirstSequence(), read)
			}
			read = page.GetLastSequence()
		}
		if read != 28 {
			t.Fatalf("pages of %d verified through %d, want the unsealed tail through 28", limit, read)
		}
		if !bytes.Equal(last.GetKeyId(), audit.KeyID(tr.public())) {
			t.Fatal("the verification does not name the key it verified with")
		}
	}
}

func TestAChainNothingSealedVerifiesFromItsFirstEntry(t *testing.T) {
	tr := newTrail(t)
	tr.append(4)
	if last := intact(t, tr, 2); last.GetSealedThrough() != 0 || last.GetPrunedThrough() != 0 {
		t.Fatalf("an unsealed chain reads sealed through %d", last.GetSealedThrough())
	}
	intact(t, newTrail(t), 2)
}

func TestEveryAlterationBreaksTheChain(t *testing.T) {
	for _, alteration := range []struct {
		name  string
		alter func(tr *trail)
		at    uint64
		cause auditv1.Verification_Break
	}{
		{"an event rewritten", func(tr *trail) {
			tr.ledger.entries[6].Event = []byte("event that never happened")
		}, 7, auditv1.Verification_BREAK_DIGEST_MISMATCH},
		{"an entry removed", func(tr *trail) {
			tr.removeEntries(func(entry *auditv1.Entry) bool { return entry.GetSequence() != 7 })
		}, 7, auditv1.Verification_BREAK_SEQUENCE_GAP},
		{"the sealed tail removed", func(tr *trail) {
			tr.removeEntries(func(entry *auditv1.Entry) bool { return entry.GetSequence() <= 20 })
		}, 21, auditv1.Verification_BREAK_SEQUENCE_GAP},
		{"an entry pointing elsewhere", func(tr *trail) {
			tr.ledger.entries[6].Previous = bytes.Repeat([]byte{7}, 32)
		}, 7, auditv1.Verification_BREAK_PREVIOUS_MISMATCH},
		{"an entry rewritten and every digest after it recomputed", func(tr *trail) {
			forged := audit.Chain{Name: "tenant-a"}
			for index, entry := range tr.ledger.entries {
				event := entry.GetEvent()
				if index == 6 {
					event = []byte("event that never happened")
				}
				var err error
				if tr.ledger.entries[index], forged, err = forged.Append(event); err != nil {
					tr.t.Fatal(err)
				}
			}
		}, 10, auditv1.Verification_BREAK_CHECKPOINT_DIGEST},
		{"a checkpoint removed from the path", func(tr *trail) {
			tr.removeCheckpoints(func(checkpoint *auditv1.Checkpoint) bool { return checkpoint.GetSequence() != 15 })
		}, 20, auditv1.Verification_BREAK_CHECKPOINT_ORDER},
		{"a checkpoint's signature forged", func(tr *trail) {
			tr.checkpointAt(10).Signature[0] ^= 0xff
		}, 10, auditv1.Verification_BREAK_CHECKPOINT_SIGNATURE},
		{"a checkpoint signed by another key", func(tr *trail) {
			_, other, _ := ed25519.GenerateKey(rand.Reader)
			at := audit.Chain{Name: "tenant-a", Sequence: 12, Head: tr.ledger.entries[11].GetDigest()}
			forged, err := audit.Seal(at, 0, nil, tr.clock, other)
			if err != nil {
				tr.t.Fatal(err)
			}
			tr.ledger.checkpoints = append(tr.ledger.checkpoints, forged)
		}, 12, auditv1.Verification_BREAK_CHECKPOINT_KEY},
		{"a second, different entry at one sequence", func(tr *trail) {
			second := proto.Clone(tr.ledger.entries[8]).(*auditv1.Entry)
			second.Event = []byte("another event")
			tr.ledger.entries = append(tr.ledger.entries, second)
		}, 9, auditv1.Verification_BREAK_CONFLICTING_ENTRIES},
	} {
		t.Run(alteration.name, func(t *testing.T) {
			tr := newTrail(t)
			tr.build(25, 5)
			intact(t, tr, 3)
			alteration.alter(tr)
			broken(t, tr, alteration.at, alteration.cause)
		})
	}
}

func TestAnEntryStoredTwiceAsItWasIsNotABreak(t *testing.T) {
	tr := newTrail(t)
	tr.build(10, 5)
	tr.ledger.entries = append(tr.ledger.entries, proto.Clone(tr.ledger.entries[3]).(*auditv1.Entry))
	intact(t, tr, 2)
}

func TestASecondEntryAtASequenceIsAConflictWhicheverOfThemIsReadFirst(t *testing.T) {
	never := []byte("an event that never happened")
	for name, forge := range map[string]func(*auditv1.Entry){
		"another event, unlinked": func(forged *auditv1.Entry) {
			forged.Event, forged.Previous, forged.Digest = never, make([]byte, 32), make([]byte, 32)
		},
		"another event under the genuine digest": func(forged *auditv1.Entry) { forged.Event = never },
		"the genuine event under another link":   func(forged *auditv1.Entry) { forged.Previous = make([]byte, 32) },
	} {
		t.Run(name, func(t *testing.T) {
			tr := newTrail(t)
			tr.build(10, 5)
			forged := proto.Clone(tr.ledger.entries[6]).(*auditv1.Entry)
			forge(forged)
			tr.ledger.entries = slices.Insert(tr.ledger.entries, 6, forged)
			broken(t, tr, 7, auditv1.Verification_BREAK_CONFLICTING_ENTRIES)
		})
	}
}

// A writer that lost its partition mid-batch seals the entries it chained from
// the checkpoint it read, after its successor sealed further from the same one.
func TestAWriterThatLostItsPartitionLeavesTheChainIntact(t *testing.T) {
	tr := newTrail(t)
	tr.build(10, 10)
	read := tr.newest
	tr.append(10)
	stale := tr.chain
	tr.append(20)
	successor := tr.sealFrom(tr.chain, read, 0)
	tr.sealFrom(stale, read, 0)
	tr.newest = successor
	tr.append(5)
	tr.seal()

	if last := intact(t, tr, 2); last.GetSealedThrough() != 45 {
		t.Fatalf("sealed through %d, want 45", last.GetSealedThrough())
	}
}

func prune(tr *trail, through uint64) {
	tr.newest = tr.sealFrom(audit.From(tr.newest), tr.newest, through)
}

func TestAPrunedChainVerifiesFromTheCheckpointItWasPrunedThrough(t *testing.T) {
	tr := newTrail(t)
	tr.build(30, 5)
	prune(tr, 10)

	if last := intact(t, tr, 2); last.GetPrunedThrough() != 10 {
		t.Fatalf("verified after %d, want after 10", last.GetPrunedThrough())
	}
	tr.removeEntries(func(entry *auditv1.Entry) bool { return entry.GetSequence() > 10 })
	tr.removeCheckpoints(func(checkpoint *auditv1.Checkpoint) bool { return checkpoint.GetSequence() >= 10 })
	intact(t, tr, 2)

	tr.append(5)
	tr.seal()
	if last := intact(t, tr, 3); last.GetPrunedThrough() != 10 || last.GetSealedThrough() != 35 {
		t.Fatalf("a chain pruned then extended reads pruned %d sealed %d", last.GetPrunedThrough(), last.GetSealedThrough())
	}

	tr.removeCheckpoints(func(checkpoint *auditv1.Checkpoint) bool { return checkpoint.GetSequence() != 10 })
	broken(t, tr, 10, auditv1.Verification_BREAK_ANCHOR_MISSING)
}

func TestARangePrunedThroughACheckpointOffThePathIsNotVerifiedFrom(t *testing.T) {
	tr := newTrail(t)
	tr.build(10, 10)
	read := tr.newest
	tr.append(10)
	stale := tr.chain
	tr.append(20)
	tr.newest = tr.sealFrom(tr.chain, read, 0)
	tr.sealFrom(stale, read, 0)
	intact(t, tr, 2)

	prune(tr, 20)
	broken(t, tr, 20, auditv1.Verification_BREAK_ANCHOR_MISSING)
}

func TestEntriesRemovedBeyondThePrunedRangeBreakTheChain(t *testing.T) {
	tr := newTrail(t)
	tr.build(30, 5)
	prune(tr, 10)
	tr.removeEntries(func(entry *auditv1.Entry) bool { return entry.GetSequence() > 12 })
	broken(t, tr, 11, auditv1.Verification_BREAK_SEQUENCE_GAP)
}

func TestARangePrunedWhileAChainIsVerifiedStartsItAgain(t *testing.T) {
	for _, pages := range []int{1, 8} {
		tr := newTrail(t)
		tr.build(30, 5)
		verifier, err := audit.NewVerifier("tenant-a", tr.public())
		if err != nil {
			t.Fatal(err)
		}
		for range pages {
			if _, _, err := verifier.Next(context.Background(), &tr.ledger, 2); err != nil {
				t.Fatal(err)
			}
		}
		prune(tr, 25)
		tr.removeEntries(func(entry *auditv1.Entry) bool { return entry.GetSequence() > 25 })
		tr.removeCheckpoints(func(checkpoint *auditv1.Checkpoint) bool { return checkpoint.GetSequence() >= 25 })
		if _, _, err := verifier.Next(context.Background(), &tr.ledger, 2); !errors.Is(err, audit.ErrPrunedWhileVerified) {
			t.Fatalf("after %d pages a prune reads %v, want the verification started again", pages, err)
		}
	}
}

func TestARangePrunedBehindAVerificationLetsItGoOn(t *testing.T) {
	tr := newTrail(t)
	tr.build(30, 5)
	verifier, err := audit.NewVerifier("tenant-a", tr.public())
	if err != nil {
		t.Fatal(err)
	}
	for range 10 {
		if _, _, err := verifier.Next(context.Background(), &tr.ledger, 2); err != nil {
			t.Fatal(err)
		}
	}
	prune(tr, 5)
	tr.removeEntries(func(entry *auditv1.Entry) bool { return entry.GetSequence() > 5 })
	tr.removeCheckpoints(func(checkpoint *auditv1.Checkpoint) bool { return checkpoint.GetSequence() >= 5 })
	for more := true; more; {
		var page *auditv1.Verification
		if page, more, err = verifier.Next(context.Background(), &tr.ledger, 2); err != nil {
			t.Fatal(err)
		}
		if page.GetVerdict() != auditv1.Verification_VERDICT_INTACT {
			t.Fatalf("a range pruned behind the verification reads %s at %d", page.GetVerdict(), page.GetBrokenAt())
		}
	}
}

func TestTheVerifierNamesTheRangeARetentionPrunes(t *testing.T) {
	tr := newTrail(t)
	tr.build(30, 5)

	for _, want := range []struct {
		since    time.Time
		through  uint64
		prunable bool
	}{
		{tr.checkpointAt(15).GetSignedAt().AsTime().Add(time.Millisecond), 15, true},
		{tr.checkpointAt(5).GetSignedAt().AsTime(), 0, false},
		{tr.clock.Add(time.Hour), 25, true},
	} {
		verifier, err := audit.NewVerifier("tenant-a", tr.public())
		if err != nil {
			t.Fatal(err)
		}
		verifier.RetainSince(want.since)
		for more := true; more; {
			if _, more, err = verifier.Next(context.Background(), &tr.ledger, 4); err != nil {
				t.Fatal(err)
			}
		}
		if through, prunable := verifier.Prunable(); through != want.through || prunable != want.prunable {
			t.Fatalf("retaining since %s prunes through %d (%t), want %d (%t)", want.since, through, prunable, want.through, want.prunable)
		}
	}

	prune(tr, 15)
	verifier, _ := audit.NewVerifier("tenant-a", tr.public())
	verifier.RetainSince(tr.checkpointAt(10).GetSignedAt().AsTime().Add(time.Millisecond))
	for more := true; more; {
		var err error
		if _, more, err = verifier.Next(context.Background(), &tr.ledger, 4); err != nil {
			t.Fatal(err)
		}
	}
	if _, prunable := verifier.Prunable(); prunable {
		t.Fatal("a range already pruned is named again")
	}
}

func TestAVerificationStateItDidNotWriteIsRefused(t *testing.T) {
	tr := newTrail(t)
	tr.build(10, 5)
	verifier, _ := audit.NewVerifier("tenant-a", tr.public())
	if _, _, err := verifier.Next(context.Background(), &tr.ledger, 1); err != nil {
		t.Fatal(err)
	}
	state := verifier.State()
	if _, err := audit.ResumeVerifier("tenant-a", tr.public(), state); err != nil {
		t.Fatal(err)
	}
	for _, written := range [][]byte{nil, state[:len(state)-1], append(slices.Clone(state), 0), append([]byte{9}, state[1:]...)} {
		if _, err := audit.ResumeVerifier("tenant-a", tr.public(), written); !errors.Is(err, audit.ErrVerificationState) {
			t.Fatalf("a state of %d bytes reads %v", len(written), err)
		}
	}
}
