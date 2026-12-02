package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
)

var (
	ErrPrunedWhileVerified = errors.New("the chain was pruned past where its verification stood")
	ErrVerificationState   = errors.New("the verification state is not one this verifier wrote")
)

type Position struct {
	Sequence  uint64
	SignedAt  time.Time
	Signature []byte
}

func PositionOf(checkpoint *auditv1.Checkpoint) Position {
	return Position{
		Sequence:  checkpoint.GetSequence(),
		SignedAt:  checkpoint.GetSignedAt().AsTime(),
		Signature: checkpoint.GetSignature(),
	}
}

// What a verification reads of one chain. Newest answers the checkpoint every
// writer goes on from: the highest sequence, then the most pruned, then the
// earliest signed, then the smaller signature. Before answers checkpoints
// strictly before a position, newest first. Entries and Checkpoints answer what
// lies after one sequence and up to another, oldest first.
type ChainReader interface {
	Newest(ctx context.Context, chain string) (*auditv1.Checkpoint, error)
	Head(ctx context.Context, chain string) (uint64, error)
	Before(ctx context.Context, chain string, at Position, limit int) ([]*auditv1.Checkpoint, error)
	Entries(ctx context.Context, chain string, after, through uint64) ([]*auditv1.Entry, error)
	Checkpoints(ctx context.Context, chain string, after, through uint64) ([]*auditv1.Checkpoint, error)
}

type phase uint8

const (
	starting phase = iota
	following
	reading
)

type progress struct {
	phase         phase
	prunedThrough uint64
	newest        uint64
	sealed        uint64
	path          uint64
	anchorSeen    bool
	wanted        []byte
	position      Position
	at            Chain
}

// A Verifier verifies one chain a page at a time. It first follows the
// checkpoints back from the newest, each naming the digest of the one before
// it, to the one the chain was pruned through, or to the first one sealed; then
// it reads the entries forward from there, every checkpoint among them holding
// the digest of the entry at its sequence. What it holds between pages, State,
// is a few digests however long the chain, and whoever carries it signs it.
type Verifier struct {
	chain       string
	public      ed25519.PublicKey
	keyID       []byte
	retainSince time.Time
	prunable    uint64
	state       progress
}

func NewVerifier(chain string, public ed25519.PublicKey) (*Verifier, error) {
	if len(public) != ed25519.PublicKeySize {
		return nil, errors.New("an audit chain is verified with an Ed25519 public key")
	}
	return &Verifier{chain: chain, public: public, keyID: KeyID(public), state: progress{at: Chain{Name: chain}}}, nil
}

func (v *Verifier) RetainSince(at time.Time) { v.retainSince = at }

func (v *Verifier) Prunable() (uint64, bool) {
	return v.prunable, v.prunable > v.state.prunedThrough
}

func (v *Verifier) Next(ctx context.Context, reader ChainReader, limit int) (*auditv1.Verification, bool, error) {
	if limit <= 0 {
		return nil, false, errors.New("a verification page reads at least one record")
	}
	newest, err := reader.Newest(ctx, v.chain)
	if err != nil {
		return nil, false, fmt.Errorf("read the newest checkpoint of chain %q: %w", v.chain, err)
	}
	if pruned := newest.GetPrunedThrough(); v.state.phase != starting && pruned > v.state.prunedThrough && pruned > v.state.at.Sequence {
		return nil, false, ErrPrunedWhileVerified
	}

	var broken *Broken
	switch v.state.phase {
	case starting:
		broken = v.start(newest)
	case following:
		broken, err = v.follow(ctx, reader, limit)
	case reading:
		return v.read(ctx, reader, limit)
	}
	if err != nil {
		return nil, false, err
	}
	if broken != nil {
		return v.broken(ctx, reader, broken)
	}
	return v.report(0, 0), true, nil
}

func (v *Verifier) start(newest *auditv1.Checkpoint) *Broken {
	v.state.phase = reading
	if newest == nil {
		return nil
	}
	v.state.prunedThrough = newest.GetPrunedThrough()
	v.state.newest = newest.GetSequence()
	v.state.phase = following
	return v.step(newest)
}

func (v *Verifier) follow(ctx context.Context, reader ChainReader, limit int) (*Broken, error) {
	checkpoints, err := reader.Before(ctx, v.chain, v.state.position, limit)
	if err != nil {
		return nil, fmt.Errorf("read the checkpoints of chain %q before %d: %w", v.chain, v.state.position.Sequence, err)
	}
	for _, checkpoint := range checkpoints {
		v.state.position = PositionOf(checkpoint)
		v.state.anchorSeen = v.state.anchorSeen || checkpoint.GetSequence() == v.state.prunedThrough
		digest, err := CheckpointDigest(checkpoint)
		if err != nil {
			return &Broken{At: checkpoint.GetSequence(), Cause: auditv1.Verification_BREAK_CHECKPOINT_SIGNATURE}, nil
		}
		if !bytes.Equal(digest, v.state.wanted) {
			continue
		}
		if broken := v.step(checkpoint); broken != nil || v.state.phase == reading {
			return broken, nil
		}
	}
	switch {
	case len(checkpoints) == limit:
	case v.state.prunedThrough > 0 && !v.state.anchorSeen:
		return &Broken{At: v.state.prunedThrough, Cause: auditv1.Verification_BREAK_ANCHOR_MISSING}, nil
	default:
		return &Broken{At: v.state.path, Cause: auditv1.Verification_BREAK_CHECKPOINT_ORDER}, nil
	}
	return nil, nil
}

func (v *Verifier) step(checkpoint *auditv1.Checkpoint) *Broken {
	sequence := checkpoint.GetSequence()
	if broken := v.signed(checkpoint); broken != nil {
		return broken
	}
	v.state.path = sequence
	v.state.wanted = bytes.Clone(checkpoint.GetPrevious())
	v.state.position = PositionOf(checkpoint)
	if v.prunable == 0 && !v.retainSince.IsZero() && sequence < v.state.newest &&
		checkpoint.GetSignedAt().AsTime().Before(v.retainSince) {
		v.prunable = sequence
	}

	pruned := v.state.prunedThrough
	switch {
	case pruned > 0 && sequence == pruned:
		v.state.phase = reading
		v.state.at = Chain{Name: v.chain, Sequence: pruned, Head: bytes.Clone(checkpoint.GetDigest())}
	case pruned > 0 && (sequence < pruned || bytes.Equal(checkpoint.GetPrevious(), make([]byte, digestSize))):
		return &Broken{At: pruned, Cause: auditv1.Verification_BREAK_ANCHOR_MISSING}
	case bytes.Equal(checkpoint.GetPrevious(), make([]byte, digestSize)):
		v.state.phase = reading
		v.state.at = Chain{Name: v.chain}
	}
	return nil
}

func (v *Verifier) read(ctx context.Context, reader ChainReader, limit int) (*auditv1.Verification, bool, error) {
	head, err := reader.Head(ctx, v.chain)
	if err != nil {
		return nil, false, fmt.Errorf("read where chain %q stands: %w", v.chain, err)
	}
	from := v.state.at.Sequence
	end := max(head, v.state.newest)
	if from >= end {
		return v.report(0, 0), false, nil
	}
	through := from + min(uint64(limit), end-from)

	entries, err := reader.Entries(ctx, v.chain, from, through)
	if err != nil {
		return nil, false, fmt.Errorf("read the entries of chain %q after %d: %w", v.chain, from, err)
	}
	checkpoints, err := reader.Checkpoints(ctx, v.chain, from, through)
	if err != nil {
		return nil, false, fmt.Errorf("read the checkpoints of chain %q after %d: %w", v.chain, from, err)
	}
	if broken := v.walk(entries, checkpoints, through); broken != nil {
		return v.broken(ctx, reader, broken)
	}
	return v.report(from+1, v.state.at.Sequence), v.state.at.Sequence < end, nil
}

func (v *Verifier) walk(entries []*auditv1.Entry, checkpoints []*auditv1.Checkpoint, through uint64) *Broken {
	next := 0
	for _, checkpoint := range checkpoints {
		for ; next < len(entries) && entries[next].GetSequence() <= checkpoint.GetSequence(); next++ {
			if broken := v.entryOf(entries, next); broken != nil {
				return broken
			}
		}
		if broken := v.sealedAt(checkpoint); broken != nil {
			return broken
		}
	}
	for ; next < len(entries); next++ {
		if broken := v.entryOf(entries, next); broken != nil {
			return broken
		}
	}
	if v.state.at.Sequence < through {
		return &Broken{At: v.state.at.Sequence + 1, Cause: auditv1.Verification_BREAK_SEQUENCE_GAP}
	}
	return nil
}

func (v *Verifier) entryOf(entries []*auditv1.Entry, index int) *Broken {
	entry := entries[index]
	if index+1 < len(entries) {
		if other := entries[index+1]; other.GetSequence() == entry.GetSequence() && !sameRow(entry, other) {
			return &Broken{At: entry.GetSequence(), Cause: auditv1.Verification_BREAK_CONFLICTING_ENTRIES}
		}
	}
	return v.entry(entry)
}

func sameRow(one, other *auditv1.Entry) bool {
	return bytes.Equal(one.GetPrevious(), other.GetPrevious()) && bytes.Equal(one.GetDigest(), other.GetDigest()) &&
		bytes.Equal(one.GetEvent(), other.GetEvent())
}

func (v *Verifier) entry(entry *auditv1.Entry) *Broken {
	at := v.state.at
	if sequence := entry.GetSequence(); sequence <= at.Sequence {
		if sequence == at.Sequence && sameEntry(entry, at) {
			return nil
		}
		return &Broken{At: sequence, Cause: auditv1.Verification_BREAK_CONFLICTING_ENTRIES}
	}
	next, err := at.Verify([]*auditv1.Entry{entry})
	switch {
	case errors.Is(err, ErrSequenceGap):
		return &Broken{At: at.Sequence + 1, Cause: auditv1.Verification_BREAK_SEQUENCE_GAP}
	case errors.Is(err, ErrPreviousMismatch):
		return &Broken{At: entry.GetSequence(), Cause: auditv1.Verification_BREAK_PREVIOUS_MISMATCH}
	case err != nil:
		return &Broken{At: entry.GetSequence(), Cause: auditv1.Verification_BREAK_DIGEST_MISMATCH}
	}
	v.state.at = next
	return nil
}

func sameEntry(entry *auditv1.Entry, at Chain) bool {
	digest, err := Digest(entry.GetChain(), entry.GetSequence(), entry.GetPrevious(), entry.GetEvent())
	return err == nil && entry.GetChain() == at.Name && bytes.Equal(digest, at.Head) && bytes.Equal(entry.GetDigest(), at.Head)
}

func (v *Verifier) sealedAt(checkpoint *auditv1.Checkpoint) *Broken {
	sequence := checkpoint.GetSequence()
	if sequence > v.state.at.Sequence {
		return &Broken{At: v.state.at.Sequence + 1, Cause: auditv1.Verification_BREAK_SEQUENCE_GAP}
	}
	if broken := v.signed(checkpoint); broken != nil {
		return broken
	}
	if !bytes.Equal(checkpoint.GetDigest(), v.state.at.head()) {
		return &Broken{At: sequence, Cause: auditv1.Verification_BREAK_CHECKPOINT_DIGEST}
	}
	v.state.sealed = max(v.state.sealed, sequence)
	return nil
}

func (v *Verifier) signed(checkpoint *auditv1.Checkpoint) *Broken {
	switch err := verifySignature(checkpoint, v.public); {
	case errors.Is(err, ErrCheckpointKey):
		return &Broken{At: checkpoint.GetSequence(), Cause: auditv1.Verification_BREAK_CHECKPOINT_KEY}
	case err != nil:
		return &Broken{At: checkpoint.GetSequence(), Cause: auditv1.Verification_BREAK_CHECKPOINT_SIGNATURE}
	}
	return nil
}

// A store that pruned while this read could show a gap where entries were
// removed under a checkpoint that allowed it, which is not a break.
func (v *Verifier) broken(ctx context.Context, reader ChainReader, broken *Broken) (*auditv1.Verification, bool, error) {
	again, err := reader.Newest(ctx, v.chain)
	if err != nil {
		return nil, false, fmt.Errorf("read the newest checkpoint of chain %q: %w", v.chain, err)
	}
	if again.GetPrunedThrough() > v.state.prunedThrough {
		return nil, false, ErrPrunedWhileVerified
	}
	v.prunable = 0
	report := v.report(0, 0)
	report.Verdict = auditv1.Verification_VERDICT_BROKEN
	report.BrokenAt = broken.At
	report.Cause = broken.Cause
	return report, false, nil
}

func (v *Verifier) report(first, last uint64) *auditv1.Verification {
	return &auditv1.Verification{
		Chain:         v.chain,
		Verdict:       auditv1.Verification_VERDICT_INTACT,
		FirstSequence: first,
		LastSequence:  last,
		PrunedThrough: v.state.prunedThrough,
		SealedThrough: v.state.sealed,
		KeyId:         bytes.Clone(v.keyID),
	}
}

type Broken struct {
	At    uint64
	Cause auditv1.Verification_Break
}

func (b *Broken) Error() string {
	return fmt.Sprintf("the audit chain breaks at %d: %s", b.At, b.Cause)
}

const stateLayout = 1

func (v *Verifier) State() []byte {
	var anchorSeen byte
	if v.state.anchorSeen {
		anchorSeen = 1
	}
	written := []byte{stateLayout, byte(v.state.phase), anchorSeen}
	var signedAt int64
	if !v.state.position.SignedAt.IsZero() {
		signedAt = v.state.position.SignedAt.UnixNano()
	}
	for _, number := range []uint64{v.state.prunedThrough, v.state.newest, v.state.sealed, v.state.path,
		v.state.position.Sequence, uint64(signedAt), v.state.at.Sequence} {
		written = binary.BigEndian.AppendUint64(written, number)
	}
	for _, field := range [][]byte{v.state.wanted, v.state.position.Signature, v.state.at.Head} {
		written = append(written, byte(len(field)))
		written = append(written, field...)
	}
	return written
}

func ResumeVerifier(chain string, public ed25519.PublicKey, state []byte) (*Verifier, error) {
	verifier, err := NewVerifier(chain, public)
	if err != nil {
		return nil, err
	}
	const numbers = 7
	const header = 3
	if len(state) < header+numbers*8 || state[0] != stateLayout || phase(state[1]) > reading || state[2] > 1 {
		return nil, ErrVerificationState
	}
	read := make([]uint64, numbers)
	for index := range read {
		read[index] = binary.BigEndian.Uint64(state[header+index*8:])
	}
	rest := state[header+numbers*8:]
	fields := make([][]byte, 3)
	for index := range fields {
		if len(rest) == 0 || int(rest[0]) > len(rest)-1 || int(rest[0]) > ed25519.SignatureSize {
			return nil, ErrVerificationState
		}
		fields[index] = bytes.Clone(rest[1 : 1+int(rest[0])])
		rest = rest[1+int(rest[0]):]
	}
	if len(rest) != 0 {
		return nil, ErrVerificationState
	}
	verifier.state = progress{
		phase:         phase(state[1]),
		prunedThrough: read[0],
		newest:        read[1],
		sealed:        read[2],
		path:          read[3],
		anchorSeen:    state[2] == 1,
		wanted:        fields[0],
		position:      Position{Sequence: read[4], SignedAt: time.Unix(0, int64(read[5])).UTC(), Signature: fields[1]},
		at:            Chain{Name: chain, Sequence: read[6], Head: fields[2]},
	}
	return verifier, nil
}
