package auditstore

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
)

var errDiverged = errors.New("the audit store holds a chain behind or apart from the checkpoint sealed on it")

// The chains a batch leaves beyond their newest checkpoint, where it leaves
// them. A chain the store holds behind its checkpoint, or with another entry at
// the sealed sequence, lost entries the writer signed for: it is never
// extended, so their sequences stay free for the topic to be read into again.
func unsealed(chains []string, before map[string]Head, result linked, sealed map[string]*auditv1.Checkpoint) ([]audit.Chain, error) {
	var moved []audit.Chain
	for _, name := range chains {
		head, started := result.heads[name]
		if newest, found := sealed[name]; found {
			if !started || head.Sequence < newest.GetSequence() {
				return nil, fmt.Errorf("chain %q stands at %d, behind its checkpoint at %d: %w",
					name, head.Sequence, newest.GetSequence(), errDiverged)
			}
			if digest, known := digestAt(name, newest.GetSequence(), before, result.rows); known && !bytes.Equal(digest, newest.GetDigest()) {
				return nil, fmt.Errorf("chain %q holds another entry at %d than its checkpoint sealed: %w",
					name, newest.GetSequence(), errDiverged)
			}
			if head.Sequence == newest.GetSequence() {
				continue
			}
		}
		if started {
			moved = append(moved, audit.Chain{Name: name, Sequence: head.Sequence, Head: head.Digest})
		}
	}
	return moved, nil
}

func digestAt(chain string, sequence uint64, before map[string]Head, rows []Row) ([]byte, bool) {
	if head, found := before[chain]; found && head.Sequence == sequence {
		return head.Digest, true
	}
	for _, row := range rows {
		if row.Chain == chain && row.Sequence == sequence {
			return row.Digest, true
		}
	}
	return nil, false
}

// Signed at the writer's clock, to the millisecond the store keeps, and never
// before the checkpoint it follows, so a chain's checkpoints read in the order
// they were signed even after the clock went back.
func (w *Writer) seal(moved []audit.Chain, sealed map[string]*auditv1.Checkpoint) ([]*auditv1.Checkpoint, error) {
	now := w.now().UTC().Truncate(time.Millisecond)
	checkpoints := make([]*auditv1.Checkpoint, 0, len(moved))
	for _, at := range moved {
		var (
			previous      []byte
			prunedThrough uint64
			signedAt      = now
		)
		if newest, found := sealed[at.Name]; found {
			digest, err := audit.CheckpointDigest(newest)
			if err != nil {
				return nil, fmt.Errorf("follow the checkpoint of chain %q at %d: %v: %w", at.Name, newest.GetSequence(), err, errDiverged)
			}
			previous, prunedThrough = digest, newest.GetPrunedThrough()
			if before := newest.GetSignedAt().AsTime(); signedAt.Before(before) {
				signedAt = before
			}
		}
		checkpoint, err := audit.Seal(at, prunedThrough, previous, signedAt, w.key)
		if err != nil {
			return nil, fmt.Errorf("seal chain %q at %d: %v: %w", at.Name, at.Sequence, err, errDiverged)
		}
		checkpoints = append(checkpoints, checkpoint)
	}
	return checkpoints, nil
}
