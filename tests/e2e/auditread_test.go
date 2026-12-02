package e2e_test

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/hunt"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
)

// The audit trail as the read plane finds it in the store: three chains of six
// entries, each sealed at its third and its sixth by a key of this test's.
type keptTrail struct {
	mu          sync.Mutex
	key         ed25519.PrivateKey
	entries     map[string][]*auditv1.Entry
	checkpoints map[string][]*auditv1.Checkpoint
	asked       [][]string
}

func newKeptTrail(t *testing.T) *keptTrail {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trail := &keptTrail{key: key, entries: map[string][]*auditv1.Entry{}, checkpoints: map[string][]*auditv1.Checkpoint{}}
	signed := time.Now().Add(-time.Hour).UTC().Truncate(time.Millisecond)
	for _, name := range []string{"", "acme", "globex"} {
		var (
			chain  = audit.Chain{Name: name}
			newest []byte
		)
		for sequence := 1; sequence <= 6; sequence++ {
			entry, next, err := chain.Append(fmt.Appendf(nil, "event %d of %q", sequence, name))
			if err != nil {
				t.Fatal(err)
			}
			trail.entries[name], chain = append(trail.entries[name], entry), next
			if sequence%3 != 0 {
				continue
			}
			signed = signed.Add(time.Second)
			checkpoint, err := audit.Seal(chain, 0, newest, signed, key)
			if err != nil {
				t.Fatal(err)
			}
			if newest, err = audit.CheckpointDigest(checkpoint); err != nil {
				t.Fatal(err)
			}
			trail.checkpoints[name] = append(trail.checkpoints[name], checkpoint)
		}
	}
	return trail
}

func (k *keptTrail) public() ed25519.PublicKey { return k.key.Public().(ed25519.PublicKey) }

func (k *keptTrail) chainsAsked() [][]string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.asked)
}

func (k *keptTrail) alter(chain string, sequence uint64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.entries[chain][sequence-1].Event = []byte("an event that never happened")
}

func (k *keptTrail) AuditEntries(_ context.Context, asked hunt.AuditQuestion) (*auditv1.AuditPage, []string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.asked = append(k.asked, asked.Chains())
	page := &auditv1.AuditPage{}
	for _, chain := range asked.Chains() {
		page.Entries = append(page.Entries, k.entries[chain]...)
	}
	if len(page.Entries) == 0 {
		return page, nil, nil
	}
	last := page.Entries[len(page.Entries)-1]
	return page, []string{"0", last.GetChain(), fmt.Sprint(last.GetSequence())}, nil
}

func (k *keptTrail) AuditCheckpoints(_ context.Context, asked hunt.CheckpointQuestion) (*auditv1.CheckpointPage, []string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	held := slices.Clone(k.checkpoints[asked.Chain()])
	slices.Reverse(held)
	if len(held) == 0 {
		return &auditv1.CheckpointPage{}, nil, nil
	}
	return &auditv1.CheckpointPage{Checkpoints: held}, []string{fmt.Sprint(held[len(held)-1].GetSequence())}, nil
}

func (k *keptTrail) AuditChain(hunt.VerificationQuestion) audit.ChainReader { return k }

func (k *keptTrail) Newest(_ context.Context, chain string) (*auditv1.Checkpoint, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	held := k.checkpoints[chain]
	if len(held) == 0 {
		return nil, nil
	}
	return held[len(held)-1], nil
}

func (k *keptTrail) Head(_ context.Context, chain string) (uint64, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return uint64(len(k.entries[chain])), nil
}

func (k *keptTrail) Before(_ context.Context, chain string, at audit.Position, limit int) ([]*auditv1.Checkpoint, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var before []*auditv1.Checkpoint
	for _, checkpoint := range k.checkpoints[chain] {
		if cmp.Or(cmp.Compare(checkpoint.GetSequence(), at.Sequence), checkpoint.GetSignedAt().AsTime().Compare(at.SignedAt),
			bytes.Compare(checkpoint.GetSignature(), at.Signature)) < 0 {
			before = append(before, checkpoint)
		}
	}
	slices.Reverse(before)
	return before[:min(limit, len(before))], nil
}

func (k *keptTrail) Entries(_ context.Context, chain string, after, through uint64) ([]*auditv1.Entry, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var read []*auditv1.Entry
	for _, entry := range k.entries[chain] {
		if entry.GetSequence() > after && entry.GetSequence() <= through {
			read = append(read, proto.Clone(entry).(*auditv1.Entry))
		}
	}
	return read, nil
}

func (k *keptTrail) Checkpoints(_ context.Context, chain string, after, through uint64) ([]*auditv1.Checkpoint, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var read []*auditv1.Checkpoint
	for _, checkpoint := range k.checkpoints[chain] {
		if checkpoint.GetSequence() > after && checkpoint.GetSequence() <= through {
			read = append(read, checkpoint)
		}
	}
	return read, nil
}
