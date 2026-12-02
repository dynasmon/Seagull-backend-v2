package e2e_test

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/hunt"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
	controlv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/control/v1"
	huntv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/hunt/v1"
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

func refusedAs(t *testing.T, response *http.Response, body []byte, status int, code string) {
	t.Helper()
	var refusal huntv1.Refusal
	if err := proto.Unmarshal(body, &refusal); err != nil || response.StatusCode != status || refusal.GetCode() != code {
		t.Fatalf("answered %d %q (%v), want %d %q", response.StatusCode, refusal.GetCode(), err, status, code)
	}
}

func TestAnAuditorReadsItsTenantsChainsAndThePlatformsOnlyWhenItsBindingReachesThePlatform(t *testing.T) {
	plane := startQueryAPI(t, &answering{})
	tenantAuditor := plane.caller(t, "auditor-acme", []string{"acme"})
	platformAuditor := plane.caller(t, "auditor-platform", nil)

	if response, body := plane.list(t, tenantAuditor, http.MethodPost, hunt.AuditEntriesPath, &auditv1.AuditQuery{Range: lastHour()}); response.StatusCode != http.StatusOK {
		t.Fatalf("a tenant's auditor was answered %d: %s", response.StatusCode, body)
	}
	response, body := plane.list(t, tenantAuditor, http.MethodPost, hunt.AuditEntriesPath, &auditv1.AuditQuery{Range: lastHour(), Chains: []string{""}})
	refusedAs(t, response, body, http.StatusForbidden, hunt.CodeUnscoped)
	response, body = plane.list(t, tenantAuditor, http.MethodPost, hunt.AuditVerificationPath, &auditv1.VerificationQuery{Chain: "globex"})
	refusedAs(t, response, body, http.StatusForbidden, hunt.CodeUnscoped)

	if response, body := plane.list(t, platformAuditor, http.MethodPost, hunt.AuditEntriesPath, &auditv1.AuditQuery{Range: lastHour()}); response.StatusCode != http.StatusOK {
		t.Fatalf("the platform's auditor was answered %d: %s", response.StatusCode, body)
	}
	asked := plane.trail.chainsAsked()
	if len(asked) != 2 || !slices.Equal(asked[0], []string{"acme"}) || !slices.Equal(asked[1], []string{"", "acme"}) {
		t.Fatalf("the trail was asked for %q, want acme's chain, then the platform's and acme's", asked)
	}

	analyst := plane.caller(t, "analyst-01", []string{"acme"})
	for path, question := range map[string]proto.Message{
		hunt.AuditEntriesPath:      &auditv1.AuditQuery{Range: lastHour()},
		hunt.AuditCheckpointsPath:  &auditv1.CheckpointQuery{Chain: "acme"},
		hunt.AuditVerificationPath: &auditv1.VerificationQuery{Chain: "acme"},
	} {
		response, body := plane.list(t, analyst, http.MethodPost, path, question)
		refusedAs(t, response, body, http.StatusForbidden, hunt.CodeForbidden)
	}
}

func (q *queryPlane) verify(t *testing.T, client *http.Client, chain string, limit uint32) *auditv1.Verification {
	t.Helper()
	asked := &auditv1.VerificationQuery{Chain: chain, Limit: limit}
	for range 100 {
		response, body := q.list(t, client, http.MethodPost, hunt.AuditVerificationPath, asked)
		if response.StatusCode != http.StatusOK {
			t.Fatalf("a verification page was answered %d: %s", response.StatusCode, body)
		}
		var page auditv1.Verification
		if err := proto.Unmarshal(body, &page); err != nil {
			t.Fatal(err)
		}
		if page.GetNextCursor() == "" {
			return &page
		}
		asked.Cursor = page.GetNextCursor()
	}
	t.Fatal("the verification never ended")
	return nil
}

func TestAChainIsVerifiedThroughTheReadPlaneOnePageAfterAnother(t *testing.T) {
	plane := startQueryAPI(t, &answering{})
	auditor := plane.caller(t, "auditor-platform", nil)

	verified := plane.verify(t, auditor, "", 2)
	if verified.GetVerdict() != auditv1.Verification_VERDICT_INTACT || verified.GetSealedThrough() != 6 ||
		!bytes.Equal(verified.GetKeyId(), audit.KeyID(plane.trail.public())) {
		t.Fatalf("the platform's chain verified as %v", verified)
	}

	plane.trail.alter("acme", 4)
	broken := plane.verify(t, auditor, "acme", 2)
	if broken.GetVerdict() != auditv1.Verification_VERDICT_BROKEN || broken.GetBrokenAt() != 4 ||
		broken.GetCause() != auditv1.Verification_BREAK_DIGEST_MISMATCH {
		t.Fatalf("a chain with an altered entry verified as %v", broken)
	}

	response, body := plane.list(t, auditor, http.MethodPost, hunt.AuditVerificationPath, &auditv1.VerificationQuery{Chain: "", Limit: 1})
	var first auditv1.Verification
	if err := proto.Unmarshal(body, &first); err != nil || response.StatusCode != http.StatusOK || first.GetNextCursor() == "" {
		t.Fatalf("the first page answered %d with cursor %q (%v)", response.StatusCode, first.GetNextCursor(), err)
	}
	response, body = plane.list(t, auditor, http.MethodPost, hunt.AuditVerificationPath,
		&auditv1.VerificationQuery{Chain: "acme", Limit: 1, Cursor: first.GetNextCursor()})
	refusedAs(t, response, body, http.StatusUnprocessableEntity, hunt.CodeInvalidCursor)
}

func TestReadingTheAuditTrailIsOnTheAuditTrailOfEachChainRead(t *testing.T) {
	plane := startQueryAPI(t, &answering{})
	auditor := plane.caller(t, "auditor-platform", nil)

	if response, body := plane.list(t, auditor, http.MethodPost, hunt.AuditCheckpointsPath, &auditv1.CheckpointQuery{Chain: "acme"}); response.StatusCode != http.StatusOK {
		t.Fatalf("the checkpoints were answered %d: %s", response.StatusCode, body)
	}
	if response, body := plane.list(t, auditor, http.MethodPost, hunt.AuditEntriesPath, &auditv1.AuditQuery{Range: lastHour()}); response.StatusCode != http.StatusOK {
		t.Fatalf("the entries were answered %d: %s", response.StatusCode, body)
	}

	events := plane.audited.eventually(t, 3)
	if len(events) != 3 {
		t.Fatalf("the audit topic holds %d events, want one for the checkpoints and one per chain the entries were read from", len(events))
	}
	var chains []string
	for index, recorded := range events {
		dataset := string(hunt.AuditEntries)
		if index == 0 {
			dataset = string(hunt.AuditCheckpoints)
		}
		if recorded.GetAction() != auditv1.Event_ACTION_QUESTION_ASKED || recorded.GetTarget().GetResource() != controlv1.Resource_RESOURCE_AUDIT ||
			recorded.GetQuestion().GetDataset() != dataset || recorded.GetActor().GetSubject() != "auditor-platform" {
			t.Fatalf("a read of the trail was recorded as %v", recorded)
		}
		chains = append(chains, recorded.GetTenantId())
	}
	if !slices.Equal(chains, []string{"acme", "", "acme"}) {
		t.Fatalf("the reads were recorded on %q", chains)
	}
}
