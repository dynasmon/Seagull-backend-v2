package hunt_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/hunt"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
)

// A trail of one sealed chain per tenant, three entries long, that remembers
// what it was asked.
type ledgerShelf struct {
	key     ed25519.PrivateKey
	entries map[string][]*auditv1.Entry
	sealed  map[string]*auditv1.Checkpoint

	askedEntries     *hunt.AuditQuestion
	askedCheckpoints *hunt.CheckpointQuestion
}

func newLedgerShelf(t *testing.T, chains ...string) *ledgerShelf {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	shelf := &ledgerShelf{key: key, entries: map[string][]*auditv1.Entry{}, sealed: map[string]*auditv1.Checkpoint{}}
	for _, name := range chains {
		chain := audit.Chain{Name: name}
		for range 3 {
			entry, next, err := chain.Append([]byte("event"))
			if err != nil {
				t.Fatal(err)
			}
			shelf.entries[name], chain = append(shelf.entries[name], entry), next
		}
		if shelf.sealed[name], err = audit.Seal(chain, 0, nil, time.Now().UTC(), key); err != nil {
			t.Fatal(err)
		}
	}
	return shelf
}

func (s *ledgerShelf) AuditEntries(_ context.Context, asked hunt.AuditQuestion) (*auditv1.AuditPage, []string, error) {
	s.askedEntries = &asked
	return &auditv1.AuditPage{}, nil, nil
}

func (s *ledgerShelf) AuditCheckpoints(_ context.Context, asked hunt.CheckpointQuestion) (*auditv1.CheckpointPage, []string, error) {
	s.askedCheckpoints = &asked
	return &auditv1.CheckpointPage{}, nil, nil
}

func (s *ledgerShelf) AuditChain(hunt.VerificationQuestion) audit.ChainReader { return s }

func (s *ledgerShelf) Newest(_ context.Context, chain string) (*auditv1.Checkpoint, error) {
	return s.sealed[chain], nil
}

func (s *ledgerShelf) Head(_ context.Context, chain string) (uint64, error) {
	return uint64(len(s.entries[chain])), nil
}

func (s *ledgerShelf) Before(context.Context, string, audit.Position, int) ([]*auditv1.Checkpoint, error) {
	return nil, nil
}

func (s *ledgerShelf) Entries(_ context.Context, chain string, after, through uint64) ([]*auditv1.Entry, error) {
	var read []*auditv1.Entry
	for _, entry := range s.entries[chain] {
		if entry.GetSequence() > after && entry.GetSequence() <= through {
			read = append(read, entry)
		}
	}
	return read, nil
}

func (s *ledgerShelf) Checkpoints(_ context.Context, chain string, after, through uint64) ([]*auditv1.Checkpoint, error) {
	if sealed := s.sealed[chain]; sealed != nil && sealed.GetSequence() > after && sealed.GetSequence() <= through {
		return []*auditv1.Checkpoint{sealed}, nil
	}
	return nil, nil
}

func auditor(t *testing.T, trail *ledgerShelf) *hunt.Auditor {
	t.Helper()
	built, err := hunt.NewAuditor(hunt.AuditorOptions{
		Trail:    trail,
		Compiler: compiler(t),
		Key:      trail.key.Public().(ed25519.PublicKey),
		Metrics:  hunt.NewMetrics(metrics.New("auditing")),
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("build the auditor: %v", err)
	}
	return built
}

func auditRefusedAs(t *testing.T, err error, code, field string) {
	t.Helper()
	var refused *hunt.Refusal
	if !errors.As(err, &refused) || refused.Code != code || refused.Field != field {
		t.Fatalf("answered %v, want a refusal %q on %q", err, code, field)
	}
}

func TestATenantsAuditorReadsItsChainsAndNoOther(t *testing.T) {
	trail := newLedgerShelf(t)
	reviewer := auditor(t, trail)
	scope := scoped(t, "globex", "acme")

	if _, err := reviewer.Entries(context.Background(), scope, &auditv1.AuditQuery{Range: window(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if chains := trail.askedEntries.Chains(); !slices.Equal(chains, []string{"acme", "globex"}) {
		t.Errorf("the trail was asked for %q, want every tenant's chain and not the platform's", chains)
	}
	if _, err := reviewer.Entries(context.Background(), scope, &auditv1.AuditQuery{Range: window(time.Hour), Chains: []string{"acme", "acme"}}); err != nil {
		t.Fatal(err)
	}
	if chains := trail.askedEntries.Chains(); !slices.Equal(chains, []string{"acme"}) {
		t.Errorf("a chain named twice was asked as %q", chains)
	}

	for name, ask := range map[string]func() error{
		"the platform's entries": func() error {
			_, err := reviewer.Entries(context.Background(), scope, &auditv1.AuditQuery{Range: window(time.Hour), Chains: []string{"acme", ""}})
			return err
		},
		"another tenant's checkpoints": func() error {
			_, err := reviewer.Checkpoints(context.Background(), scope, &auditv1.CheckpointQuery{Chain: "initech"})
			return err
		},
		"the platform's verification": func() error {
			_, err := reviewer.Verification(context.Background(), scope, &auditv1.VerificationQuery{Chain: ""})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) { auditRefusedAs(t, ask(), hunt.CodeUnscoped, "chain") })
	}
}

func TestAnAuditListingIsRefusedWhatItCannotAsk(t *testing.T) {
	reviewer := auditor(t, newLedgerShelf(t))
	scope := scoped(t, "acme")

	_, err := reviewer.Entries(context.Background(), scope, &auditv1.AuditQuery{})
	auditRefusedAs(t, err, hunt.CodeMissingRange, "range")
	_, err = reviewer.Entries(context.Background(), scope, &auditv1.AuditQuery{Range: window(time.Hour), Actions: []auditv1.Event_Action{auditv1.Event_ACTION_UNSPECIFIED}})
	auditRefusedAs(t, err, hunt.CodeUnknownAction, "actions")
	_, err = reviewer.Entries(context.Background(), scope, &auditv1.AuditQuery{Range: window(time.Hour), Actions: []auditv1.Event_Action{9999}})
	auditRefusedAs(t, err, hunt.CodeUnknownAction, "actions")
	_, err = reviewer.Verification(context.Background(), scope, &auditv1.VerificationQuery{Chain: "acme", Limit: 4097})
	auditRefusedAs(t, err, hunt.CodeLimitTooLarge, "limit")
}

// A verification's cursor carries where it stands, signed with its chain: it
// takes the next page of that chain on, and is refused for another.
func TestAVerificationGoesOnFromItsCursorOnItsOwnChainAlone(t *testing.T) {
	trail := newLedgerShelf(t, "acme", "globex")
	reviewer := auditor(t, trail)
	scope := scoped(t, "acme", "globex")

	first, err := reviewer.Verification(context.Background(), scope, &auditv1.VerificationQuery{Chain: "acme", Limit: 1})
	if err != nil || first.GetNextCursor() == "" || first.GetLastSequence() != 0 {
		t.Fatalf("the first page answered %v (%v), want the checkpoints followed and a cursor", first, err)
	}
	_, err = reviewer.Verification(context.Background(), scope, &auditv1.VerificationQuery{Chain: "globex", Limit: 1, Cursor: first.GetNextCursor()})
	auditRefusedAs(t, err, hunt.CodeInvalidCursor, "cursor")
	_, err = reviewer.Verification(context.Background(), scope, &auditv1.VerificationQuery{Chain: "acme", Limit: 2, Cursor: first.GetNextCursor()})
	auditRefusedAs(t, err, hunt.CodeInvalidCursor, "cursor")

	asked, read := &auditv1.VerificationQuery{Chain: "acme", Limit: 1, Cursor: first.GetNextCursor()}, []uint64{}
	for range 10 {
		page, err := reviewer.Verification(context.Background(), scope, asked)
		if err != nil {
			t.Fatal(err)
		}
		if page.GetLastSequence() > 0 {
			read = append(read, page.GetLastSequence())
		}
		if asked.Cursor = page.GetNextCursor(); asked.Cursor == "" {
			if page.GetVerdict() != auditv1.Verification_VERDICT_INTACT || page.GetSealedThrough() != 3 {
				t.Fatalf("the chain ended as %v", page)
			}
			break
		}
	}
	if !slices.Equal(read, []uint64{1, 2, 3}) {
		t.Fatalf("the pages read through %v, want one entry each", read)
	}
}
