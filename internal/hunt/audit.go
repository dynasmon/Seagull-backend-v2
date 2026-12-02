package hunt

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
)

const (
	AuditEntries      Dataset = "audit"
	AuditCheckpoints  Dataset = "audit_checkpoints"
	AuditVerification Dataset = "audit_verification"

	AuditEntriesPath      = "/v1/audit/entries"
	AuditCheckpointsPath  = "/v1/audit/checkpoints"
	AuditVerificationPath = "/v1/audit/verification"

	CodePrunedWhileVerified = "pruned_while_verified"
	CodeUnknownAction       = "unknown_action"

	defaultVerificationPage = 1024
	maxVerificationPage     = 4096
)

func chained(dataset Dataset) bool {
	return dataset == AuditEntries || dataset == AuditCheckpoints || dataset == AuditVerification
}

// What the read plane needs of the audit store: a page of entries and one of
// checkpoints, each held to its question, and the reads that verify one chain
// within the budget of the question that asked for it.
type AuditTrail interface {
	AuditEntries(ctx context.Context, asked AuditQuestion) (*auditv1.AuditPage, []string, error)
	AuditCheckpoints(ctx context.Context, asked CheckpointQuestion) (*auditv1.CheckpointPage, []string, error)
	AuditChain(asked VerificationQuestion) audit.ChainReader
}

type AuditQuestion struct {
	listing
	chains  []string
	window  TimeRange
	actions []string
	actors  []string
	targets []string
}

func (q AuditQuestion) Chains() []string  { return slices.Clone(q.chains) }
func (q AuditQuestion) Range() TimeRange  { return q.window }
func (q AuditQuestion) Actions() []string { return slices.Clone(q.actions) }
func (q AuditQuestion) Actors() []string  { return slices.Clone(q.actors) }
func (q AuditQuestion) Targets() []string { return slices.Clone(q.targets) }

type CheckpointQuestion struct {
	listing
	chain string
}

func (q CheckpointQuestion) Chain() string { return q.chain }

type VerificationQuestion struct {
	listing
	chain string
	state []byte
}

func (q VerificationQuestion) Chain() string { return q.chain }

func (c *Compiler) AuditEntries(scope Scope, asked *auditv1.AuditQuery) (AuditQuestion, error) {
	window, err := c.window(asked.GetRange())
	if err != nil {
		return AuditQuestion{}, err
	}
	question := AuditQuestion{window: window}
	if question.chains, err = chainsWithin(scope, asked.GetChains()); err != nil {
		return AuditQuestion{}, err
	}
	if question.actions, err = auditActions(asked.GetActions()); err != nil {
		return AuditQuestion{}, err
	}
	if question.actors, err = texts("actors", asked.GetActors()); err != nil {
		return AuditQuestion{}, err
	}
	if question.targets, err = texts("targets", asked.GetTargets()); err != nil {
		return AuditQuestion{}, err
	}
	question.listing, err = c.list(AuditEntries, scope, asked.GetLimit(), asked.GetCursor(),
		strings.Join(question.chains, ","), instantOf(window.Start), instantOf(window.End),
		strings.Join(question.actions, ","), strings.Join(question.actors, "\n"), strings.Join(question.targets, "\n"))
	return question, err
}

func (c *Compiler) AuditCheckpoints(scope Scope, asked *auditv1.CheckpointQuery) (CheckpointQuestion, error) {
	chain, err := chainWithin(scope, asked.GetChain())
	if err != nil {
		return CheckpointQuestion{}, err
	}
	question := CheckpointQuestion{chain: chain}
	question.listing, err = c.list(AuditCheckpoints, scope, asked.GetLimit(), asked.GetCursor(), chain)
	return question, err
}

// A verification carries where it stands from one page to the next in its
// cursor, signed with its chain and its page size like any position, so a
// caller can neither compose one nor spend it on another chain.
func (c *Compiler) AuditVerification(scope Scope, asked *auditv1.VerificationQuery) (VerificationQuestion, error) {
	chain, err := chainWithin(scope, asked.GetChain())
	if err != nil {
		return VerificationQuestion{}, err
	}
	page := defaultVerificationPage
	if limit := asked.GetLimit(); limit > 0 {
		if limit > maxVerificationPage {
			return VerificationQuestion{}, refusal(CodeLimitTooLarge, "limit", "a verification reads at most %d records a page", maxVerificationPage)
		}
		page = int(limit)
	}
	question := VerificationQuestion{chain: chain}
	if question.listing, err = c.listing(AuditVerification, scope, page, asked.GetCursor(), chain); err != nil {
		return VerificationQuestion{}, err
	}
	if after := question.After(); len(after) > 0 {
		question.state = []byte(after[0])
	}
	return question, nil
}

func chainsWithin(scope Scope, asked []string) ([]string, error) {
	if len(asked) == 0 {
		return scope.Chains(), nil
	}
	if len(asked) > maxValuesPerPredicate {
		return nil, refusal(CodeQueryTooLarge, "chains", "a question names at most %d chains", maxValuesPerPredicate)
	}
	kept := make([]string, 0, len(asked))
	for _, chain := range asked {
		if _, err := chainWithin(scope, chain); err != nil {
			return nil, err
		}
		if !slices.Contains(kept, chain) {
			kept = append(kept, chain)
		}
	}
	slices.Sort(kept)
	return kept, nil
}

func chainWithin(scope Scope, chain string) (string, error) {
	if !slices.Contains(scope.Chains(), chain) {
		return "", refusal(CodeUnscoped, "chain", "this caller may not read a chain it names")
	}
	return chain, nil
}

func auditActions(asked []auditv1.Event_Action) ([]string, error) {
	kept := make([]string, 0, len(asked))
	for _, action := range asked {
		if _, declared := auditv1.Event_Action_name[int32(action)]; !declared || action == auditv1.Event_ACTION_UNSPECIFIED {
			return nil, refusal(CodeUnknownAction, "actions", "%d is not an action the trail records", action)
		}
		if name := audit.ActionName(action); !slices.Contains(kept, name) {
			kept = append(kept, name)
		}
	}
	slices.Sort(kept)
	return kept, nil
}

type AuditorOptions struct {
	Trail    AuditTrail
	Compiler *Compiler
	Key      ed25519.PublicKey
	Metrics  *Metrics
	Logger   *slog.Logger
}

// The read plane of the audit trail: its entries and checkpoints as the store
// keeps them, for a reviewer and for an export that pages through them, and a
// verification of one chain with the public half of the key the audit writer
// seals with, which this process holds and cannot sign with.
type Auditor struct {
	trail  AuditTrail
	key    ed25519.PublicKey
	lister *Lister
}

func NewAuditor(options AuditorOptions) (*Auditor, error) {
	switch {
	case options.Trail == nil:
		return nil, errors.New("an auditor needs the store of the audit trail")
	case options.Compiler == nil:
		return nil, errors.New("an auditor needs a compiler to hold a question to its limits")
	case options.Metrics == nil:
		return nil, errors.New("an auditor needs metrics")
	case len(options.Key) != ed25519.PublicKeySize:
		return nil, errors.New("an auditor needs the Ed25519 public key the audit trail is sealed with")
	}
	logger := options.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Auditor{
		trail:  options.Trail,
		key:    options.Key,
		lister: &Lister{compiler: options.Compiler, metrics: options.Metrics, logger: logger},
	}, nil
}

func (a *Auditor) Entries(ctx context.Context, scope Scope, asked *auditv1.AuditQuery) (*auditv1.AuditPage, error) {
	question, err := a.lister.compiler.AuditEntries(scope, asked)
	if err != nil {
		return nil, a.lister.refused(AuditEntries, err)
	}
	return list(ctx, a.lister, question.listing,
		func(ctx context.Context) (*auditv1.AuditPage, []string, error) {
			return a.trail.AuditEntries(ctx, question)
		},
		func(page *auditv1.AuditPage) int { return len(page.GetEntries()) },
		func(page *auditv1.AuditPage, cursor string) { page.NextCursor = cursor })
}

func (a *Auditor) Checkpoints(ctx context.Context, scope Scope, asked *auditv1.CheckpointQuery) (*auditv1.CheckpointPage, error) {
	question, err := a.lister.compiler.AuditCheckpoints(scope, asked)
	if err != nil {
		return nil, a.lister.refused(AuditCheckpoints, err)
	}
	return list(ctx, a.lister, question.listing,
		func(ctx context.Context) (*auditv1.CheckpointPage, []string, error) {
			return a.trail.AuditCheckpoints(ctx, question)
		},
		func(page *auditv1.CheckpointPage) int { return len(page.GetCheckpoints()) },
		func(page *auditv1.CheckpointPage, cursor string) { page.NextCursor = cursor })
}

func (a *Auditor) Verification(ctx context.Context, scope Scope, asked *auditv1.VerificationQuery) (*auditv1.Verification, error) {
	question, err := a.lister.compiler.AuditVerification(scope, asked)
	if err != nil {
		return nil, a.lister.refused(AuditVerification, err)
	}
	verifier, err := audit.NewVerifier(question.chain, a.key)
	if question.state != nil {
		verifier, err = audit.ResumeVerifier(question.chain, a.key, question.state)
	}
	if err != nil {
		return nil, a.lister.refused(AuditVerification, refusal(CodeInvalidCursor, "cursor", "%s", err))
	}

	bounded, cancel := context.WithTimeout(ctx, question.Timeout())
	defer cancel()
	started := time.Now()
	page, more, err := verifier.Next(bounded, a.trail.AuditChain(question), question.Limit())
	elapsed := time.Since(started)
	switch {
	case errors.Is(err, audit.ErrPrunedWhileVerified):
		return nil, a.lister.refused(AuditVerification, refusal(CodePrunedWhileVerified, "cursor",
			"the chain was pruned past where this verification stood; start it again without a cursor"))
	case err != nil:
		a.lister.metrics.failed(AuditVerification, elapsed)
		return nil, fmt.Errorf("verify audit chain %q: %w", question.chain, err)
	}
	if more {
		if page.NextCursor, err = a.lister.compiler.resume(question.listing, []string{string(verifier.State())}); err != nil {
			a.lister.metrics.failed(AuditVerification, elapsed)
			return nil, fmt.Errorf("say where the verification of audit chain %q stands: %w", question.chain, err)
		}
	}

	var records int
	if last := page.GetLastSequence(); last > 0 {
		records = int(last - page.GetFirstSequence() + 1)
	}
	a.lister.metrics.answered(AuditVerification, records, elapsed)
	a.lister.logger.Info("audit_chain_verified",
		slog.String("chain", question.chain),
		slog.String("verdict", page.GetVerdict().String()),
		slog.String("through", strconv.FormatUint(page.GetLastSequence(), 10)),
		slog.Bool("more", more),
	)
	return page, nil
}
