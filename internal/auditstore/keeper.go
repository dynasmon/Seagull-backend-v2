package auditstore

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
)

const (
	OutcomeIntact = "intact"
	OutcomeBroken = "broken"
	OutcomeFailed = "failed"

	// How long a range stays sealed as pruned before its entries are removed. A
	// writer that read the checkpoint before it may still be sealing the chain
	// from that one, and its checkpoint, newer and carrying less, would then be
	// the one the chain is verified from. A batch lives seconds; this is far
	// beyond any of them.
	settle = time.Hour

	verificationAttempts = 3
)

// What keeping the trail needs of the store: the reads a verification makes,
// the chains there are, and what a retention seals and removes.
type Kept interface {
	audit.ChainReader
	Chains(ctx context.Context) ([]string, error)
	PrunedSince(ctx context.Context, chain string, through uint64) (time.Time, error)
	Prune(ctx context.Context, chain string, through uint64) (uint64, error)
	AppendCheckpoints(ctx context.Context, checkpoints []*auditv1.Checkpoint) error
}

type KeeperOptions struct {
	Store       Kept
	Metrics     *Metrics
	Logger      *slog.Logger
	SigningKey  ed25519.PrivateKey
	Now         func() time.Time
	Interval    time.Duration
	FirstPass   time.Duration
	Retention   time.Duration
	PageRecords int
	Timeout     time.Duration
}

// The keeper verifies every chain of the trail on an interval, with the public
// half of the key the writer seals with, and prunes a chain only once it
// verified: what was tampered with is never sealed away as pruned. A range is
// pruned in two passes. One seals it, at the chain's newest checkpoint, as
// pruned through the newest checkpoint on the chain's path signed before the
// retention; a later one removes it once that seal has settled. Every pass
// decides from the store alone, so replicas that keep the same trail at once
// seal the same ranges and remove the same rows.
type Keeper struct {
	store       Kept
	metrics     *Metrics
	logger      *slog.Logger
	key         ed25519.PrivateKey
	public      ed25519.PublicKey
	now         func() time.Time
	interval    time.Duration
	firstPass   time.Duration
	retention   time.Duration
	pageRecords int
	timeout     time.Duration
}

func NewKeeper(options KeeperOptions) (*Keeper, error) {
	switch {
	case options.Store == nil:
		return nil, errors.New("the audit keeper needs the store it keeps")
	case options.Metrics == nil:
		return nil, errors.New("the audit keeper needs metrics")
	case options.Logger == nil:
		return nil, errors.New("the audit keeper needs a logger")
	case len(options.SigningKey) != ed25519.PrivateKeySize:
		return nil, errors.New("the audit keeper needs the Ed25519 key a pruned range is sealed with")
	case options.Interval <= 0 || options.FirstPass < 0:
		return nil, errors.New("the audit keeper needs a positive interval between its passes")
	case options.Retention <= settle:
		return nil, fmt.Errorf("the audit keeper keeps a chain longer than the %s a pruned range settles for", settle)
	case options.PageRecords <= 0 || options.Timeout <= 0:
		return nil, errors.New("the audit keeper needs a page size and a read budget")
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	return &Keeper{
		store:       options.Store,
		metrics:     options.Metrics,
		logger:      options.Logger,
		key:         options.SigningKey,
		public:      options.SigningKey.Public().(ed25519.PublicKey),
		now:         options.Now,
		interval:    options.Interval,
		firstPass:   options.FirstPass,
		retention:   options.Retention,
		pageRecords: options.PageRecords,
		timeout:     options.Timeout,
	}, nil
}

func (k *Keeper) Name() string { return "audit-keeper" }

func (k *Keeper) Run(ctx context.Context) error {
	wait := k.firstPass
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		k.Pass(ctx)
		wait = k.interval
	}
}

// Pass keeps every chain once and reports how many it found broken.
func (k *Keeper) Pass(ctx context.Context) int {
	chains, err := within(ctx, k.timeout, k.store.Chains)
	if err != nil {
		k.metrics.verified(OutcomeFailed)
		k.logger.Error("audit_chains_unread", slog.String("error", err.Error()))
		return 0
	}
	broken := 0
	for _, chain := range chains {
		if ctx.Err() != nil {
			return broken
		}
		if k.keep(ctx, chain) == OutcomeBroken {
			broken++
		}
	}
	k.metrics.brokenChains(broken)
	return broken
}

func (k *Keeper) keep(ctx context.Context, chain string) string {
	verifier, verified, err := k.verify(ctx, chain)
	switch {
	case err != nil:
		k.metrics.verified(OutcomeFailed)
		k.logger.Error("audit_chain_unverified", slog.String("chain", chain), slog.String("error", err.Error()))
		return OutcomeFailed
	case verified.GetVerdict() == auditv1.Verification_VERDICT_BROKEN:
		k.metrics.verified(OutcomeBroken)
		k.logger.Error("audit_chain_broken",
			slog.String("chain", chain),
			slog.Uint64("broken_at", verified.GetBrokenAt()),
			slog.String("cause", verified.GetCause().String()),
			slog.Uint64("pruned_through", verified.GetPrunedThrough()),
		)
		return OutcomeBroken
	}
	k.metrics.verified(OutcomeIntact)
	if err := k.prune(ctx, chain, verifier); err != nil {
		k.logger.Error("audit_chain_not_pruned", slog.String("chain", chain), slog.String("error", err.Error()))
	}
	return OutcomeIntact
}

func (k *Keeper) verify(ctx context.Context, chain string) (*audit.Verifier, *auditv1.Verification, error) {
	for range verificationAttempts {
		verifier, verified, err := k.verifyOnce(ctx, chain)
		if !errors.Is(err, audit.ErrPrunedWhileVerified) {
			return verifier, verified, err
		}
	}
	return nil, nil, fmt.Errorf("chain %q was pruned under %d verifications in a row", chain, verificationAttempts)
}

func (k *Keeper) verifyOnce(ctx context.Context, chain string) (*audit.Verifier, *auditv1.Verification, error) {
	verifier, err := audit.NewVerifier(chain, k.public)
	if err != nil {
		return nil, nil, err
	}
	verifier.RetainSince(k.now().Add(-k.retention))
	for {
		step, err := within(ctx, k.timeout, func(ctx context.Context) (verified, error) {
			page, more, err := verifier.Next(ctx, k.store, k.pageRecords)
			return verified{page: page, more: more}, err
		})
		if err != nil {
			return nil, nil, err
		}
		if !step.more {
			return verifier, step.page, nil
		}
	}
}

type verified struct {
	page *auditv1.Verification
	more bool
}

func (k *Keeper) prune(ctx context.Context, chain string, verifier *audit.Verifier) error {
	ctx, cancel := context.WithTimeout(ctx, k.timeout)
	defer cancel()
	newest, err := k.store.Newest(ctx, chain)
	if err != nil || newest == nil {
		return err
	}
	now := k.now()
	if through := newest.GetPrunedThrough(); through > 0 {
		since, err := k.store.PrunedSince(ctx, chain, through)
		if err != nil {
			return err
		}
		if now.Sub(since) >= settle {
			removed, err := k.store.Prune(ctx, chain, through)
			if err != nil {
				return err
			}
			if removed > 0 {
				k.metrics.pruned(removed)
				k.logger.Info("audit_chain_pruned", slog.String("chain", chain), slog.Uint64("through", through), slog.Uint64("entries", removed))
			}
		}
	}

	through, prunable := verifier.Prunable()
	if !prunable || through <= newest.GetPrunedThrough() || through >= newest.GetSequence() {
		return nil
	}
	previous, err := audit.CheckpointDigest(newest)
	if err != nil {
		return err
	}
	signedAt := now.UTC().Truncate(time.Millisecond)
	if after := newest.GetSignedAt().AsTime().Add(time.Millisecond); signedAt.Before(after) {
		signedAt = after
	}
	checkpoint, err := audit.Seal(audit.From(newest), through, previous, signedAt, k.key)
	if err != nil {
		return err
	}
	if err := k.store.AppendCheckpoints(ctx, []*auditv1.Checkpoint{checkpoint}); err != nil {
		return fmt.Errorf("seal chain %q as pruned through %d: %w", chain, through, err)
	}
	k.metrics.sealedPruned()
	k.logger.Info("audit_range_sealed", slog.String("chain", chain), slog.Uint64("pruned_through", through), slog.Uint64("sequence", newest.GetSequence()))
	return nil
}

func within[T any](ctx context.Context, timeout time.Duration, read func(context.Context) (T, error)) (T, error) {
	bounded, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return read(bounded)
}
