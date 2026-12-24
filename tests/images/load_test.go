//go:build images

package images_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/ingest"
	agentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/agent/v1"
)

const (
	tenant        = "default"
	analyst       = "dev-analyst"
	administrator = "dev-admin"

	deliveredIn = 90 * time.Second
)

// What the platform answered it had done, by what each thing is: a set keeps
// every identity, and newest only the last of each agent, as the store does.
type ledger struct {
	mu     sync.Mutex
	sets   map[string][]string
	newest map[string]map[string]string
	failed error
}

func (l *ledger) keep(set string, identities ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sets[set] = append(l.sets[set], identities...)
}

func (l *ledger) kept(set string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Sorted(slices.Values(l.sets[set]))
}

func (l *ledger) renew(kind, agent, identity string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.newest[kind] == nil {
		l.newest[kind] = map[string]string{}
	}
	l.newest[kind][agent] = identity
}

func (l *ledger) fail(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failed == nil {
		l.failed = err
	}
}

func (l *ledger) failure() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.failed
}

// The platform at work over every listener it has: a fleet that enrolled sends
// each batch until it is acknowledged, two copies of one installation among
// it, while an operator mints and an analyst asks.
type load struct {
	ledger
	p        *platform
	fleet    []*member
	copied   string
	operator *http.Client
	analyst  *http.Client
	signing  sync.Mutex
	session  string
	began    time.Time
	cancel   context.CancelFunc
	draining chan struct{}
	working  sync.WaitGroup
}

func (p *platform) loaded(t *testing.T) *load {
	t.Helper()
	p.served(t)
	p.loading.enter(t, func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		started, err := p.newLoad(ctx)
		if err != nil {
			return err
		}
		p.load = started
		return p.flowing(ctx)
	})
	return p.load
}

func (p *platform) newLoad(ctx context.Context) (*load, error) {
	running, cancel := context.WithCancel(context.Background())
	l := &load{
		ledger: ledger{sets: map[string][]string{}, newest: map[string]map[string]string{}},
		p:      p, began: time.Now().UTC(), cancel: cancel, draining: make(chan struct{}),
	}
	if err := l.prepare(ctx); err != nil {
		cancel()
		return nil, err
	}
	for index, m := range l.fleet[:reporting+copying] {
		if index >= reporting {
			staggered := time.Duration(index-reporting) * silentAfter / copying
			l.repeat(staggered, time.Second, func(round int) { l.deliver(running, m, ingest.StatusPath, l.copies(m, round)) })
			continue
		}
		l.repeat(0, 500*time.Millisecond, func(round int) { l.deliver(running, m, ingest.EventsPath, l.events(m, round)) })
		l.repeat(0, time.Second, func(round int) { l.deliver(running, m, ingest.StatusPath, l.report(m, round)) })
		l.repeat(0, 2*time.Second, func(round int) { l.deliver(running, m, ingest.InventoryPath, l.scan(m, round, round%2 == 0)) })
		l.repeat(0, 2*time.Second, func(round int) { l.deliver(running, m, ingest.AssessmentsPath, l.assessment(m, round)) })
	}
	l.repeat(0, 500*time.Millisecond, func(int) { l.unlessRefused(l.token(running)) })
	l.repeat(0, 500*time.Millisecond, func(round int) { l.unlessRefused(l.question(running, round)) })
	return l, nil
}

func (l *load) prepare(ctx context.Context) (err error) {
	if l.operator, err = l.p.caller(l.p.material.operators, administrator); err != nil {
		return err
	}
	if l.analyst, err = l.p.caller(l.p.material.operators, analyst); err != nil {
		return err
	}
	minted, err := l.mint(ctx, &agentv1.EnrollmentTokenRequest{
		TenantId: tenant, Scope: &agentv1.EnrollmentTokenRequest_NamePrefix{NamePrefix: "images"},
		ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)), Uses: reporting + copying + copiedOnce,
	})
	if err != nil {
		return fmt.Errorf("mint the token the fleet enrolls with: %w", err)
	}
	for range reporting + copying + copiedOnce {
		enrolled, err := l.enroll(ctx, minted.GetSecret())
		if err != nil {
			return fmt.Errorf("enroll an agent: %w", err)
		}
		if err := l.admitted(ctx, enrolled); err != nil {
			return err
		}
		l.fleet = append(l.fleet, enrolled)
	}
	return nil
}

func (l *load) repeat(later, pace time.Duration, work func(round int)) {
	l.working.Go(func() {
		for round, wait := 0, later; ; round, wait = round+1, pace {
			select {
			case <-l.draining:
				return
			case <-time.After(wait):
				work(round)
			}
		}
	})
}

// Every batch in hand is acknowledged before the load is over, and the last
// scan leaves each agent exposed, so that what is open at the end is known.
func (l *load) finish() error {
	defer l.cancel()
	close(l.draining)
	finished := make(chan struct{})
	go func() {
		l.working.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(deliveredIn):
		return errors.Join(l.failure(), fmt.Errorf("the fleet still held batches %s after it stopped making them", deliveredIn))
	}
	ctx, cancel := context.WithTimeout(context.Background(), deliveredIn)
	defer cancel()
	for _, m := range l.fleet[:reporting] {
		l.deliver(ctx, m, ingest.InventoryPath, l.scan(m, lastRound, true))
	}
	return errors.Join(l.failure(), ctx.Err())
}
