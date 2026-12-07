package health

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"
)

type Status string

const (
	StatusOK       Status = "ok"
	StatusDegraded Status = "degraded"
	StatusDraining Status = "draining"
)

type Check func(ctx context.Context) error

type ComponentReport struct {
	Name    string
	Status  Status
	Failure string
	Latency time.Duration
}

type Report struct {
	Status     Status
	Components []ComponentReport
}

func (r Report) Ready() bool { return r.Status == StatusOK }

type Registry struct {
	ttl          time.Duration
	checkTimeout time.Duration
	now          func() time.Time

	mu       sync.Mutex
	checks   map[string]Check
	running  map[string]*run
	draining bool
	cached   Report
	cachedAt time.Time
}

type Option func(*Registry)

func WithClock(now func() time.Time) Option {
	return func(r *Registry) { r.now = now }
}

func New(ttl, checkTimeout time.Duration, options ...Option) *Registry {
	registry := &Registry{
		ttl:          ttl,
		checkTimeout: checkTimeout,
		now:          time.Now,
		checks:       map[string]Check{},
		running:      map[string]*run{},
	}
	for _, option := range options {
		option(registry)
	}
	return registry
}

func (r *Registry) Register(name string, check Check) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checks[name] = check
	delete(r.running, name)
	r.cachedAt = time.Time{}
}

func (r *Registry) Drain() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.draining = true
	r.cachedAt = time.Time{}
}

func (r *Registry) Readiness(ctx context.Context) Report {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.draining {
		return Report{Status: StatusDraining}
	}
	if !r.cachedAt.IsZero() && r.now().Sub(r.cachedAt) < r.ttl {
		return r.cached
	}

	report := r.evaluate(ctx)
	r.cached = report
	r.cachedAt = r.now()
	return report
}

func (r *Registry) evaluate(ctx context.Context) Report {
	names := make([]string, 0, len(r.checks))
	for name := range r.checks {
		names = append(names, name)
	}
	sort.Strings(names)

	report := Report{Status: StatusOK, Components: make([]ComponentReport, 0, len(names))}
	for _, name := range names {
		started := r.now()
		err := r.ask(ctx, name)

		component := ComponentReport{Name: name, Status: StatusOK, Latency: r.now().Sub(started)}
		if err != nil {
			component.Status = StatusDegraded
			component.Failure = err.Error()
			report.Status = StatusDegraded
		}
		report.Components = append(report.Components, component)
	}
	return report
}

type run struct {
	done chan struct{}
	err  error
}

func (r *run) finished() bool {
	select {
	case <-r.done:
		return true
	default:
		return false
	}
}

// A check is answered for within its budget even when it does not honour its
// context, as a driver blocked in a handshake on a hung server does not: the
// verdict stops waiting and calls it degraded, and the run it left is not started
// again until it returns, so a hung dependency holds one goroutine per check
// rather than one per probe.
func (r *Registry) ask(ctx context.Context, name string) error {
	pending, held := r.running[name]
	if !held || pending.finished() {
		pending = &run{done: make(chan struct{})}
		r.running[name] = pending
		check := r.checks[name]
		checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.checkTimeout)
		go func() {
			defer cancel()
			defer close(pending.done)
			defer func() {
				if recovered := recover(); recovered != nil {
					pending.err = fmt.Errorf("the check panicked: %v", recovered)
				}
			}()
			pending.err = check(checkCtx)
		}()
	}

	budget := time.NewTimer(r.checkTimeout)
	defer budget.Stop()
	select {
	case <-pending.done:
		return pending.err
	case <-budget.C:
		return fmt.Errorf("no answer within %s", r.checkTimeout)
	}
}
