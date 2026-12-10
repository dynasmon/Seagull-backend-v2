//go:build chaos

package chaos_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/dynasmon/Seagull-backend-v2/internal/devpki"
	"github.com/dynasmon/Seagull-backend-v2/internal/ingest"
	"github.com/dynasmon/Seagull-backend-v2/tests/fixtures"
	eventv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/event/v1"
	ingestv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/ingest/v1"
)

const (
	eventsPerBatch = 20
	batchPace      = 100 * time.Millisecond
	transportRetry = time.Second
	longestRetry   = 5 * time.Second
	acknowledged   = "200"
	markedUser     = "chaos-marked"
)

type outcome int

const (
	held outcome = iota
	again
	broken
)

// Agents as the platform meets them: each keeps a batch until the gateway
// answers that the backbone holds it, and sends it again, unchanged, after any
// answer that asks it to. Every event is named so the platform's keeping of it
// can be counted.
type fleet struct {
	address  string
	pace     time.Duration
	agents   []*fleetAgent
	draining atomic.Bool
	holding  atomic.Bool
	cancel   context.CancelFunc
	done     sync.WaitGroup
}

type fleetAgent struct {
	id      string
	client  *http.Client
	resting atomic.Bool

	mu       sync.Mutex
	sent     []string
	held     []string
	kept     []keptBatch
	answers  map[string]int
	refused  map[string]map[string]bool
	heldAt   time.Time
	pending  string
	failure  error
	sequence int
	batches  int
	longest  time.Duration
	slowest  string
}

// The events of one batch an engine decides on: the one marked, and the last,
// which is the twentieth failure from the batch's address.
type keptBatch struct {
	agent  string
	marked string
	last   string
}

func startFleet(t *testing.T, authority *devpki.Authority, address string, agents []string, pace time.Duration) *fleet {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	started := &fleet{address: address, pace: pace, cancel: cancel}
	for _, id := range agents {
		started.agents = append(started.agents, &fleetAgent{
			id:      id,
			client:  agentClient(t, authority, id),
			answers: map[string]int{},
			refused: map[string]map[string]bool{},
		})
	}
	for _, member := range started.agents {
		started.done.Add(1)
		go member.run(ctx, started)
	}
	t.Cleanup(func() {
		cancel()
		started.done.Wait()
		for _, member := range started.agents {
			member.client.CloseIdleConnections()
		}
	})
	return started
}

func agentClient(t *testing.T, authority *devpki.Authority, id string) *http.Client {
	t.Helper()
	issued, err := authority.IssueClient(id, 24*time.Hour)
	if err != nil {
		t.Fatalf("issue the certificate of %s: %v", id, err)
	}
	keypair, err := tls.X509KeyPair(issued.CertificatePEM, issued.PrivateKeyPEM)
	if err != nil {
		t.Fatalf("load the certificate of %s: %v", id, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(authority.Material().CertificatePEM) {
		t.Fatal("the chaos authority certificate is unusable")
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{keypair}, MinVersion: tls.VersionTLS13},
			MaxIdleConnsPerHost: 2,
		},
	}
}

func (a *fleetAgent) run(ctx context.Context, f *fleet) {
	defer f.done.Done()
	var batch *ingestv1.EventBatch
	for {
		wait := f.pace
		switch {
		case batch == nil && f.draining.Load():
			return
		case batch == nil && f.holding.Load():
			a.resting.Store(true)
		default:
			a.resting.Store(false)
			if batch == nil {
				batch = a.compose()
			}
			switch result, retry := a.send(ctx, f.address, batch); result {
			case held:
				batch = nil
			case again:
				wait = retry
			case broken:
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (a *fleetAgent) compose() *ingestv1.EventBatch {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.batches++
	address := fmt.Sprintf("198.18.%d.%d", a.batches/256%256, a.batches%256)
	events := make([]*eventv1.Event, 0, eventsPerBatch)
	for n := range eventsPerBatch {
		a.sequence++
		id := fmt.Sprintf("%s-e%07d", a.id, a.sequence)
		user := "root"
		if n == 0 {
			user = markedUser
		}
		events = append(events, fixtures.SSHAuthentication{
			EventID: id, AgentID: a.id, Hostname: a.id, Sequence: uint64(a.sequence), SourceIP: address, Username: user,
		}.Event())
		a.sent = append(a.sent, id)
	}
	batch := fixtures.Batch(fmt.Sprintf("%s-b%06d", a.id, a.batches), events...)
	a.pending = batch.GetBatchId()
	return batch
}

func (a *fleetAgent) send(ctx context.Context, address string, batch *ingestv1.EventBatch) (outcome, time.Duration) {
	body, err := proto.Marshal(batch)
	if err != nil {
		return a.fail(err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, address+ingest.EventsPath, bytes.NewReader(body))
	if err != nil {
		return a.fail(err)
	}
	request.Header.Set("Content-Type", ingest.ContentType)
	asked := time.Now()
	response, err := a.client.Do(request)
	if err != nil {
		if ctx.Err() == nil {
			a.waited(batch.GetBatchId(), time.Since(asked))
			a.answered("transport", batch.GetBatchId())
		}
		return again, transportRetry
	}
	defer func() { _ = response.Body.Close() }()
	answer, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	a.waited(batch.GetBatchId(), time.Since(asked))
	if err != nil {
		a.answered("transport", batch.GetBatchId())
		return again, transportRetry
	}

	if response.StatusCode == http.StatusOK {
		var acknowledgement ingestv1.BatchAck
		if err := proto.Unmarshal(answer, &acknowledgement); err != nil {
			return a.fail(fmt.Errorf("batch %s was answered 200 with an unreadable body: %w", batch.GetBatchId(), err))
		}
		if !acknowledgement.GetAccepted() || !acknowledgement.GetDurable() || int(acknowledgement.GetReceived()) != len(batch.GetEvents()) {
			return a.fail(fmt.Errorf("batch %s was answered 200 with %v", batch.GetBatchId(), &acknowledgement))
		}
		a.keep(batch)
		return held, 0
	}

	var refusal ingestv1.Rejection
	_ = proto.Unmarshal(answer, &refusal)
	code := fmt.Sprintf("%d %s", response.StatusCode, refusal.GetCode())
	a.answered(code, batch.GetBatchId())
	if response.StatusCode == http.StatusServiceUnavailable || response.StatusCode == http.StatusTooManyRequests {
		return again, retryAfter(response.Header.Get("Retry-After"))
	}
	return a.fail(fmt.Errorf("batch %s was answered %s: %s", batch.GetBatchId(), code, refusal.GetDetail()))
}

func retryAfter(header string) time.Duration {
	seconds, err := strconv.Atoi(strings.TrimSpace(header))
	if err != nil || seconds < 1 {
		return time.Second
	}
	return min(time.Duration(seconds)*time.Second, longestRetry)
}

func (a *fleetAgent) keep(batch *ingestv1.EventBatch) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.answers[acknowledged]++
	for _, carried := range batch.GetEvents() {
		a.held = append(a.held, carried.GetEventId())
	}
	carried := batch.GetEvents()
	a.kept = append(a.kept, keptBatch{agent: a.id, marked: carried[0].GetEventId(), last: carried[len(carried)-1].GetEventId()})
	a.heldAt = time.Now()
	a.pending = ""
}

func (a *fleetAgent) answered(code, batchID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.answers[code]++
	if a.refused[code] == nil {
		a.refused[code] = map[string]bool{}
	}
	a.refused[code][batchID] = true
}

func (a *fleetAgent) waited(batchID string, took time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if took > a.longest {
		a.longest, a.slowest = took, batchID
	}
}

func (a *fleetAgent) fail(err error) (outcome, time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.failure = err
	return broken, 0
}

func (f *fleet) acknowledgedEvents() (int, time.Time) {
	total, last := 0, time.Time{}
	for _, member := range f.agents {
		member.mu.Lock()
		total += len(member.held)
		if member.heldAt.After(last) {
			last = member.heldAt
		}
		member.mu.Unlock()
	}
	return total, last
}

func (f *fleet) longestWait() (time.Duration, string) {
	var longest time.Duration
	var slowest string
	for _, member := range f.agents {
		member.mu.Lock()
		if member.longest > longest {
			longest, slowest = member.longest, member.slowest
		}
		member.mu.Unlock()
	}
	return longest, slowest
}

func (f *fleet) failures() error {
	var found []error
	for _, member := range f.agents {
		member.mu.Lock()
		if member.failure != nil {
			found = append(found, fmt.Errorf("%s: %w", member.id, member.failure))
		}
		member.mu.Unlock()
	}
	return errors.Join(found...)
}

// Waits until the fleet holds more acknowledged events than it did, which is
// how a scenario knows load is flowing before a fault and again after one.
func (f *fleet) awaitProgress(t *testing.T, events int, within time.Duration) {
	t.Helper()
	from, _ := f.acknowledgedEvents()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	progressed := awaitCondition(ctx, 100*time.Millisecond, func() bool {
		now, _ := f.acknowledgedEvents()
		return now-from >= events || f.failures() != nil
	})
	if err := f.failures(); err != nil {
		t.Fatalf("an agent was answered what no agent should be: %v", err)
	}
	if !progressed {
		t.Fatalf("the fleet was acknowledged fewer than %d events within %s; answers: %v", events, within, f.answers())
	}
}

// Waits until every agent was answered the code once more than when asked. An
// agent holds one batch at a time, so once each was, none still waits on an
// answer to a batch it sent before.
func (f *fleet) awaitEachAnswered(t *testing.T, code string, within time.Duration) {
	t.Helper()
	before := f.answeredEach(code)
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	answered := awaitCondition(ctx, 100*time.Millisecond, func() bool {
		for n, count := range f.answeredEach(code) {
			if count == before[n] {
				return f.failures() != nil
			}
		}
		return true
	})
	if err := f.failures(); err != nil {
		t.Fatalf("an agent was answered what no agent should be: %v", err)
	}
	if !answered {
		t.Fatalf("not every agent was answered %s within %s; answers: %v", code, within, f.answers())
	}
}

func (f *fleet) answeredEach(code string) []int {
	counts := make([]int, 0, len(f.agents))
	for _, member := range f.agents {
		member.mu.Lock()
		counts = append(counts, member.answers[code])
		member.mu.Unlock()
	}
	return counts
}

func (f *fleet) finish(t *testing.T, within time.Duration) {
	t.Helper()
	f.draining.Store(true)
	finished := make(chan struct{})
	go func() {
		f.done.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(within):
		f.cancel()
		<-finished
		t.Fatalf("batches %v were still not acknowledged %s after the fleet stopped composing; answers: %v",
			f.pending(), within, f.answers())
	}
	if err := f.failures(); err != nil {
		t.Fatalf("an agent was answered what no agent should be: %v", err)
	}
}

func (f *fleet) hold(t *testing.T, within time.Duration) {
	t.Helper()
	f.holding.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	rested := awaitCondition(ctx, 50*time.Millisecond, func() bool {
		for _, member := range f.agents {
			if !member.resting.Load() {
				return f.failures() != nil
			}
		}
		return true
	})
	if err := f.failures(); err != nil {
		t.Fatalf("an agent was answered what no agent should be: %v", err)
	}
	if !rested {
		t.Fatalf("batches %v were still not acknowledged %s after the fleet was held; answers: %v", f.pending(), within, f.answers())
	}
}

func (f *fleet) release() {
	f.holding.Store(false)
	for _, member := range f.agents {
		member.resting.Store(false)
	}
}

func (f *fleet) keptBatches() []keptBatch {
	var kept []keptBatch
	for _, member := range f.agents {
		member.mu.Lock()
		kept = append(kept, member.kept...)
		member.mu.Unlock()
	}
	return kept
}

func (f *fleet) pending() []string {
	var waiting []string
	for _, member := range f.agents {
		member.mu.Lock()
		if member.pending != "" {
			waiting = append(waiting, member.pending)
		}
		member.mu.Unlock()
	}
	return waiting
}

func (f *fleet) answers() map[string]int {
	merged := map[string]int{}
	for _, member := range f.agents {
		member.mu.Lock()
		for code, count := range member.answers {
			merged[code] += count
		}
		member.mu.Unlock()
	}
	return merged
}

func (f *fleet) refusedBatches(code string) map[string]bool {
	merged := map[string]bool{}
	for _, member := range f.agents {
		member.mu.Lock()
		maps.Copy(merged, member.refused[code])
		member.mu.Unlock()
	}
	return merged
}

func (f *fleet) ledger() (sent, acknowledged map[string]bool) {
	sent, acknowledged = map[string]bool{}, map[string]bool{}
	for _, member := range f.agents {
		member.mu.Lock()
		for _, id := range member.sent {
			sent[id] = true
		}
		for _, id := range member.held {
			acknowledged[id] = true
		}
		member.mu.Unlock()
	}
	return sent, acknowledged
}

func (f *fleet) ids() []string {
	listed := make([]string, 0, len(f.agents))
	for _, member := range f.agents {
		listed = append(listed, member.id)
	}
	return slices.Clip(listed)
}
