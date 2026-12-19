//go:build soak

package soak_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/dynasmon/Seagull-backend-v2/internal/ingest"
	"github.com/dynasmon/Seagull-backend-v2/tests/fixtures"
	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
	ingestv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/ingest/v1"
)

const (
	events = iota
	status
	inventories
	assessments
	streams
)

var (
	streamNames = [streams]string{"events", "status", "inventory", "assessments"}
	streamPaths = [streams]string{ingest.EventsPath, ingest.StatusPath, ingest.InventoryPath, ingest.AssessmentsPath}
	streamMost  = [streams]int{1_000, 16, 8, 16}

	latencyBounds = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}
	errLost       = errors.New("the fleet has lost the gateway")
)

// The reference fleet (BE-042) sends as the agent of ee95332 sends: every draw
// of what it sends, and when, comes from the seed, so two runs send the same.
type workload struct {
	Agents            int
	Seed              uint64
	EventsPerSecond   float64
	AcceptedShare     float64
	InsideFailures    float64
	ReportEvery       time.Duration
	ScanEvery         time.Duration
	RefreshAfter      time.Duration
	Packages          int
	InventoryChanges  float64
	AssessmentChanges float64
	BurstAt           time.Duration
	BurstEvery        time.Duration
	BurstFor          time.Duration
	BurstFactor       float64
	BurstShare        int
	OutageAt          time.Duration
	OutageEvery       time.Duration
	OutageFor         time.Duration
	Ramp              time.Duration
	FirstRetry        time.Duration
	LongestRetry      time.Duration
	RetrySpread       float64
}

var reference = workload{
	Agents:            1_000,
	Seed:              20261217,
	EventsPerSecond:   1,
	AcceptedShare:     0.95,
	InsideFailures:    0.04,
	ReportEvery:       time.Minute,
	ScanEvery:         time.Hour,
	RefreshAfter:      24 * time.Hour,
	Packages:          1_500,
	InventoryChanges:  0.05,
	AssessmentChanges: 0.02,
	BurstAt:           5 * time.Minute,
	BurstEvery:        15 * time.Minute,
	BurstFor:          time.Minute,
	BurstFactor:       20,
	BurstShare:        10,
	OutageAt:          23 * time.Minute,
	OutageEvery:       time.Hour,
	OutageFor:         5 * time.Minute,
	Ramp:              time.Minute,
	FirstRetry:        time.Second,
	LongestRetry:      5 * time.Minute,
	RetrySpread:       0.5,
}

type outcome int

const (
	held outcome = iota
	again
	broken
)

type disturbance struct {
	Kind  string    `json:"kind"`
	Began time.Time `json:"began"`
	Ended time.Time `json:"ended"`
}

type fleet struct {
	workload
	address  string
	duration time.Duration
	started  time.Time
	ends     time.Time
	members  []*member
	packages []fixtures.Installed
	dialer   net.Dialer

	delivering sync.WaitGroup
	scheduling sync.WaitGroup

	mu      sync.Mutex
	cut     bool
	open    map[*heldConn]struct{}
	outages []disturbance

	counting  sync.Mutex
	answers   map[string]int
	failure   error
	latency   [streams][]atomic.Uint64
	measuring bool
	measured  []time.Duration
}

type member struct {
	index   int
	id      string
	admin   string
	service string
	offset  time.Duration
	client  *http.Client
	streams [streams]stream
}

type stream struct {
	mu           sync.Mutex
	source       source
	jitter       *rand.Rand
	batches      int
	acknowledged int
}

type source interface {
	advance(until time.Time)
	due() (time.Time, bool)
	backlog() int
	compose(batchID string, most int) proto.Message
	acknowledge(count int)
}

func newFleet(t *testing.T, s *soak, address string, w workload) *fleet {
	t.Helper()
	f := &fleet{
		workload: w,
		address:  address,
		dialer:   net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second},
		open:     map[*heldConn]struct{}{},
		answers:  map[string]int{},
		packages: fixtures.DebianPackages(w.Packages),
		duration: s.duration,
	}
	for kind := range streams {
		f.latency[kind] = make([]atomic.Uint64, len(latencyBounds)+1)
	}
	for index := range w.Agents {
		m := &member{
			index:   index,
			id:      agentID(index),
			admin:   fmt.Sprintf("10.0.%d.%d", index/250, index%250+1),
			service: fmt.Sprintf("10.1.%d.%d", index/250, index%250+1),
			offset:  time.Duration(rand.New(rand.NewPCG(w.Seed, uint64(index))).Float64() * float64(w.Ramp)),
		}
		transport := harness.AgentTransport(t, s.Authority, m.id, s.validity)
		transport.DialContext = f.dial
		m.client = &http.Client{Timeout: 30 * time.Second, Transport: transport}
		f.members = append(f.members, m)
	}
	return f
}

// Every member makes first contact at its offset into the ramp, and from then
// on every stream's draws come from the seed and the member, so what the
// fleet sends depends on when it started and on nothing else.
func (f *fleet) start(t *testing.T, started time.Time) {
	t.Helper()
	f.started, f.ends = started, started.Add(f.duration)
	for _, m := range f.members {
		seeded := func(kind int) *rand.Rand { return rand.New(rand.NewPCG(f.Seed, uint64(m.index)<<8|uint64(kind+1))) }
		began := started.Add(m.offset)
		arrivals := seeded(events)
		m.streams[events].source = &eventSource{f: f, m: m, draw: arrivals, next: f.nextArrival(m.index, arrivals, began)}
		m.streams[status].source = &reportSource{f: f, m: m, next: began}
		m.streams[inventories].source = &scanSource{f: f, m: m, draw: seeded(inventories), next: began, bumps: map[int]int{}, sent: map[string]time.Time{}, acknowledged: map[string]string{}}
		m.streams[assessments].source = &assessmentSource{f: f, m: m, draw: seeded(assessments), next: began}
		for kind := range streams {
			m.streams[kind].jitter = seeded(streams + kind)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	for _, m := range f.members {
		for kind := range streams {
			f.delivering.Add(1)
			go f.deliver(ctx, m, kind)
		}
	}
	f.scheduling.Add(1)
	go f.schedule(ctx)
	t.Cleanup(func() {
		cancel()
		f.delivering.Wait()
		f.scheduling.Wait()
		f.closeIdle()
	})
}

func agentID(index int) string { return fmt.Sprintf("%s-%04d", suite, index) }

func (w workload) ids() []string {
	listed := make([]string, 0, w.Agents)
	for index := range w.Agents {
		listed = append(listed, agentID(index))
	}
	return listed
}

func (f *fleet) deliver(ctx context.Context, m *member, kind int) {
	defer f.delivering.Done()
	s := &m.streams[kind]
	for {
		s.mu.Lock()
		s.source.advance(time.Now())
		var body []byte
		count := s.source.backlog()
		next, more := s.source.due()
		if count > 0 {
			s.batches++
			batchID := fmt.Sprintf("%s-%s-%06d", m.id, streamNames[kind], s.batches)
			count = min(count, streamMost[kind])
			encoded, err := proto.Marshal(s.source.compose(batchID, count))
			if err != nil {
				s.mu.Unlock()
				f.fail(fmt.Errorf("encode a batch of %s for %s: %w", streamNames[kind], m.id, err))
				return
			}
			body = encoded
		}
		s.mu.Unlock()

		if count == 0 {
			if !more || !sleepUntil(ctx, next) {
				return
			}
			continue
		}
		if !f.deliverBatch(ctx, m, kind, body, count) {
			return
		}
		s.mu.Lock()
		s.source.acknowledge(count)
		s.acknowledged += count
		s.mu.Unlock()
	}
}

func (f *fleet) deliverBatch(ctx context.Context, m *member, kind int, body []byte, count int) bool {
	for failures := 1; ; failures++ {
		result, asked := f.send(ctx, m, kind, body, count)
		switch result {
		case held:
			return true
		case broken:
			return false
		}
		s := &m.streams[kind]
		s.mu.Lock()
		wait := f.wait(failures, asked, s.jitter.Float64)
		s.mu.Unlock()
		if !sleepUntil(ctx, time.Now().Add(wait)) {
			return false
		}
	}
}

// The agent's link policy (link.Policy.wait at ee95332): the first wait
// doubles to the longest, drawn within the spread either side, and a wait the
// gateway asks for is kept, up to the longest, drawn up to twice as long.
func (f *fleet) wait(failures int, asked time.Duration, draw func() float64) time.Duration {
	base := min(float64(f.FirstRetry)*float64(int64(1)<<min(failures-1, 30)), float64(f.LongestRetry))
	wait := base * (1 - f.RetrySpread + 2*f.RetrySpread*draw())
	if asked > 0 {
		wait = max(wait, float64(min(asked, f.LongestRetry))*(1+draw()))
	}
	return time.Duration(wait)
}

func (f *fleet) send(ctx context.Context, m *member, kind int, body []byte, count int) (outcome, time.Duration) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, f.address+streamPaths[kind], bytes.NewReader(body))
	if err != nil {
		f.fail(err)
		return broken, 0
	}
	request.Header.Set("Content-Type", ingest.ContentType)
	asked := time.Now()
	response, err := m.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return broken, 0
		}
		f.answer(kind, "transport", time.Since(asked))
		return again, 0
	}
	defer func() { _ = response.Body.Close() }()
	answer, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	f.answer(kind, strconv.Itoa(response.StatusCode), time.Since(asked))
	if err != nil {
		return again, 0
	}
	switch response.StatusCode {
	case http.StatusOK:
		var acknowledgement ingestv1.BatchAck
		if err := proto.Unmarshal(answer, &acknowledgement); err != nil || !acknowledgement.GetAccepted() || !acknowledgement.GetDurable() || int(acknowledgement.GetReceived()) != count {
			f.fail(fmt.Errorf("a batch of %d %s of %s was answered 200 with %v (%v)", count, streamNames[kind], m.id, &acknowledgement, err))
			return broken, 0
		}
		return held, 0
	case http.StatusServiceUnavailable, http.StatusTooManyRequests:
		seconds, _ := strconv.Atoi(strings.TrimSpace(response.Header.Get("Retry-After")))
		return again, time.Duration(max(seconds, 0)) * time.Second
	}
	var refusal ingestv1.Rejection
	_ = proto.Unmarshal(answer, &refusal)
	f.fail(fmt.Errorf("a batch of %d %s of %s was answered %d %s: %s", count, streamNames[kind], m.id, response.StatusCode, refusal.GetCode(), refusal.GetDetail()))
	return broken, 0
}

func (f *fleet) answer(kind int, code string, took time.Duration) {
	bucket, _ := slices.BinarySearch(latencyBounds, took.Seconds())
	f.latency[kind][bucket].Add(1)
	f.counting.Lock()
	defer f.counting.Unlock()
	f.answers[streamNames[kind]+"/"+code]++
	if f.measuring && kind == events && code == "200" {
		f.measured = append(f.measured, took)
	}
}

func (f *fleet) fail(err error) {
	f.counting.Lock()
	defer f.counting.Unlock()
	if f.failure == nil {
		f.failure = err
	}
}

func (f *fleet) failed() error {
	f.counting.Lock()
	defer f.counting.Unlock()
	return f.failure
}

// The fleet loses the gateway as a partition loses it: no connection opens
// and every open one breaks, a request in flight with it, so whatever the
// gateway was publishing for a broken request is never answered.
func (f *fleet) schedule(ctx context.Context) {
	defer f.scheduling.Done()
	for n := 0; ; n++ {
		began := f.started.Add(f.OutageAt + time.Duration(n)*f.OutageEvery)
		if !began.Before(f.ends) || !sleepUntil(ctx, began) {
			return
		}
		f.lose()
		sleepUntil(ctx, began.Add(f.OutageFor))
		f.regain()
		f.mu.Lock()
		f.outages = append(f.outages, disturbance{Kind: "outage", Began: began, Ended: time.Now()})
		f.mu.Unlock()
	}
}

type heldConn struct {
	net.Conn
	f      *fleet
	closed sync.Once
}

func (c *heldConn) Close() error {
	c.closed.Do(func() {
		c.f.mu.Lock()
		delete(c.f.open, c)
		c.f.mu.Unlock()
	})
	return c.Conn.Close()
}

func (f *fleet) dial(ctx context.Context, network, address string) (net.Conn, error) {
	f.mu.Lock()
	cut := f.cut
	f.mu.Unlock()
	if cut {
		return nil, errLost
	}
	conn, err := f.dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	kept := &heldConn{Conn: conn, f: f}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cut {
		_ = conn.Close()
		return nil, errLost
	}
	f.open[kept] = struct{}{}
	return kept, nil
}

func (f *fleet) lose() {
	f.mu.Lock()
	f.cut = true
	broken := slices.Collect(maps.Keys(f.open))
	f.mu.Unlock()
	for _, conn := range broken {
		_ = conn.Close()
	}
}

func (f *fleet) regain() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cut = false
}

func (f *fleet) closeIdle() {
	for _, m := range f.members {
		m.client.CloseIdleConnections()
	}
}

func (f *fleet) disturbances() []disturbance {
	var listed []disturbance
	for n := 0; ; n++ {
		began := f.started.Add(f.BurstAt + time.Duration(n)*f.BurstEvery)
		if !began.Before(f.ends) {
			break
		}
		listed = append(listed, disturbance{Kind: "burst", Began: began, Ended: began.Add(f.BurstFor)})
	}
	f.mu.Lock()
	listed = append(listed, f.outages...)
	f.mu.Unlock()
	slices.SortFunc(listed, func(a, b disturbance) int { return a.Began.Compare(b.Began) })
	return listed
}

func (f *fleet) rateAt(index int, at time.Time) (float64, time.Time) {
	since := at.Sub(f.started) - f.BurstAt
	if since < 0 {
		return f.EventsPerSecond, f.started.Add(f.BurstAt)
	}
	n := since / f.BurstEvery
	began := f.started.Add(f.BurstAt + n*f.BurstEvery)
	if since-n*f.BurstEvery >= f.BurstFor {
		return f.EventsPerSecond, began.Add(f.BurstEvery)
	}
	if index%f.BurstShare == int(n)%f.BurstShare {
		return f.EventsPerSecond * f.BurstFactor, began.Add(f.BurstFor)
	}
	return f.EventsPerSecond, began.Add(f.BurstFor)
}

func (f *fleet) nextArrival(index int, draw *rand.Rand, at time.Time) time.Time {
	for {
		rate, changes := f.rateAt(index, at)
		next := at.Add(time.Duration(draw.ExpFloat64() / rate * float64(time.Second)))
		if next.Before(changes) {
			return next
		}
		at = changes
	}
}

func (f *fleet) delivered(within time.Duration) error {
	finished := make(chan struct{})
	go func() {
		f.delivering.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(within):
		return fmt.Errorf("the fleet still held %v %s past its end", f.backlogs(time.Now()), within)
	}
	return f.failed()
}

func (f *fleet) run(t *testing.T, p *platform, until time.Time) {
	t.Helper()
	for now := time.Now(); now.Before(until); now = time.Now() {
		time.Sleep(min(progressEach, until.Sub(now)))
		into := time.Since(f.started).Round(time.Second)
		if err := f.failed(); err != nil {
			t.Fatalf("the fleet stopped %s into the soak: %v", into, err)
		}
		for _, process := range p.processes {
			if starts, exits := process.Runs(); starts != 1+p.stopped[process] {
				t.Fatalf("%s was started %d times %s into the soak, stopped %d times by it, exits %q", process.Name, starts, into, p.stopped[process], exits)
			}
		}
		t.Logf("%s of %s: the fleet holds %v and was answered %v", into, f.duration, f.backlogs(time.Now()), f.answered())
	}
}

func (f *fleet) measure(on bool) []time.Duration {
	f.counting.Lock()
	defer f.counting.Unlock()
	measured := f.measured
	f.measuring, f.measured = on, nil
	return measured
}

func (f *fleet) acknowledgedOf(kind int) float64 {
	total := 0
	for _, m := range f.members {
		s := &m.streams[kind]
		s.mu.Lock()
		total += s.acknowledged
		s.mu.Unlock()
	}
	return float64(total)
}

func (f *fleet) answered() map[string]int {
	f.counting.Lock()
	defer f.counting.Unlock()
	return maps.Clone(f.answers)
}

func (f *fleet) backlogs(now time.Time) map[string]int {
	held := map[string]int{}
	for _, m := range f.members {
		for kind := range streams {
			s := &m.streams[kind]
			s.mu.Lock()
			s.source.advance(now)
			held[streamNames[kind]] += s.source.backlog()
			s.mu.Unlock()
		}
	}
	return held
}

func (f *fleet) sample(values map[string]float64, now time.Time) {
	for name, count := range f.backlogs(now) {
		values["fleet/backlog/"+name] = float64(count)
	}
	for _, m := range f.members {
		for kind := range streams {
			s := &m.streams[kind]
			s.mu.Lock()
			values["fleet/acknowledged/"+streamNames[kind]] += float64(s.acknowledged)
			s.mu.Unlock()
		}
	}
	f.counting.Lock()
	for answer, count := range f.answers {
		values["fleet/answers/"+answer] = float64(count)
	}
	f.counting.Unlock()
	for kind := range streams {
		total := uint64(0)
		for bucket := range f.latency[kind] {
			total += f.latency[kind][bucket].Load()
			bound := "+Inf"
			if bucket < len(latencyBounds) {
				bound = strconv.FormatFloat(latencyBounds[bucket], 'f', -1, 64)
			}
			values["fleet/latency/"+streamNames[kind]+"/"+bound] = float64(total)
		}
	}
}

func sleepUntil(ctx context.Context, at time.Time) bool {
	timer := time.NewTimer(time.Until(at))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
