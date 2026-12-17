//go:build chaos

package chaos_test

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/agentfinding"
	"github.com/dynasmon/Seagull-backend-v2/internal/agentstatus"
	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/internal/listening"
	"github.com/dynasmon/Seagull-backend-v2/tests/fixtures"
	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
	agentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/agent/v1"
)

const (
	reportEvery  = 10 * time.Second
	beaconEvery  = 5 * time.Second
	judgeSweeps  = 5 * time.Second
	closedWithin = 30 * time.Second
	silence      = agentstatus.Silence * reportEvery
)

var (
	silentAgents = []string{"a", "b", "c", "g"}
	steadyAgents = []string{"d", "e", "f"}
)

// The judge publishes what it decides to a log of its own and reads that log
// back whole when it starts, so a silence keeps the one name its last report
// gives it whichever run decides it, and closes at the report that ended it:
// one the judge heard live, one it decided on and was killed before publishing,
// and one that arrived while it was frozen and that it read back after a kill.
func TestAFleetJudgeKilledAfterItDecidesNamesEverySilenceOnceAndClosesItWhenItsAgentReports(t *testing.T) {
	fleet := startJudgedFleet(t, need(t))

	fleet.awaitOpened(t)
	fleet.killJudge(t)
	fleet.returns(t, "a")
	fleet.awaitClosed(t, "a")

	fleet.returns(t, "g")
	time.Sleep(time.Second)
	fleet.killJudge(t)
	fleet.awaitClosed(t, "g")

	if !fleet.judge.Freeze() {
		t.Fatal("the fleet judge was not running when it was to be frozen")
	}
	fleet.returns(t, "b")
	fleet.killJudge(t)
	fleet.awaitClosed(t, "b")

	time.Sleep(time.Until(fleet.listening.Add(silence + 2*judgeSweeps)))
	fleet.account(t)
}

type reporter struct {
	id           string
	installation string
	boot         string
	started      time.Time
	sequence     uint64
	reporting    bool
	quiet        uint64
	quietAt      time.Time
	returned     time.Time
}

// The agents of the fleet as their gateway would publish them, each report
// stamped with the moment it was received, and the gateway's own beacon.
type judgedFleet struct {
	watch
	prefix    string
	judge     *harness.Process
	decided   *tap
	status    *broker.Status
	beacons   *broker.Beacons
	listening time.Time

	mu      sync.Mutex
	agents  map[string]*reporter
	failure error
	quit    chan struct{}
	done    chan struct{}
	once    sync.Once
}

func startJudgedFleet(t *testing.T, i *installation) *judgedFleet {
	t.Helper()
	settings := i.BackboneOfItsOwn(t, "fj", map[string]string{
		"SEAGULL_BACKBONE_STATUS_TOPIC":         "status",
		"SEAGULL_BACKBONE_AGENTS_TOPIC":         "agents",
		"SEAGULL_BACKBONE_GATEWAYS_TOPIC":       "gateways",
		"SEAGULL_BACKBONE_AGENT_FINDINGS_TOPIC": "agent-findings",
		"SEAGULL_BACKBONE_REFUSALS_TOPIC":       "refusals",
	})
	topology, err := harness.TopologyOf(settings)
	if err != nil {
		t.Fatalf("declare the topics of the fleet judge: %v", err)
	}
	fleet := &judgedFleet{
		watch:  watch{installation: i, admin: kadm.NewClient(i.Client(t))},
		prefix: fmt.Sprintf("c%s-fj-", i.Run),
		agents: map[string]*reporter{},
		quit:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	began := time.Now().UTC().Add(-time.Hour)
	var admitted []string
	for _, letter := range slices.Concat(silentAgents, steadyAgents) {
		id := fleet.prefix + letter
		fleet.agents[id] = &reporter{id: id, installation: id + "-installation", boot: id + "-boot", started: began, reporting: true}
		admitted = append(admitted, id)
	}
	i.AdmitInto(t, topology.Agents, tenant, admitted)

	if fleet.status, err = broker.NewStatus(i.Publishing(t, topology.Status)); err != nil {
		t.Fatalf("build a status publisher: %v", err)
	}
	t.Cleanup(fleet.status.Close)
	if fleet.beacons, err = broker.NewBeacons(i.Publishing(t, topology.Gateways)); err != nil {
		t.Fatalf("build a beacon publisher: %v", err)
	}
	t.Cleanup(fleet.beacons.Close)
	fleet.decided = i.startTap(t, topology.AgentFindings.Name, readAgentFinding)

	go fleet.run()
	t.Cleanup(fleet.ended)
	fleet.judge = i.Launch(t, string(broker.FleetJudge), settings)
	fleet.judge.AwaitReady(t, time.Minute)
	fleet.awaitListening(t)
	return fleet
}

func readAgentFinding(value []byte) (tapped, bool) {
	var decoded agentv1.Finding
	if proto.Unmarshal(value, &decoded) != nil || decoded.GetFindingId() == "" {
		return tapped{}, false
	}
	return tapped{id: decoded.GetFindingId(), message: &decoded}, true
}

func (f *judgedFleet) run() {
	defer close(f.done)
	reports := time.NewTicker(reportEvery)
	defer reports.Stop()
	beacons := time.NewTicker(beaconEvery)
	defer beacons.Stop()
	f.announce()
	f.report(true)
	for {
		select {
		case <-f.quit:
			return
		case <-beacons.C:
			f.announce()
		case <-reports.C:
			f.report(false)
		}
	}
}

func (f *judgedFleet) announce() {
	ctx, cancel := context.WithTimeout(context.Background(), beaconEvery)
	defer cancel()
	if err := f.beacons.Announce(ctx, listening.Beacon("chaos-gateway", time.Now().UTC(), beaconEvery, true)); err != nil {
		f.fail(err)
	}
}

func (f *judgedFleet) report(first bool) {
	at := time.Now().UTC()
	var reports []*agentv1.Status
	f.mu.Lock()
	for _, id := range slices.Sorted(maps.Keys(f.agents)) {
		agent := f.agents[id]
		if !agent.reporting {
			continue
		}
		reports = append(reports, agent.next(at))
		if first && slices.Contains(silentAgents, id[len(f.prefix):]) {
			agent.reporting, agent.quiet, agent.quietAt = false, agent.sequence, at
		}
	}
	f.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), reportEvery)
	defer cancel()
	if err := f.status.PublishStatus(ctx, reports); err != nil {
		f.fail(err)
	}
}

func (r *reporter) next(at time.Time) *agentv1.Status {
	r.sequence++
	report := fixtures.Report{AgentID: r.id, InstallationID: r.installation, BootID: r.boot, Sequence: r.sequence, At: at, Interval: reportEvery}.Status()
	report.Origin.TenantId = tenant
	report.Run.StartedAt = timestamppb.New(r.started)
	report.Reception = reception(at)
	return report
}

func (f *judgedFleet) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failure == nil {
		f.failure = err
	}
}

func (f *judgedFleet) ended() {
	f.once.Do(func() { close(f.quit) })
	<-f.done
}

// One report from an agent the judge holds silent; the agent reports at its
// interval again only once the judge closed its silence, or after a while if
// it never does, so the report that closes it is this one.
func (f *judgedFleet) returns(t *testing.T, letter string) {
	t.Helper()
	at := time.Now().UTC()
	f.mu.Lock()
	agent := f.agents[f.prefix+letter]
	report := agent.next(at)
	agent.returned = at
	f.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := f.status.PublishStatus(ctx, []*agentv1.Status{report}); err != nil {
		t.Fatalf("report %s back: %v", agent.id, err)
	}
}

func (f *judgedFleet) decisions() []*agentv1.Finding {
	var found []*agentv1.Finding
	for _, entry := range f.decided.records() {
		if decided, readable := entry.message.(*agentv1.Finding); readable {
			found = append(found, decided)
		}
	}
	return found
}

func (f *judgedFleet) awaitOpened(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), silence+2*time.Minute)
	defer cancel()
	opened := harness.AwaitCondition(ctx, time.Second, func() bool {
		silent := map[string]bool{}
		for _, decided := range f.decisions() {
			if decided.GetState() == agentv1.Finding_STATE_OPEN {
				silent[decided.GetAgentId()] = true
			}
		}
		return len(silent) == len(silentAgents)
	})
	if !opened {
		t.Fatalf("the fleet judge did not open a silence for each of %v within %s", silentAgents, silence+2*time.Minute)
	}
}

func (f *judgedFleet) awaitClosed(t *testing.T, letter string) {
	t.Helper()
	id := f.prefix + letter
	ctx, cancel := context.WithTimeout(context.Background(), closedWithin)
	defer cancel()
	closed := harness.AwaitCondition(ctx, 250*time.Millisecond, func() bool {
		return slices.ContainsFunc(f.decisions(), func(decided *agentv1.Finding) bool {
			return decided.GetAgentId() == id && decided.GetState() == agentv1.Finding_STATE_CLOSED
		})
	})
	if !closed {
		t.Errorf("the fleet judge did not close the silence of %s within %s of its report", id, closedWithin)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.agents[id].reporting = true
}

func (f *judgedFleet) killJudge(t *testing.T) {
	t.Helper()
	starts, _ := f.judge.Runs()
	f.judge.Kill(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if !harness.AwaitCondition(ctx, 50*time.Millisecond, func() bool { now, _ := f.judge.Runs(); return now > starts }) {
		t.Fatal("the fleet judge was not started again within a minute of its kill")
	}
	f.judge.AwaitReady(t, time.Minute)
	f.awaitListening(t)
}

func (f *judgedFleet) awaitListening(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	listens := harness.AwaitCondition(ctx, 250*time.Millisecond, func() bool {
		said, err := f.judge.Read("seagull_fleetjudge_listening", nil)
		return err == nil && said == 1
	})
	if !listens {
		t.Fatal("the fleet judge did not say it was listening within a minute of its start")
	}
	f.listening = time.Now()
}

func (f *judgedFleet) account(t *testing.T) {
	t.Helper()
	for series, want := range map[string]float64{
		"seagull_fleetjudge_listening":             1,
		"seagull_fleetjudge_unpublished_decisions": 0,
		"seagull_fleetjudge_refused_records_total": 0,
	} {
		if said := f.judge.Metric(t, series, nil); said != want {
			t.Errorf("%s is %v on the judge's last run, want %v", series, said, want)
		}
	}
	if open := f.judge.Metric(t, "seagull_fleetjudge_open_findings", map[string]string{"kind": agentfinding.KindName(agentv1.Finding_KIND_SILENCE)}); open != 1 {
		t.Errorf("seagull_fleetjudge_open_findings counts %v silences on the judge's last run, want the one of %sc", open, f.prefix)
	}
	f.ended()
	f.mu.Lock()
	failure := f.failure
	agents := map[string]reporter{}
	for id, agent := range f.agents {
		agents[id] = *agent
	}
	f.mu.Unlock()
	if failure != nil {
		t.Fatalf("report for the fleet: %v", failure)
	}

	opened := map[string]int{}
	newest := map[string]*agentv1.Finding{}
	for _, decided := range f.decisions() {
		id := decided.GetAgentId()
		agent, known := agents[id]
		silent := known && slices.Contains(silentAgents, id[len(f.prefix):])
		named := agentfinding.ID(tenant, id, agentv1.Finding_KIND_SILENCE, agent.boot, strconv.FormatUint(agent.quiet, 10))
		switch {
		case !silent:
			t.Errorf("the fleet judge decided %s %s about %s, which never went silent", agentfinding.KindName(decided.GetKind()),
				agentfinding.StateName(decided.GetState()), id)
			continue
		case decided.GetKind() != agentv1.Finding_KIND_SILENCE || decided.GetFindingId() != named:
			t.Errorf("the fleet judge decided %s %s about %s, not the silence %s", agentfinding.KindName(decided.GetKind()), decided.GetFindingId(), id, named)
			continue
		case !decided.GetOpenedAt().AsTime().Equal(agent.quietAt.Add(silence)):
			t.Errorf("the silence of %s opened at %s, not %s after its last report at %s", id,
				decided.GetOpenedAt().AsTime().Format(time.RFC3339Nano), silence, agent.quietAt.Format(time.RFC3339Nano))
		}
		switch decided.GetState() {
		case agentv1.Finding_STATE_OPEN:
			opened[id]++
		case agentv1.Finding_STATE_CLOSED:
			if decided.GetClosure() != agentv1.Finding_CLOSURE_HEARD || !decided.GetClosedAt().AsTime().Equal(agent.returned) {
				t.Errorf("the silence of %s closed %s at %s, not heard at its report of %s", id, agentfinding.ClosureName(decided.GetClosure()),
					decided.GetClosedAt().AsTime().Format(time.RFC3339Nano), agent.returned.Format(time.RFC3339Nano))
			}
		}
		if last, seen := newest[id]; !seen || decided.GetDecidedAt().AsTime().After(last.GetDecidedAt().AsTime()) {
			newest[id] = decided
		}
	}
	for _, letter := range silentAgents {
		id := f.prefix + letter
		want := agentv1.Finding_STATE_CLOSED
		if letter == "c" {
			want = agentv1.Finding_STATE_OPEN
		}
		if opened[id] != 1 {
			t.Errorf("the fleet judge opened the silence of %s %d times", id, opened[id])
		}
		if state := newest[id].GetState(); state != want {
			t.Errorf("the silence of %s was last decided %s, not %s", id, agentfinding.StateName(state), agentfinding.StateName(want))
		}
	}

	starts, exits := f.judge.Runs()
	if starts != 4 {
		t.Errorf("the fleet judge was started %d times for 3 kills: %v", starts, exits)
	}
	said := f.judge.Book.RunsSaying("fleet_judge_listening")
	for run := 1; run <= starts; run++ {
		if !said[run] {
			t.Errorf("the fleet judge's run %d never said fleet_judge_listening", run)
		}
	}
}
