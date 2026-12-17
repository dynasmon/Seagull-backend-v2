//go:build chaos

package chaos_test

import (
	"bufio"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"

	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
	eventv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/event/v1"
)

var verdict = regexp.MustCompile(`^\s*\S+_test\.go:\d+: |^--- FAIL|^panic: `)

const (
	installedAgent     = "web-01"
	stopTheBroker      = "SEAGULL-CHAOS stop the broker"
	brokerRestarted    = "backbone-restarted"
	agentHostService   = "agent-host"
	nativeScenario     = "^TestTheInstalledAgentDeliversToAPlatformWhoseBackboneStopsForAWhile$"
	nativeBudget       = 20 * time.Minute
	transcriptTail     = 80
	contractsModule    = "github.com/dynasmon/Seagull-contracts"
	platformRepository = "https://github.com/dynasmon/Seagull-backend-v2"
)

// The agent of the commit the repository pins, installed from its package and
// run by systemd, delivers to this commit's gateway and event writer while its
// native test kills it over and over and the suite hangs the broker and then
// kills it. A batch the gateway refused at its budget lands once the broker
// wakes, though seconds later and ahead of anything published after it, so the
// suite kills the broker only once the backbone took a write again; the agent
// sends that batch again, and the backbone holds some events twice. Every
// outcome the test had sshd decide is counted by the identity of its event: on
// the backbone at least once, and kept once by the store.
func TestEveryEventAnInstalledAgentDeliversThroughItsKillsAndABrokerOutageIsKeptOnce(t *testing.T) {
	i := need(t)
	gate := needAgentGate(t)
	loop := startAgentLoop(t, i)

	native := gate.run(t, i, loop.backend)
	native.awaitAsked(t, 10*time.Minute)
	stopped, started := loop.outage(t)
	native.awaitEnd(t, nativeBudget)

	report := loop.delivered(t, gate)
	ledger := loop.account(t, report)
	loop.outageWasSaid(t)
	gate.record(t, loop, report, ledger, stopped, started)
}

// The pinned agent's package and native test, which make test-agent-chaos
// builds, and where the test runs them as root: in the suite's privileged
// systemd container, or on a disposable runner.
type agentGate struct {
	directory string
	pkg       string
	host      string
	commit    string
	platform  string
	evidence  string
}

func needAgentGate(t *testing.T) agentGate {
	t.Helper()
	gate := agentGate{
		directory: os.Getenv("SEAGULL_CHAOS_AGENT_GATE"),
		host:      os.Getenv("SEAGULL_CHAOS_AGENT_HOST"),
		commit:    os.Getenv("SEAGULL_CHAOS_AGENT_COMMIT"),
		platform:  os.Getenv("SEAGULL_CHAOS_COMMIT"),
		evidence:  os.Getenv("SEAGULL_CHAOS_AGENT_EVIDENCE"),
	}
	if gate.directory == "" {
		t.Skip("make test-agent-chaos builds the package and the native test of the agent this repository pins")
	}
	if gate.host != "container" && gate.host != "runner" {
		t.Fatalf("SEAGULL_CHAOS_AGENT_HOST is %q, and the agent runs in the suite's container or on a runner", gate.host)
	}
	if len(gate.commit) != 40 {
		t.Fatalf("SEAGULL_CHAOS_AGENT_COMMIT is %q, and it names the agent's commit whole", gate.commit)
	}
	if gate.evidence != "" && gate.platform == "" {
		t.Fatal("SEAGULL_CHAOS_COMMIT names no commit of the platform to record the evidence of")
	}
	packages, err := filepath.Glob(filepath.Join(gate.directory, "*.deb"))
	if err != nil || len(packages) != 1 {
		t.Fatalf("%s holds the packages %v, and the agent is installed from one: %v", gate.directory, packages, err)
	}
	gate.pkg = filepath.Base(packages[0])
	return gate
}

type agentLoop struct {
	watch
	owner   string
	own     broker.Topology
	gateway *harness.Process
	writer  *harness.Process
	backend string
}

func startAgentLoop(t *testing.T, i *installation) *agentLoop {
	t.Helper()
	settings := i.BackboneOfItsOwn(t, "agt", map[string]string{
		"SEAGULL_BACKBONE_EVENTS_TOPIC":     "events",
		"SEAGULL_BACKBONE_QUARANTINE_TOPIC": "quarantine",
		"SEAGULL_BACKBONE_AGENTS_TOPIC":     "agents",
	})
	own, err := harness.TopologyOf(settings)
	if err != nil {
		t.Fatalf("declare the topics of the agent's loop: %v", err)
	}
	loop := &agentLoop{watch: watch{installation: i, admin: kadm.NewClient(i.Client(t))}, owner: fmt.Sprintf("c%s-agt", i.Run), own: own}
	i.AdmitInto(t, own.Agents, loop.owner, []string{installedAgent})

	writer := maps.Clone(settings)
	maps.Copy(writer, map[string]string{
		"SEAGULL_EVENT_STORE_ADDRESS":       i.Store,
		"SEAGULL_EVENT_STORE_DATABASE":      harness.StoreDatabase,
		"SEAGULL_EVENT_STORE_PASSWORD_FILE": filepath.Join(i.Principals, "event-writer"),
		"SEAGULL_EVENT_STORE_TLS":           "false",
	})
	address := harness.FreeAddress(t)
	loop.gateway = i.launchGateway(t, address, settings)
	loop.writer = i.Launch(t, "event-writer", writer)
	loop.gateway.AwaitReady(t, time.Minute)
	loop.writer.AwaitReady(t, time.Minute)

	loop.backend = t.TempDir()
	described, err := json.Marshal(map[string]string{"ingest_url": "https://" + address, "authority": "authority.pem", "key": "authority-key.pem"})
	if err != nil {
		t.Fatal(err)
	}
	material := i.Authority.Material()
	for name, content := range map[string][]byte{
		"platform.json":     described,
		"authority.pem":     material.CertificatePEM,
		"authority-key.pem": material.PrivateKeyPEM,
	} {
		if err := os.WriteFile(filepath.Join(loop.backend, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return loop
}

type nativeTest struct {
	command    *exec.Cmd
	transcript string
	asked      chan struct{}
	done       chan struct{}
	err        error

	mu   sync.Mutex
	said []string
}

func (g agentGate) run(t *testing.T, i *installation, backend string) *nativeTest {
	t.Helper()
	arguments := []string{"-test.v", "-test.count=1", "-test.timeout=" + nativeBudget.String(), "-test.run", nativeScenario}
	journal := []string{"journalctl", "--no-pager", "--output", "short-iso-precise", "--since", fmt.Sprintf("@%d", time.Now().Unix())}
	var command *exec.Cmd
	var journalOf func() ([]byte, error)
	if g.host == "runner" {
		command = exec.Command("sudo", slices.Concat([]string{"-n", filepath.Join(g.directory, "native.test")}, arguments,
			[]string{"-package", filepath.Join(g.directory, g.pkg), "-backend", backend})...)
		journalOf = func() ([]byte, error) {
			return exec.Command("sudo", append([]string{"-n"}, journal...)...).CombinedOutput()
		}
	} else {
		t.Setenv("SEAGULL_CHAOS_AGENT_BACKEND", backend)
		t.Cleanup(func() { _, _ = i.ComposeOutput("rm", "--stop", "--force", "--volumes", agentHostService) })
		i.Compose(t, "up", "--detach", "--wait", agentHostService)
		command = exec.Command("sh", slices.Concat([]string{"-c", "exec " + i.Composer + ` "$@"`, "compose", "exec", "-T", agentHostService, "/gate/native.test"},
			arguments, []string{"-package", "/gate/" + g.pkg, "-backend", "/backend"})...)
		journalOf = func() ([]byte, error) {
			return i.ComposeOutput(slices.Concat([]string{"exec", "-T", agentHostService}, journal)...)
		}
	}
	logged := filepath.Join(i.Logs, strings.NewReplacer("/", "_", " ", "_").Replace(t.Name()))
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		said, err := journalOf()
		if err != nil {
			t.Logf("read the journal of the agent's host: %v", err)
		}
		_ = os.WriteFile(logged+".agent-journal.log", said, 0o600)
	})

	transcript, err := os.Create(logged + ".agent.log")
	if err != nil {
		t.Fatal(err)
	}
	said, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	command.Stderr = command.Stdout
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	if err := command.Start(); err != nil {
		t.Fatalf("start the agent's native test: %v", err)
	}
	native := &nativeTest{command: command, transcript: transcript.Name(), asked: make(chan struct{}), done: make(chan struct{})}
	go native.follow(said, transcript)
	t.Cleanup(func() {
		native.stop()
		_ = transcript.Close()
	})
	return native
}

func (n *nativeTest) follow(said io.Reader, transcript io.Writer) {
	lines := bufio.NewScanner(said)
	lines.Buffer(nil, 1<<20)
	asked := false
	for lines.Scan() {
		line := lines.Text()
		_, _ = fmt.Fprintln(transcript, line)
		n.mu.Lock()
		n.said = append(n.said, line)
		n.mu.Unlock()
		if line == stopTheBroker && !asked {
			asked = true
			close(n.asked)
		}
	}
	_, _ = io.Copy(transcript, said)
	n.err = n.command.Wait()
	close(n.done)
}

func (n *nativeTest) tail() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return strings.Join(n.said[max(0, len(n.said)-transcriptTail):], "\n")
}

func (n *nativeTest) verdicts() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	var found []string
	for _, line := range n.said {
		if verdict.MatchString(line) {
			found = append(found, line)
		}
	}
	return strings.Join(found, "\n")
}

func (n *nativeTest) awaitAsked(t *testing.T, within time.Duration) {
	t.Helper()
	select {
	case <-n.asked:
	case <-n.done:
		select {
		case <-n.asked:
		default:
			t.Fatalf("the agent's native test ended (%v) before it asked for the broker to stop:\n%s", n.err, n.tail())
		}
	case <-time.After(within):
		t.Fatalf("the agent's native test did not ask for the broker to stop within %s:\n%s", within, n.tail())
	}
}

func (n *nativeTest) awaitEnd(t *testing.T, within time.Duration) {
	t.Helper()
	select {
	case <-n.done:
	case <-time.After(within):
		t.Fatalf("the agent's native test did not end within %s:\n%s", within, n.tail())
	}
	if n.err != nil {
		t.Errorf("the agent's native test failed (%v), as %s tells whole:\n%s", n.err, n.transcript, n.verdicts())
	}
}

// A test stopped early is asked to end and then killed; a process it started
// as root may outlive it and hold the transcript open, so neither wait is
// unbounded.
func (n *nativeTest) stop() {
	select {
	case <-n.done:
		return
	default:
	}
	_ = n.command.Process.Signal(syscall.SIGTERM)
	select {
	case <-n.done:
		return
	case <-time.After(30 * time.Second):
	}
	_ = n.command.Process.Kill()
	select {
	case <-n.done:
	case <-time.After(10 * time.Second):
	}
}

func (l *agentLoop) outage(t *testing.T) (time.Time, time.Time) {
	t.Helper()
	stopped := time.Now()
	l.Compose(t, "pause", "redpanda")
	l.heal(t, "unpause", "redpanda")
	time.Sleep(time.Until(stopped.Add(hungOutage)))
	l.Compose(t, "unpause", "redpanda")
	l.AwaitBackbone(t, 2*time.Minute)
	l.awaitTaken(t, l.ends(t, l.own.Events.Name), time.Minute)
	l.Compose(t, "kill", "redpanda")
	l.heal(t, "start", "redpanda")
	time.Sleep(shortOutage)
	l.Compose(t, "start", "redpanda")
	l.AwaitBackbone(t, 2*time.Minute)
	started := time.Now()
	if err := os.WriteFile(filepath.Join(l.backend, brokerRestarted), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return stopped, started
}

func (l *agentLoop) awaitTaken(t *testing.T, held map[int32]int64, within time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	taken := harness.AwaitCondition(ctx, 100*time.Millisecond, func() bool {
		listed, err := l.admin.ListEndOffsets(ctx, l.own.Events.Name)
		if err != nil {
			return false
		}
		grown := false
		listed.Each(func(end kadm.ListedOffset) { grown = grown || (end.Err == nil && end.Offset > held[end.Partition]) })
		return grown
	})
	if !taken {
		t.Fatalf("the backbone took no event of the agent's within %s of the broker waking, past %v", within, held)
	}
}

type agentReport struct {
	Build          string         `json:"build"`
	InstallationID string         `json:"installation_id"`
	AgentID        string         `json:"agent_id"`
	Kills          int            `json:"kills"`
	Produced       []string       `json:"produced"`
	Spool          map[string]any `json:"spool"`
}

func (l *agentLoop) delivered(t *testing.T, gate agentGate) agentReport {
	t.Helper()
	var report agentReport
	content, err := os.ReadFile(filepath.Join(l.backend, "agent.json"))
	if err == nil {
		err = json.Unmarshal(content, &report)
	}
	if err != nil {
		t.Fatalf("read what the agent's native test left: %v", err)
	}
	switch {
	case report.AgentID != installedAgent:
		t.Fatalf("the agent ran as %q, and the platform admitted %s", report.AgentID, installedAgent)
	case !strings.Contains(report.Build, gate.commit[:12]):
		t.Fatalf("the agent says it is %q, which names no build of %s", report.Build, gate.commit)
	case report.Kills == 0 || len(report.Produced) == 0:
		t.Fatalf("the agent was killed %d times while sshd decided %d outcomes", report.Kills, len(report.Produced))
	}
	return report
}

type keptEvent struct {
	User      string `json:"user"`
	EventID   string `json:"event_id"`
	Published int    `json:"published"`
	Stored    int    `json:"stored"`
}

type agentLedger struct {
	events    []keptEvent
	published int64
	stored    int
	unmerged  uint64
}

// The agent's own compatibility suite reads the evidence as the whole of the
// topic and the store, so an event sshd's stand-in never decided is counted
// against the platform here as well.
func (l *agentLoop) account(t *testing.T, report agentReport) agentLedger {
	t.Helper()
	topic := l.own.Events.Name
	ends := l.ends(t, topic)
	l.awaitCommittedTo(t, writerGroup, topic, ends, 3*time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var lag float64
	if !harness.AwaitCondition(ctx, time.Second, func() bool {
		var err error
		lag, err = l.writer.Read("seagull_backbone_consumer_lag_records", map[string]string{"topic": topic})
		return err == nil && lag == 0
	}) {
		t.Errorf("the event writer committed the end of %s and still reports a lag of %v records", topic, lag)
	}

	var ledger agentLedger
	for _, end := range ends {
		ledger.published += end
	}
	copies, users, elsewhere := map[string]int{}, map[string]string{}, map[string]bool{}
	l.eachEvent(t, topic, func(record *eventv1.Event) {
		id := record.GetEventId()
		copies[id]++
		users[id] = record.GetAuthentication().GetUser().GetName()
		if record.GetOrigin().GetTenantId() != l.owner || record.GetOrigin().GetAgentId() != installedAgent {
			elsewhere[id] = true
		}
	})
	stored, unmerged := l.kept(t)
	ledger.stored, ledger.unmerged = len(stored), unmerged

	decided := map[string]bool{}
	for _, user := range report.Produced {
		decided[user] = true
	}
	byUser := map[string][]string{}
	for id, user := range users {
		byUser[user] = append(byUser[user], id)
	}
	problems := map[string][]string{}
	for _, user := range report.Produced {
		ids := byUser[user]
		slices.Sort(ids)
		switch len(ids) {
		case 0:
			problems["decided by sshd and not on the backbone"] = append(problems["decided by sshd and not on the backbone"], user)
			ledger.events = append(ledger.events, keptEvent{User: user})
		case 1:
		default:
			problems["decided by sshd once and held as more than one event"] = append(problems["decided by sshd once and held as more than one event"],
				fmt.Sprintf("%s %v", user, ids))
		}
		for _, id := range ids {
			ledger.events = append(ledger.events, keptEvent{User: user, EventID: id, Published: copies[id], Stored: stored[id]})
		}
	}
	decoded, resent := 0, 0
	for id, count := range copies {
		decoded += count
		if count > 1 {
			resent++
		}
		switch {
		case !decided[users[id]]:
			problems["on the backbone and never decided by sshd"] = append(problems["on the backbone and never decided by sshd"], fmt.Sprintf("%s (%s)", id, users[id]))
		case stored[id] == 0:
			problems["on the backbone and not stored"] = append(problems["on the backbone and not stored"], id)
		case stored[id] > 1:
			problems["stored more than once"] = append(problems["stored more than once"], fmt.Sprintf("%s (%d)", id, stored[id]))
		}
		if elsewhere[id] {
			problems["on the backbone for another agent or tenant"] = append(problems["on the backbone for another agent or tenant"], id)
		}
	}
	for id := range stored {
		if copies[id] == 0 {
			problems["stored and not on the backbone"] = append(problems["stored and not on the backbone"], id)
		}
	}
	if unreadable := ledger.published - int64(decoded); unreadable != 0 {
		problems["records on the backbone no reader decodes"] = append(problems["records on the backbone no reader decodes"], fmt.Sprint(unreadable))
	}
	quarantined := int64(0)
	for _, end := range l.ends(t, l.own.Quarantine.Name) {
		quarantined += end
	}
	if quarantined > 0 {
		problems["records the event writer quarantined"] = append(problems["records the event writer quarantined"], fmt.Sprint(quarantined))
	}
	if resent == 0 {
		t.Error("the backbone holds no event twice, so no batch the agent sent again showed the store keeping it once")
	}

	t.Logf("sshd decided %d outcomes and the agent was killed %d times; the backbone holds %d records of %d events, %d of them more than once; the store holds %d events in %d rows",
		len(report.Produced), report.Kills, ledger.published, len(copies), resent, ledger.stored, ledger.unmerged)
	for _, kind := range slices.Sorted(maps.Keys(problems)) {
		found := problems[kind]
		slices.Sort(found)
		t.Errorf("%d %s, among them %v", len(found), kind, found[:min(examples, len(found))])
	}
	return ledger
}

func (l *agentLoop) kept(t *testing.T) (map[string]int, uint64) {
	t.Helper()
	inspect := l.Inspector(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	result, err := inspect.Query(ctx, "SELECT event_id, count() FROM security_events FINAL WHERE tenant_id = ? GROUP BY event_id", l.owner)
	if err != nil {
		t.Fatalf("count the events the store keeps of the agent: %v", err)
	}
	defer func() { _ = result.Close() }()
	stored := map[string]int{}
	for result.Next() {
		var id string
		var count uint64
		if err := result.Scan(&id, &count); err != nil {
			t.Fatalf("count the events the store keeps of the agent: %v", err)
		}
		stored[id] = int(count)
	}
	if err := result.Err(); err != nil {
		t.Fatalf("count the events the store keeps of the agent: %v", err)
	}
	var unmerged uint64
	if err := inspect.QueryRow(ctx, "SELECT count() FROM security_events WHERE tenant_id = ?", l.owner).Scan(&unmerged); err != nil {
		t.Fatalf("count the rows the store holds of the agent: %v", err)
	}
	return stored, unmerged
}

func (l *agentLoop) outageWasSaid(t *testing.T) {
	t.Helper()
	l.gateway.AwaitReady(t, time.Minute)
	if !l.gateway.Book.Sequence("readiness_changed", degraded("backbone"), ready) {
		t.Error("the gateway's readiness never said the backbone was away and then that it was back")
	}
	notDurable := 0
	for _, entry := range l.gateway.Book.Events("batch_not_durable") {
		if entry["stream"] == "events" {
			notDurable++
		}
	}
	unavailable := l.gateway.Metric(t, "seagull_ingest_batches_total", map[string]string{"outcome": "unavailable"})
	stale := l.gateway.Metric(t, "seagull_ingest_rejections_total", map[string]string{"reason": "roster_stale"})
	if int(unavailable) != notDurable {
		t.Errorf("seagull_ingest_batches_total{outcome=\"unavailable\"} is %v and batch_not_durable named %d batches of events", unavailable, notDurable)
	}
	if unavailable+stale == 0 {
		t.Error("the gateway refused no batch of the agent's events while the broker was away")
	}
	if starts, exits := l.gateway.Runs(); starts != 1 {
		t.Errorf("the gateway was started %d times to ride out the broker's outage: %v", starts, exits)
	}
	writerStarts, _ := l.writer.Runs()
	t.Logf("the gateway refused %v batches of events as not durable and %v on a stale roster; the event writer was started %d times",
		unavailable, stale, writerStarts)
}

func (g agentGate) record(t *testing.T, l *agentLoop, report agentReport, ledger agentLedger, stopped, started time.Time) {
	t.Helper()
	if g.evidence == "" || t.Failed() {
		return
	}
	built, err := buildinfo.ReadFile(filepath.Join(l.Binaries, "ingest-gateway"))
	if err != nil {
		t.Fatalf("read how the gateway was built: %v", err)
	}
	contracts := ""
	for _, module := range built.Deps {
		if module.Path == contractsModule {
			contracts = module.Version
		}
	}
	if contracts == "" {
		t.Fatalf("the gateway was built with no version of %s", contractsModule)
	}
	said, err := exec.Command("sh", "-c", l.Composer+` "$@"`, "compose", "config", "--format", "json").Output()
	if err != nil {
		t.Fatalf("read the images the project runs: %v", err)
	}
	var project struct {
		Services map[string]struct {
			Image string `json:"image"`
		} `json:"services"`
	}
	if err := json.Unmarshal(said, &project); err != nil {
		t.Fatalf("read the images the project runs: %v", err)
	}
	encoded, err := json.MarshalIndent(map[string]any{
		"platform": map[string]string{"repository": platformRepository, "commit": g.platform, "contracts": contracts,
			"broker": project.Services["redpanda"].Image, "store": project.Services["clickhouse"].Image},
		"recorded_at": time.Now().UTC(),
		"agent": map[string]any{"build": report.Build, "installation_id": report.InstallationID, "agent_id": report.AgentID,
			"kills": report.Kills, "spool": report.Spool},
		"backbone":  map[string]any{"stopped_at": stopped.UTC(), "started_at": started.UTC()},
		"published": ledger.published,
		"stored":    map[string]any{"rows": ledger.stored, "unmerged": ledger.unmerged},
		"events":    ledger.events,
	}, "", "  ")
	if err == nil {
		err = os.MkdirAll(g.evidence, 0o750)
	}
	if err == nil {
		err = os.WriteFile(filepath.Join(g.evidence, "chaos.json"), append(encoded, '\n'), 0o600)
	}
	if err != nil {
		t.Fatalf("record what the platform kept of the agent's events: %v", err)
	}
}
