//go:build chaos

package chaos_test

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/internal/inventory"
	"github.com/dynasmon/Seagull-backend-v2/internal/vulnerability"
	"github.com/dynasmon/Seagull-backend-v2/tests/fixtures"
	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
	eventv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/event/v1"
	inventoryv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/inventory/v1"
	vulnerabilityv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/vulnerability/v1"
)

const (
	scanPace = 250 * time.Millisecond
	// A member frozen past its 45s session is put out of its group, so an owner
	// is held just short of it.
	ownerHold  = 42 * time.Second
	exposed    = "1.0-1"
	upgraded   = "2.0-1"
	advisedCVE = "CVE-2026-41041"
)

var matcherGroup = broker.VulnerabilityMatcher.Group()

// The matcher decides an asset from the stores its owners write and commits
// what it read only once it has published what it decided, so a matcher killed
// between the two decides the asset again from the same stores. Every asset is
// scanned holding a vulnerable package and scanned again, once the finding that
// opened is published, with the package upgraded past the fix. An owner frozen
// keeps a scan or a finding out of its store, and the matcher waits for it
// rather than decide without it.
func TestAVulnerabilityMatcherKilledBetweenPublishingAndCommittingDecidesEveryAssetOnce(t *testing.T) {
	path := startMatcherPath(t, need(t))
	scans := path.startScans(t)

	path.killPastItsEffect(t, path.matcher, matcherGroup, path.inventory, path.decidedPastTheCommit(scans))
	path.holdOwner(t, scans, path.projector, broker.InventoryProjector.Group())
	path.holdOwner(t, scans, path.findingWriter, broker.FindingWriter.Group())
	scans.stop(t)
	path.drain(t, scans)

	path.account(t, scans)
}

type matcherPath struct {
	watch
	prefix         string
	inventory      string
	findings       string
	quarantines    []string
	projector      *harness.Process
	advisoryWriter *harness.Process
	findingWriter  *harness.Process
	matcher        *harness.Process
	decided        *tap
}

func startMatcherPath(t *testing.T, i *installation) *matcherPath {
	t.Helper()
	settings := i.BackboneOfItsOwn(t, "vm", map[string]string{
		"SEAGULL_BACKBONE_INVENTORY_TOPIC":             "inventory",
		"SEAGULL_BACKBONE_INVENTORY_QUARANTINE_TOPIC":  "inventory-quarantine",
		"SEAGULL_BACKBONE_ADVISORIES_TOPIC":            "advisories",
		"SEAGULL_BACKBONE_ADVISORIES_QUARANTINE_TOPIC": "advisories-quarantine",
		"SEAGULL_BACKBONE_FINDINGS_TOPIC":              "findings",
		"SEAGULL_BACKBONE_FINDINGS_QUARANTINE_TOPIC":   "findings-quarantine",
	})
	topology, err := harness.TopologyOf(settings)
	if err != nil {
		t.Fatalf("declare the topics of the matcher's path: %v", err)
	}
	path := &matcherPath{
		watch:       watch{installation: i, admin: kadm.NewClient(i.Client(t))},
		prefix:      fmt.Sprintf("c%s-vm-", i.Run),
		inventory:   topology.Inventory.Name,
		findings:    topology.Findings.Name,
		quarantines: []string{topology.InventoryQuarantine.Name, topology.AdvisoriesQuarantine.Name, topology.FindingsQuarantine.Name},
	}
	start := func(component broker.Component, store string) *harness.Process {
		own := maps.Clone(settings)
		maps.Copy(own, i.StoreFor(store, string(component)))
		started := i.Launch(t, string(component), own)
		started.AwaitReady(t, time.Minute)
		return started
	}
	path.projector = start(broker.InventoryProjector, "SEAGULL_INVENTORY_STORE")
	path.advisoryWriter = start(broker.AdvisoryWriter, "SEAGULL_ADVISORY_STORE")
	path.findingWriter = start(broker.FindingWriter, "SEAGULL_FINDING_STORE")
	path.decided = i.startTap(t, path.findings, readFindingRecord)

	path.advise(t, topology.Advisories)
	path.awaitCommittedTo(t, broker.AdvisoryWriter.Group(), topology.Advisories.Name, path.ends(t, topology.Advisories.Name), time.Minute)
	path.matcher = start(broker.VulnerabilityMatcher, "SEAGULL_VULNERABILITY_MATCHER_STORE")
	path.awaitCommittedTo(t, matcherGroup, topology.Advisories.Name, path.ends(t, topology.Advisories.Name), time.Minute)
	return path
}

func readFindingRecord(value []byte) (tapped, bool) {
	var decoded vulnerabilityv1.FindingRecord
	if proto.Unmarshal(value, &decoded) != nil || decoded.GetRecord() == nil {
		return tapped{}, false
	}
	agent, _ := basisOf(&decoded)
	return tapped{id: agent, message: &decoded}, true
}

func basisOf(record *vulnerabilityv1.FindingRecord) (string, time.Time) {
	if decided := record.GetFinding(); decided != nil {
		return decided.GetAgentId(), decided.GetInventory().GetAsOf().AsTime()
	}
	assessed := record.GetAssessment()
	return assessed.GetAgentId(), assessed.GetInventory().GetAsOf().AsTime()
}

func (p *matcherPath) advise(t *testing.T, topic broker.Topic) {
	t.Helper()
	publisher, err := broker.NewAdvisories(p.Publishing(t, topic))
	if err != nil {
		t.Fatalf("build an advisory publisher: %v", err)
	}
	defer publisher.Close()
	now := time.Now().UTC().Truncate(time.Millisecond)
	fixedIn := func(source string) *vulnerabilityv1.Affected {
		return &vulnerabilityv1.Affected{
			Ecosystem: "Debian:12",
			Name:      source,
			Ranges: []*vulnerabilityv1.Range{{Type: vulnerabilityv1.Range_TYPE_ECOSYSTEM, Events: []*vulnerabilityv1.Event{
				{Boundary: &vulnerabilityv1.Event_Introduced{Introduced: "0"}},
				{Boundary: &vulnerabilityv1.Event_Fixed{Fixed: upgraded}},
			}}},
		}
	}
	id := p.prefix + "advisory"
	advised := &vulnerabilityv1.Advisory{
		SchemaVersion: vulnerability.SchemaVersion,
		Source:        "osv",
		Id:            id,
		Modified:      timestamppb.New(now.Add(-time.Hour)),
		Upstream:      []string{advisedCVE},
		Provenance: &vulnerabilityv1.Provenance{
			Feed:          "Debian",
			FeedVersion:   `"generation-1"`,
			Location:      "https://osv.example/Debian/" + id + ".json",
			FetchedAt:     timestamppb.New(now),
			Digest:        strings.Repeat("cd", 32),
			Format:        "osv 1.9.0",
			Normalization: 1,
		},
		Affected: []*vulnerabilityv1.Affected{fixedIn(p.prefix + "vulnerable"), fixedIn(p.prefix + "patched")},
	}
	synced := &vulnerabilityv1.FeedSync{
		Source: "osv", Feed: "Debian", CheckedAt: timestamppb.New(now), Outcome: vulnerabilityv1.FeedSync_OUTCOME_COMPLETE, SyncedAt: timestamppb.New(now),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := publisher.Publish(ctx, []*vulnerabilityv1.Record{
		{Record: &vulnerabilityv1.Record_Advisory{Advisory: advised}},
		{Record: &vulnerabilityv1.Record_Sync{Sync: synced}},
	}); err != nil {
		t.Fatalf("publish the advisory and the sync of its feed: %v", err)
	}
}

type scanned struct {
	agent     string
	sent      int
	at        [2]time.Time
	positions [2]position
}

type sight struct {
	agent string
	at    int64
}

// What the suite scanned, asset by asset: a first scan of a new asset at every
// pace until it is stopped, and a second one of each asset as soon as the
// finding its first scan opened is on the findings topic; nothing while it is
// held.
type scanFeed struct {
	mu      sync.Mutex
	assets  map[string]*scanned
	stopped bool
	held    bool
	failure error
	quit    chan struct{}
	done    chan struct{}
	once    sync.Once
}

func (p *matcherPath) startScans(t *testing.T) *scanFeed {
	t.Helper()
	client := p.Client(t, kgo.DefaultProduceTopic(p.inventory))
	scans := &scanFeed{assets: map[string]*scanned{}, quit: make(chan struct{}), done: make(chan struct{})}
	go scans.run(client, p)
	t.Cleanup(scans.ended)
	return scans
}

func (f *scanFeed) run(client *kgo.Client, p *matcherPath) {
	defer close(f.done)
	read := 0
	for n := 0; ; {
		f.mu.Lock()
		first, held := !f.stopped, f.held
		f.mu.Unlock()
		if first && !held {
			if err := f.scan(client, p, fmt.Sprintf("%sa%d", p.prefix, n), 0); err != nil {
				f.fail(err)
				return
			}
			n++
		}
		var err error
		if !held {
			if read, err = f.upgrade(client, p, read); err != nil {
				f.fail(err)
				return
			}
		}
		select {
		case <-f.quit:
			return
		case <-time.After(scanPace):
		}
	}
}

func (f *scanFeed) upgrade(client *kgo.Client, p *matcherPath, from int) (int, error) {
	decided := p.decided.records()
	for _, entry := range decided[from:] {
		record, readable := entry.message.(*vulnerabilityv1.FindingRecord)
		if !readable || record.GetFinding().GetState() != vulnerabilityv1.FindingState_FINDING_STATE_AFFECTED {
			continue
		}
		agent := record.GetFinding().GetAgentId()
		f.mu.Lock()
		asset, fed := f.assets[agent]
		due := fed && asset.sent == 1
		f.mu.Unlock()
		if due {
			if err := f.scan(client, p, agent, 1); err != nil {
				return from, err
			}
		}
	}
	return len(decided), nil
}

func (f *scanFeed) scan(client *kgo.Client, p *matcherPath, agent string, k int) error {
	at := time.Now().UTC().Truncate(time.Millisecond)
	batch := make([]*kgo.Record, 0, 2)
	for _, observed := range []*inventoryv1.Record{p.system(agent, k, at), p.packages(agent, k, at)} {
		value, err := proto.Marshal(observed)
		if err != nil {
			return err
		}
		batch = append(batch, &kgo.Record{Key: []byte(agent), Value: value})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	results := client.ProduceSync(ctx, batch...)
	if err := results.FirstErr(); err != nil {
		return fmt.Errorf("scan %s: %w", agent, err)
	}
	first := results[0].Record
	f.mu.Lock()
	defer f.mu.Unlock()
	asset := f.assets[agent]
	if asset == nil {
		asset = &scanned{agent: agent}
		f.assets[agent] = asset
	}
	asset.sent, asset.at[k] = k+1, at
	asset.positions[k] = position{partition: first.Partition, offset: min(first.Offset, results[1].Record.Offset)}
	return nil
}

func (p *matcherPath) system(agent string, k int, at time.Time) *inventoryv1.Record {
	return &inventoryv1.Record{
		RecordId:      fmt.Sprintf("%s-system-%d", agent, k+1),
		SchemaVersion: inventory.SchemaVersion,
		Kind:          inventoryv1.Kind_KIND_OPERATING_SYSTEM,
		Mode:          inventoryv1.Mode_MODE_SNAPSHOT,
		CollectedAt:   timestamppb.New(at),
		Origin:        &eventv1.Origin{AgentId: agent, TenantId: tenant},
		Collection:    &eventv1.Collection{Collector: "syscollector", Source: "os-release"},
		Reception:     reception(at),
		Items: []*inventoryv1.Item{{Body: &inventoryv1.Item_OperatingSystem{OperatingSystem: &inventoryv1.OperatingSystem{
			Name: "Debian GNU/Linux", Version: "12", Platform: "debian", Codename: "bookworm", Family: "debian",
		}}}},
	}
}

func (p *matcherPath) packages(agent string, k int, at time.Time) *inventoryv1.Record {
	held := exposed
	if k > 0 {
		held = upgraded
	}
	scanned := fixtures.PackageScan{RecordID: fmt.Sprintf("%s-packages-%d", agent, k+1), AgentID: agent, Hostname: agent, At: at, Packages: []fixtures.Installed{
		{Name: "libvulnerable", Version: held, Architecture: "amd64", Manager: "dpkg", Source: p.prefix + "vulnerable"},
		{Name: "libpatched", Version: upgraded, Architecture: "amd64", Manager: "dpkg", Source: p.prefix + "patched"},
		{Name: "libquiet", Version: exposed, Architecture: "amd64", Manager: "dpkg", Source: p.prefix + "quiet"},
	}}.Record()
	scanned.Origin.TenantId = tenant
	scanned.Reception = reception(at)
	return scanned
}

func (f *scanFeed) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failure = err
}

func (f *scanFeed) ended() {
	f.once.Do(func() { close(f.quit) })
	<-f.done
}

func (f *scanFeed) hold(held bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.held = held
}

func (f *scanFeed) stop(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopped = true
	t.Logf("%d assets scanned", len(f.assets))
}

func (f *scanFeed) awaitUpgraded(t *testing.T, within time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	var waiting []string
	upgraded := harness.AwaitCondition(ctx, time.Second, func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		waiting = waiting[:0]
		for agent, asset := range f.assets {
			if asset.sent < 2 {
				waiting = append(waiting, agent)
			}
		}
		return len(waiting) == 0 || f.failure != nil
	})
	f.ended()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failure != nil {
		t.Fatalf("scan the assets: %v", f.failure)
	}
	if !upgraded {
		t.Fatalf("%d assets were never scanned again within %s because no finding of theirs was published, such as %v",
			len(waiting), within, fewOf(waiting))
	}
}

func (f *scanFeed) fed() map[string]scanned {
	f.mu.Lock()
	defer f.mu.Unlock()
	fed := map[string]scanned{}
	for agent, asset := range f.assets {
		fed[agent] = *asset
	}
	return fed
}

func (f *scanFeed) pastCommit(committed map[int32]int64) map[sight]position {
	f.mu.Lock()
	defer f.mu.Unlock()
	past := map[sight]position{}
	for _, asset := range f.assets {
		for k := range asset.sent {
			if placed := asset.positions[k]; placed.offset >= committed[placed.partition] {
				past[sight{agent: asset.agent, at: asset.at[k].UnixMilli()}] = placed
			}
		}
	}
	return past
}

func (p *matcherPath) decidedPastTheCommit(scans *scanFeed) effectSeen {
	return func(ctx context.Context, committed map[int32]int64) (string, bool) {
		if p.decided.awaitEnd(ctx, p.admin) != nil {
			return "", false
		}
		past := scans.pastCommit(committed)
		for _, entry := range p.decided.records() {
			record, readable := entry.message.(*vulnerabilityv1.FindingRecord)
			if !readable {
				continue
			}
			agent, asOf := basisOf(record)
			if placed, found := past[sight{agent: agent, at: asOf.UnixMilli()}]; found {
				return fmt.Sprintf("a decision about %s from its scan at partition %d offset %d was published past the commit at %d",
					agent, placed.partition, placed.offset, committed[placed.partition]), true
			}
		}
		return "", false
	}
}

func (p *matcherPath) holdOwner(t *testing.T, scans *scanFeed, owner *harness.Process, group string) {
	t.Helper()
	waitedOn := func() int {
		said := 0
		for _, entry := range p.matcher.Book.Events("owner_not_settled") {
			if entry["group"] == group {
				said++
			}
		}
		return said
	}
	scans.hold(true)
	p.awaitCommittedTo(t, matcherGroup, p.inventory, p.ends(t, p.inventory), 2*time.Minute)
	p.awaitCommittedTo(t, broker.FindingWriter.Group(), p.findings, p.ends(t, p.findings), 2*time.Minute)
	before := waitedOn()
	if !owner.Freeze() {
		t.Fatalf("%s was not running when it was to be frozen", owner.Name)
	}
	scans.hold(false)
	frozen := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), ownerHold)
	said := harness.AwaitCondition(ctx, 250*time.Millisecond, func() bool { return waitedOn() > before })
	cancel()
	if !owner.Thaw() {
		t.Fatalf("%s was not running when it was to be thawed", owner.Name)
	}
	if !said {
		t.Errorf("the matcher did not say it waited on %s, frozen for %s", group, ownerHold)
		return
	}
	t.Logf("%s frozen for %s until the matcher said it waited on it", owner.Name, time.Since(frozen).Round(time.Millisecond))

	ctx, cancel = context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	settled := harness.AwaitCondition(ctx, time.Second, func() bool {
		waits, err := p.matcher.Read("seagull_matching_settle_seconds_count", map[string]string{"owner": group})
		short, failure := p.matcher.Read("seagull_matching_settle_seconds_bucket", map[string]string{"owner": group, "le": "30"})
		return err == nil && failure == nil && waits > short
	})
	if !settled {
		t.Errorf("seagull_matching_settle_seconds{owner=%q} observed no wait past 30s within 2 minutes of %s being thawed", group, owner.Name)
	}
}

func (p *matcherPath) drain(t *testing.T, scans *scanFeed) {
	t.Helper()
	scans.awaitUpgraded(t, 3*time.Minute)
	p.awaitCommittedTo(t, matcherGroup, p.inventory, p.ends(t, p.inventory), 3*time.Minute)
	p.awaitCommittedTo(t, broker.FindingWriter.Group(), p.findings, p.ends(t, p.findings), 2*time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := p.decided.awaitEnd(ctx, p.admin); err != nil {
		t.Fatal(err)
	}
}

func (p *matcherPath) account(t *testing.T, scans *scanFeed) {
	t.Helper()
	fed := scans.fed()
	problems := map[string][]string{}
	p.decisionsHold(t, fed, problems)
	p.storeHolds(t, fed, problems)
	for _, kind := range slices.Sorted(maps.Keys(problems)) {
		t.Errorf("%d assets %s, such as %v", len(problems[kind]), kind, fewOf(problems[kind]))
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, quarantine := range p.quarantines {
		ends, err := p.admin.ListEndOffsets(ctx, quarantine)
		if err != nil {
			t.Fatalf("list the end of %s: %v", quarantine, err)
		}
		var quarantined int64
		ends.Each(func(end kadm.ListedOffset) { quarantined += end.Offset })
		if quarantined > 0 {
			t.Errorf("%s holds %d records an owner refused", quarantine, quarantined)
		}
	}
	for _, owner := range []*harness.Process{p.projector, p.advisoryWriter, p.findingWriter} {
		if starts, exits := owner.Runs(); starts != 1 {
			t.Errorf("%s was started %d times while only the matcher was killed: %v", owner.Name, starts, exits)
		}
	}
}

// Deciding an asset again from the inventory and intelligence it was decided
// from before decides it the same, but when; and nothing but the vulnerable
// package's finding, open from the first scan and fixed by the second, is ever
// decided about it. How many findings an assessment closed is what this
// evaluation decided, not what holds, and a replay can find nothing left to
// close.
func (p *matcherPath) decisionsHold(t *testing.T, fed map[string]scanned, problems map[string][]string) {
	t.Helper()
	first := map[string]*vulnerabilityv1.FindingRecord{}
	decisions, again := 0, 0
	for _, entry := range p.decided.records() {
		record, readable := entry.message.(*vulnerabilityv1.FindingRecord)
		if !readable {
			problems["had an unreadable decision on the findings topic"] = append(problems["had an unreadable decision on the findings topic"],
				fmt.Sprintf("partition %d offset %d", entry.partition, entry.offset))
			continue
		}
		agent, asOf := basisOf(record)
		if !strings.HasPrefix(agent, p.prefix) {
			continue
		}
		decisions++
		asset, known := fed[agent]
		k := slices.IndexFunc(asset.at[:asset.sent], func(at time.Time) bool { return at.Equal(asOf) })
		problem := ""
		switch decided, assessed := record.GetFinding(), record.GetAssessment(); {
		case !known:
			problem = "were decided and never scanned"
		case k < 0:
			problem = "were decided from an inventory they were never scanned at"
		case decided != nil && (decided.GetPackage().GetName() != "libvulnerable" || decided.GetVulnerabilityId() != advisedCVE):
			problem = "had a finding of another package or vulnerability than the one advised"
		case decided != nil && !decided.GetOpenedAt().AsTime().Equal(asset.at[0]):
			problem = "had a finding opened at another instant than their first scan"
		case decided != nil && decided.GetState() != vulnerabilityv1.FindingState_FINDING_STATE_AFFECTED &&
			(decided.GetState() != vulnerabilityv1.FindingState_FINDING_STATE_FIXED || k != 1):
			problem = "had a finding decided other than affected and then fixed by the upgrade"
		case assessed != nil && (assessed.GetScope() != vulnerabilityv1.Assessment_SCOPE_ASSET || assessed.GetStale() ||
			assessed.GetUnassessable() != vulnerabilityv1.Unassessable_UNASSESSABLE_UNSPECIFIED):
			problem = "were assessed partially, stale or unassessable"
		}
		if problem != "" {
			problems[problem] = append(problems[problem], agent)
			continue
		}

		normal := proto.Clone(record).(*vulnerabilityv1.FindingRecord)
		var identity string
		if decided := normal.GetFinding(); decided != nil {
			decided.DecidedAt = nil
			identity = fmt.Sprintf("%s finding %s %s %s %d %d", agent, decided.GetItemId(), decided.GetVulnerabilityId(), decided.GetState(),
				asOf.UnixMilli(), decided.GetIntelligence().GetAsOf().AsTime().UnixMilli())
		} else {
			assessed := normal.GetAssessment()
			assessed.DecidedAt, assessed.Closed = nil, 0
			identity = fmt.Sprintf("%s assessment %d %d", agent, asOf.UnixMilli(), assessed.GetIntelligence().GetAsOf().AsTime().UnixMilli())
		}
		earlier, seen := first[identity]
		switch {
		case !seen:
			first[identity] = normal
		case !proto.Equal(earlier, normal):
			problems["were decided otherwise when decided again from the same inventory and intelligence"] = append(
				problems["were decided otherwise when decided again from the same inventory and intelligence"], agent)
		default:
			again++
		}
	}
	t.Logf("the findings topic holds %d decisions about %d assets, %d of them decided again as they were before", decisions, len(fed), again)
}

func (p *matcherPath) storeHolds(t *testing.T, fed map[string]scanned, problems map[string][]string) {
	t.Helper()
	inspect := p.Inspector(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	type episode struct {
		item, vulnerability, state string
		opened                     time.Time
	}
	rows, err := inspect.Query(ctx, "SELECT agent_id, item_id, vulnerability_id, state, opened_at FROM vulnerability_findings FINAL"+
		" WHERE tenant_id = ? AND startsWith(agent_id, ?)", tenant, p.prefix)
	if err != nil {
		t.Fatalf("read the stored findings: %v", err)
	}
	held := map[string][]episode{}
	for rows.Next() {
		var agent string
		var one episode
		if err := rows.Scan(&agent, &one.item, &one.vulnerability, &one.state, &one.opened); err != nil {
			t.Fatalf("read the stored findings: %v", err)
		}
		held[agent] = append(held[agent], one)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read the stored findings: %v", err)
	}
	_ = rows.Close()

	type assessed struct {
		asOf         time.Time
		open         uint32
		stale        bool
		unassessable string
	}
	rows, err = inspect.Query(ctx, "SELECT agent_id, inventory_as_of, open, stale, unassessable FROM vulnerability_assessments FINAL"+
		" WHERE tenant_id = ? AND startsWith(agent_id, ?) AND scope = 'asset'"+
		" ORDER BY inventory_as_of DESC, intelligence_as_of DESC, decided_at DESC LIMIT 1 BY agent_id", tenant, p.prefix)
	if err != nil {
		t.Fatalf("read the stored assessments: %v", err)
	}
	newest := map[string]assessed{}
	for rows.Next() {
		var agent string
		var one assessed
		if err := rows.Scan(&agent, &one.asOf, &one.open, &one.stale, &one.unassessable); err != nil {
			t.Fatalf("read the stored assessments: %v", err)
		}
		newest[agent] = one
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read the stored assessments: %v", err)
	}
	_ = rows.Close()

	note := func(problem, agent string) { problems[problem] = append(problems[problem], agent) }
	for agent, asset := range fed {
		episodes := held[agent]
		states := make([]string, 0, len(episodes))
		for _, one := range episodes {
			states = append(states, one.state)
		}
		slices.Sort(states)
		switch {
		case !slices.Equal(states, []string{"affected", "fixed"}):
			note("are stored with findings other than one affected and one fixed", fmt.Sprintf("%s %v", agent, states))
		case episodes[0].item != episodes[1].item || episodes[0].vulnerability != advisedCVE || episodes[1].vulnerability != advisedCVE:
			note("are stored with findings of other items or vulnerabilities", agent)
		case !episodes[0].opened.Equal(asset.at[0]) || !episodes[1].opened.Equal(asset.at[0]):
			note("are stored with a finding opened at another instant than their first scan", agent)
		}
		switch last, found := newest[agent]; {
		case !found:
			note("are stored with no whole assessment", agent)
		case !last.asOf.Equal(asset.at[1]):
			note("are stored assessed last from another inventory than their second scan", agent)
		case last.open != 0 || last.stale || last.unassessable != "":
			note("are stored assessed last as open, stale or unassessable", agent)
		}
	}
	for agent := range held {
		if _, known := fed[agent]; !known {
			note("are stored and were never scanned", agent)
		}
	}
}
