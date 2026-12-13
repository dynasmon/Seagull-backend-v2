//go:build chaos

package chaos_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/agentfinding"
	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/tests/fixtures"
	agentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/agent/v1"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
	controlv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/control/v1"
	eventv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/event/v1"
	vulnerabilityv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/vulnerability/v1"
)

const (
	feedPace  = 20 * time.Millisecond
	feedBatch = 6
)

type handed struct {
	id    string
	key   string
	value proto.Message
}

type holding struct{ table, column string }

// A writer of one of the platform's stores, as the suite fails it: the topic it
// is handed records on, the store it writes them to, and the records an
// upstream of its own would hand it. Its first holding is the table a record
// lands in first, and scope selects one scenario's rows of every holding.
type storeWriter struct {
	component  string
	code       string
	store      string
	topic      string
	quarantine string
	scope      string
	holdings   []holding
	record     func(prefix string, n int) handed
	settings   func(t *testing.T) map[string]string
	also       func(t *testing.T, path *writerPath, fed *feed)
}

var storeWriters = []storeWriter{
	{
		component: "status-projector", code: "wst", store: "SEAGULL_STATUS_STORE",
		topic: "SEAGULL_BACKBONE_STATUS_TOPIC", quarantine: "SEAGULL_BACKBONE_STATUS_QUARANTINE_TOPIC",
		scope:    "startsWith(agent_id, ?)",
		holdings: []holding{{"agent_status", "agent_id"}},
		record:   statusRecord,
	},
	{
		component: "assessment-projector", code: "was", store: "SEAGULL_ASSESSMENT_STORE",
		topic: "SEAGULL_BACKBONE_ASSESSMENTS_TOPIC", quarantine: "SEAGULL_BACKBONE_ASSESSMENTS_QUARANTINE_TOPIC",
		scope:    "startsWith(agent_id, ?)",
		holdings: []holding{{"agent_assessments", "assessment_id"}},
		record:   assessmentRecord,
	},
	{
		component: "inventory-projector", code: "win", store: "SEAGULL_INVENTORY_STORE",
		topic: "SEAGULL_BACKBONE_INVENTORY_TOPIC", quarantine: "SEAGULL_BACKBONE_INVENTORY_QUARANTINE_TOPIC",
		scope:    "startsWith(agent_id, ?)",
		holdings: []holding{{"asset_inventory", "agent_id"}, {"asset_package_holders", "agent_id"}, {"asset_inventory_scans", "agent_id"}},
		record:   inventoryRecord,
	},
	{
		component: "agent-finding-writer", code: "waf", store: "SEAGULL_AGENT_FINDING_STORE",
		topic: "SEAGULL_BACKBONE_AGENT_FINDINGS_TOPIC", quarantine: "SEAGULL_BACKBONE_AGENT_FINDINGS_QUARANTINE_TOPIC",
		scope:    "startsWith(agent_id, ?)",
		holdings: []holding{{"agent_findings", "agent_id"}},
		record:   agentFindingRecord,
	},
	{
		component: "finding-writer", code: "wvf", store: "SEAGULL_FINDING_STORE",
		topic: "SEAGULL_BACKBONE_FINDINGS_TOPIC", quarantine: "SEAGULL_BACKBONE_FINDINGS_QUARANTINE_TOPIC",
		scope:    "startsWith(agent_id, ?)",
		holdings: []holding{{"vulnerability_findings", "agent_id"}},
		record:   vulnerabilityFindingRecord,
	},
	{
		component: "advisory-writer", code: "wad", store: "SEAGULL_ADVISORY_STORE",
		topic: "SEAGULL_BACKBONE_ADVISORIES_TOPIC", quarantine: "SEAGULL_BACKBONE_ADVISORIES_QUARANTINE_TOPIC",
		scope:    "startsWith(advisory_id, ?)",
		holdings: []holding{{"vulnerability_affected", "advisory_id"}, {"vulnerability_advisories", "advisory_id"}},
		record:   advisoryRecord,
	},
	{
		component: "audit-writer", code: "wau", store: "SEAGULL_AUDIT_STORE",
		topic: "SEAGULL_BACKBONE_AUDIT_TOPIC", quarantine: "SEAGULL_BACKBONE_AUDIT_QUARANTINE_TOPIC",
		scope:    "startsWith(chain, ?)",
		holdings: []holding{{"audit_entries", "event_id"}},
		record:   auditRecord,
		settings: auditWriterSettings,
		also:     auditChainHolds,
	},
}

func TestEveryStoreWriterKilledBetweenItsWriteAndItsCommitKeepsEveryRecordOnce(t *testing.T) {
	i := need(t)
	for _, writer := range storeWriters {
		t.Run(writer.component, func(t *testing.T) {
			path := startWriterPath(t, i, writer)
			fed := path.startFeed(t)

			path.killPastItsEffect(t, path.process, writer.component, path.topic, path.storedPastTheCommit(fed))
			fed.stop(t)
			path.awaitCommittedTo(t, writer.component, path.topic, path.ends(t, path.topic), 3*time.Minute)

			path.account(t, fed)
			if writer.also != nil {
				writer.also(t, path, fed)
			}
		})
	}
}

type writerPath struct {
	watch
	writer     storeWriter
	prefix     string
	topic      string
	quarantine string
	process    *process
	inspect    driver.Conn
	left       map[string]map[string][]uint64
}

func startWriterPath(t *testing.T, i *installation, writer storeWriter) *writerPath {
	t.Helper()
	settings := i.backboneOfItsOwn(t, writer.code, map[string]string{writer.topic: "handed", writer.quarantine: "quarantine"})
	path := &writerPath{
		watch:      watch{installation: i, admin: kadm.NewClient(i.client(t))},
		writer:     writer,
		prefix:     fmt.Sprintf("c%s-%s-", i.run, writer.code),
		topic:      settings[writer.topic],
		quarantine: settings[writer.quarantine],
		inspect:    i.inspector(t),
		left:       map[string]map[string][]uint64{},
	}
	maps.Copy(settings, map[string]string{
		writer.store + "_ADDRESS":       i.store,
		writer.store + "_DATABASE":      storeDatabase,
		writer.store + "_PASSWORD_FILE": filepath.Join(i.principals, writer.component),
		writer.store + "_TLS":           "false",
	})
	if writer.settings != nil {
		maps.Copy(settings, writer.settings(t))
	}
	path.process = i.launch(t, writer.component, settings)
	path.process.awaitReady(t, time.Minute)
	return path
}

type fedRecord struct {
	id        string
	partition int32
	offset    int64
}

// What the suite handed a writer, in batches, until it is stopped. A batch in
// flight when it is stopped is still acknowledged and counted, so nothing the
// writer may hold is missing from what was handed.
type feed struct {
	mu      sync.Mutex
	records []fedRecord
	failure error
	halt    chan struct{}
	done    chan struct{}
	once    sync.Once
}

func (p *writerPath) startFeed(t *testing.T) *feed {
	t.Helper()
	client := p.client(t, kgo.DefaultProduceTopic(p.topic))
	fed := &feed{halt: make(chan struct{}), done: make(chan struct{})}
	go fed.run(client, p.writer.record, p.prefix)
	t.Cleanup(fed.halted)
	return fed
}

func (f *feed) run(client *kgo.Client, record func(string, int) handed, prefix string) {
	defer close(f.done)
	for n := 0; ; {
		batch := make([]*kgo.Record, 0, feedBatch)
		ids := map[*kgo.Record]string{}
		for range feedBatch {
			made := record(prefix, n)
			n++
			value, err := proto.Marshal(made.value)
			if err != nil {
				f.fail(err)
				return
			}
			one := &kgo.Record{Key: []byte(made.key), Value: value}
			batch = append(batch, one)
			ids[one] = made.id
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		results := client.ProduceSync(ctx, batch...)
		cancel()
		if err := results.FirstErr(); err != nil {
			f.fail(err)
			return
		}
		f.mu.Lock()
		for _, result := range results {
			f.records = append(f.records, fedRecord{id: ids[result.Record], partition: result.Record.Partition, offset: result.Record.Offset})
		}
		f.mu.Unlock()
		select {
		case <-f.halt:
			return
		case <-time.After(feedPace):
		}
	}
}

func (f *feed) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failure = err
}

func (f *feed) halted() {
	f.once.Do(func() { close(f.halt) })
	<-f.done
}

func (f *feed) stop(t *testing.T) {
	t.Helper()
	f.halted()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failure != nil {
		t.Fatalf("hand the writer its records: %v", f.failure)
	}
	t.Logf("handed %d records", len(f.records))
}

func (f *feed) handed() []fedRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.records)
}

func (f *feed) pastCommit(committed map[int32]int64) map[string]fedRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	past := map[string]fedRecord{}
	for _, one := range f.records {
		if one.offset >= committed[one.partition] {
			past[one.id] = one
		}
	}
	return past
}

func (p *writerPath) storedPastTheCommit(fed *feed) effectSeen {
	first := p.writer.holdings[0]
	query := fmt.Sprintf("SELECT %s FROM %s WHERE has(?, %s) LIMIT 1", first.column, first.table, first.column)
	return func(ctx context.Context, committed map[int32]int64) (string, bool) {
		past := fed.pastCommit(committed)
		if len(past) == 0 {
			return "", false
		}
		ids := slices.Collect(maps.Keys(past))
		var stored string
		if err := p.inspect.QueryRow(ctx, query, ids).Scan(&stored); err != nil {
			return "", false
		}
		if err := p.leftBehind(ctx, ids); err != nil {
			return "", false
		}
		entry := past[stored]
		return fmt.Sprintf("%s %s at partition %d offset %d was in %s past the commit at %d",
			first.column, stored, entry.partition, entry.offset, first.table, committed[entry.partition]), true
	}
}

func (p *writerPath) account(t *testing.T, fed *feed) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	handed := map[string]bool{}
	for _, one := range fed.handed() {
		handed[one.id] = true
	}
	for _, held := range p.writer.holdings {
		stored := p.stored(ctx, t, held)
		var missing, unknown []string
		for id := range handed {
			if !stored[id] {
				missing = append(missing, id)
			}
		}
		for id := range stored {
			if !handed[id] {
				unknown = append(unknown, id)
			}
		}
		if len(missing) > 0 {
			t.Errorf("%s holds nothing of %d of the %d records %s was handed, such as %v",
				held.table, len(missing), len(handed), p.writer.component, fewOf(missing))
		}
		if len(unknown) > 0 {
			t.Errorf("%s holds %d records %s was never handed, such as %v", held.table, len(unknown), p.writer.component, fewOf(unknown))
		}
		if rewritten := p.rewrittenOtherwise(ctx, t, held); len(rewritten) > 0 {
			t.Errorf("%s holds rows unlike the ones %s left for %d of the %d records it wrote again after a kill, such as %v",
				held.table, p.writer.component, len(rewritten), len(p.left[held.table]), fewOf(rewritten))
		}
	}
	p.quarantinedNothing(ctx, t)
}

func (p *writerPath) stored(ctx context.Context, t *testing.T, held holding) map[string]bool {
	t.Helper()
	rows, err := p.inspect.Query(ctx, fmt.Sprintf("SELECT DISTINCT %s FROM %s WHERE %s", held.column, held.table, p.writer.scope), p.prefix)
	if err != nil {
		t.Fatalf("read what %s holds: %v", held.table, err)
	}
	defer func() { _ = rows.Close() }()
	stored := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatalf("read what %s holds: %v", held.table, err)
		}
		stored[id] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read what %s holds: %v", held.table, err)
	}
	return stored
}

// What a killed writer stored past its commit is read again by the writer
// started after it and written again, so the rows it left are taken while it is
// frozen before the kill. A record written again otherwise leaves a row of a
// shape of its own, which the table's merge cannot hide unless it drops it.
func (p *writerPath) leftBehind(ctx context.Context, ids []string) error {
	for _, held := range p.writer.holdings {
		shapes, err := p.shapes(ctx, held, ids)
		if err != nil {
			return err
		}
		if p.left[held.table] == nil {
			p.left[held.table] = map[string][]uint64{}
		}
		maps.Copy(p.left[held.table], shapes)
	}
	return nil
}

func (p *writerPath) shapes(ctx context.Context, held holding, ids []string) (map[string][]uint64, error) {
	rows, err := p.inspect.Query(ctx, fmt.Sprintf("SELECT %s, cityHash64(*) FROM %s WHERE has(?, %s)", held.column, held.table, held.column), ids)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	shapes := map[string][]uint64{}
	for rows.Next() {
		var (
			id    string
			shape uint64
		)
		if err := rows.Scan(&id, &shape); err != nil {
			return nil, err
		}
		shapes[id] = append(shapes[id], shape)
	}
	return shapes, rows.Err()
}

func (p *writerPath) rewrittenOtherwise(ctx context.Context, t *testing.T, held holding) []string {
	t.Helper()
	left := p.left[held.table]
	if len(left) == 0 {
		return nil
	}
	now, err := p.shapes(ctx, held, slices.Collect(maps.Keys(left)))
	if err != nil {
		t.Fatalf("read again the rows of %s a killed writer left: %v", held.table, err)
	}
	t.Logf("%s: the rows of %d records a killed writer left past its commit read again", held.table, len(left))
	var rewritten []string
	for id, shapes := range now {
		for _, shape := range shapes {
			if !slices.Contains(left[id], shape) {
				rewritten = append(rewritten, id)
				break
			}
		}
	}
	return rewritten
}

func (p *writerPath) quarantinedNothing(ctx context.Context, t *testing.T) {
	t.Helper()
	ends, err := p.admin.ListEndOffsets(ctx, p.quarantine)
	if err != nil {
		t.Fatalf("list the end of %s: %v", p.quarantine, err)
	}
	var quarantined int64
	ends.Each(func(end kadm.ListedOffset) { quarantined += end.Offset })
	if quarantined > 0 {
		t.Errorf("%s quarantined %d of the records it was handed, which the store then does not hold", p.writer.component, quarantined)
	}
}

func fewOf(ids []string) []string {
	slices.Sort(ids)
	return ids[:min(len(ids), 3)]
}

func reception(at time.Time) *eventv1.Reception {
	return &eventv1.Reception{IngestTime: timestamppb.New(at), Gateway: "chaos-gateway"}
}

func statusRecord(prefix string, n int) handed {
	agent := fmt.Sprintf("%sa%d", prefix, n)
	at := time.Now().UTC()
	report := fixtures.Report{AgentID: agent, At: at}.Status()
	report.Origin.TenantId = tenant
	report.Reception = reception(at)
	return handed{id: agent, key: agent, value: report}
}

func assessmentRecord(prefix string, n int) handed {
	agent := fmt.Sprintf("%sa%d", prefix, n%16)
	id := fmt.Sprintf("%sm%d", prefix, n)
	at := time.Now().UTC()
	assessed := fixtures.Posture{AssessmentID: id, AgentID: agent, At: at}.Assessment()
	assessed.Origin.TenantId = tenant
	assessed.Reception = reception(at)
	return handed{id: id, key: agent, value: assessed}
}

func inventoryRecord(prefix string, n int) handed {
	agent := fmt.Sprintf("%sa%d", prefix, n)
	at := time.Now().UTC()
	scanned := fixtures.PackageScan{RecordID: fmt.Sprintf("%sr%d", prefix, n), AgentID: agent, Hostname: agent, At: at}.Record()
	scanned.Origin.TenantId = tenant
	scanned.Reception = reception(at)
	return handed{id: agent, key: agent, value: scanned}
}

func agentFindingRecord(prefix string, n int) handed {
	agent := fmt.Sprintf("%sa%d", prefix, n)
	at := time.Now().UTC()
	reported := at.Add(-5 * time.Minute)
	decided := &agentv1.Finding{
		SchemaVersion:  agentfinding.SchemaVersion,
		FindingId:      agentfinding.ID(tenant, agent, agentv1.Finding_KIND_SILENCE, "boot", "1"),
		TenantId:       tenant,
		AgentId:        agent,
		Kind:           agentv1.Finding_KIND_SILENCE,
		State:          agentv1.Finding_STATE_OPEN,
		OpenedAt:       timestamppb.New(at),
		LastObservedAt: timestamppb.New(at),
		Observations:   1,
		DecidedAt:      timestamppb.New(at.Add(3 * time.Second)),
		Reports: []*agentv1.Heard{{
			InstallationId: "installation-a",
			BootId:         "boot",
			Sequence:       1,
			ReportedAt:     timestamppb.New(reported),
			IngestTime:     timestamppb.New(reported.Add(20 * time.Millisecond)),
			Gateway:        "chaos-gateway",
			Interval:       durationpb.New(time.Minute),
		}},
	}
	return handed{id: agent, key: agent, value: decided}
}

func vulnerabilityFindingRecord(prefix string, n int) handed {
	agent := fmt.Sprintf("%sa%d", prefix, n)
	return handed{id: agent, key: agent, value: fixtures.Decision{TenantID: tenant, AgentID: agent}.Record()}
}

func advisoryRecord(prefix string, n int) handed {
	id := fmt.Sprintf("%sv%d", prefix, n)
	modified := time.Date(2026, time.December, 1, 9, 30, 0, 0, time.UTC)
	advised := &vulnerabilityv1.Advisory{
		SchemaVersion: 1,
		Source:        "osv",
		Id:            id,
		Modified:      timestamppb.New(modified),
		Upstream:      []string{"CVE-2026-0001"},
		Provenance: &vulnerabilityv1.Provenance{
			Feed:          "Debian",
			FeedVersion:   `"generation-1"`,
			Location:      "https://osv.example/Debian/" + id + ".json",
			FetchedAt:     timestamppb.New(modified.Add(time.Hour)),
			Digest:        strings.Repeat("ab", 32),
			Format:        "osv 1.9.0",
			Normalization: 1,
		},
		Affected: []*vulnerabilityv1.Affected{{
			Ecosystem: "Debian:12",
			Name:      "curl",
			Ranges: []*vulnerabilityv1.Range{{Type: vulnerabilityv1.Range_TYPE_ECOSYSTEM, Events: []*vulnerabilityv1.Event{
				{Boundary: &vulnerabilityv1.Event_Introduced{Introduced: "0"}},
				{Boundary: &vulnerabilityv1.Event_Fixed{Fixed: "8.5.0-2"}},
			}}},
		}},
	}
	return handed{id: id, key: "advisory/osv/" + id, value: &vulnerabilityv1.Record{Record: &vulnerabilityv1.Record_Advisory{Advisory: advised}}}
}

func auditRecord(prefix string, n int) handed {
	chain := prefix + "tenant"
	digest := sha256.Sum256(fmt.Appendf(nil, "%s%d", prefix, n))
	id := hex.EncodeToString(digest[:])
	recorded := &auditv1.Event{
		SchemaVersion: audit.SchemaVersion,
		EventId:       id,
		TenantId:      chain,
		OccurredAt:    timestamppb.Now(),
		Actor:         &auditv1.Event_Actor{Kind: auditv1.Event_Actor_KIND_OPERATOR, Subject: "chaos"},
		Action:        auditv1.Event_ACTION_RULESET_ACTIVATED,
		Target:        &auditv1.Event_Target{Resource: controlv1.Resource_RESOURCE_RULESETS, Id: "ruleset-" + id[:12]},
		Outcome:       auditv1.Event_OUTCOME_SUCCEEDED,
		Origin:        &auditv1.Event_Origin{Component: "control-api", RequestId: "request-" + id[:12]},
		Change:        &auditv1.Event_Change{After: "content-" + id[:12]},
	}
	return handed{id: id, key: chain, value: recorded}
}

// Every chain the suite writes is signed with one key, so the keeper of a later
// run on the same store verifies the chains an earlier run left there as well.
func auditWriterSettings(t *testing.T) map[string]string {
	t.Helper()
	seed := sha256.Sum256([]byte("seagull chaos audit signing key"))
	encoded, err := x509.MarshalPKCS8PrivateKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	signing := filepath.Join(t.TempDir(), "signing-key.pem")
	if err := os.WriteFile(signing, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded}), 0o600); err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"SEAGULL_AUDIT_WRITER_SIGNING_KEY":     signing,
		"SEAGULL_AUDIT_WRITER_VERIFY_INTERVAL": "1m",
	}
}

func auditChainHolds(t *testing.T, path *writerPath, fed *feed) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	handed := uint64(len(fed.handed()))

	var first, last, sequences, twice uint64
	if err := path.inspect.QueryRow(ctx, "SELECT min(sequence), max(sequence), uniqExact(sequence) FROM audit_entries WHERE startsWith(chain, ?)",
		path.prefix).Scan(&first, &last, &sequences); err != nil {
		t.Fatalf("read the chain: %v", err)
	}
	if first != 1 || last != handed || sequences != handed {
		t.Errorf("the chain holds %d sequences from %d to %d for the %d events it was handed, want one entry for each from 1",
			sequences, first, last, handed)
	}
	if err := path.inspect.QueryRow(ctx, "SELECT count() FROM (SELECT event_id FROM audit_entries WHERE startsWith(chain, ?) GROUP BY event_id HAVING uniqExact(sequence) > 1)",
		path.prefix).Scan(&twice); err != nil {
		t.Fatalf("read the chain: %v", err)
	}
	if twice > 0 {
		t.Errorf("%d events were chained at more than one sequence", twice)
	}

	if replayed := path.process.metric(t, "seagull_auditstore_events_total", map[string]string{"outcome": "replayed"}); replayed == 0 {
		t.Error("the audit writer started after its last kill read again what it had chained and not committed, and counted none of it replayed")
	}
	var chains uint64
	if err := path.inspect.QueryRow(ctx, "SELECT uniqExact(chain) FROM audit_entries").Scan(&chains); err != nil {
		t.Fatalf("count the chains: %v", err)
	}
	verdicts := path.process.metric(t, "seagull_auditstore_verifications_total", nil)
	passed := awaitCondition(ctx, time.Second, func() bool {
		now, err := path.process.read("seagull_auditstore_verifications_total", nil)
		return err == nil && now >= verdicts+float64(chains)
	})
	if !passed {
		t.Fatalf("the audit keeper gave no verdict on the %d chains the store holds within 3 minutes of the writer catching up", chains)
	}
	if intact := path.process.metric(t, "seagull_auditstore_verifications_total", map[string]string{"outcome": "intact"}); intact == 0 {
		t.Error("the audit keeper verified no chain intact")
	}
	if broken := path.process.metric(t, "seagull_auditstore_broken_chains", nil); broken > 0 {
		t.Errorf("the audit keeper found %v chains broken", broken)
	}
	for _, event := range []string{"audit_chain_broken", "audit_chain_unverified", "audit_chains_unread"} {
		if logged := path.process.book.events(event); len(logged) > 0 {
			t.Errorf("the audit keeper logged %s %d times, first %v", event, len(logged), logged[0])
		}
	}
}
