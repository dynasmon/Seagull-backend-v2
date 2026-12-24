//go:build images

package images_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"

	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/internal/hunt"
	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
	vulnerabilityv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/vulnerability/v1"
)

const fleetPrefix = "images"

// What a reader made is written before it commits, so once whoever writes to a
// log has read all of its own, that log is whole: the ones that feed the others
// are asked first.
func (p *platform) settled(ctx context.Context) error {
	client, err := p.backbone()
	if err != nil {
		return err
	}
	defer client.Close()
	admin := kadm.NewClient(client)
	readers := slices.DeleteFunc(p.topology.Grants(), func(grant broker.Grant) bool { return len(grant.Consumes) == 0 })
	slices.SortStableFunc(readers, func(a, b broker.Grant) int { return feeds(b, p.topology) - feeds(a, p.topology) })
	behind := map[string]int64{}
	var failure error
	if !harness.AwaitCondition(ctx, time.Second, func() bool {
		clear(behind)
		for _, reader := range readers {
			if failure = unread(ctx, admin, reader, behind); failure != nil {
				return false
			}
		}
		return len(behind) == 0
	}) {
		return errors.Join(fmt.Errorf("once nothing was sent any more these had records left to read: %v", behind), failure)
	}
	return nil
}

func feeds(grant broker.Grant, topology broker.Topology) int {
	fed := 0
	for _, written := range grant.Writes {
		for _, reader := range topology.Grants() {
			if slices.ContainsFunc(reader.Consumes, func(read broker.Topic) bool { return read.Name == written.Name }) {
				fed++
			}
		}
	}
	return fed
}

func unread(ctx context.Context, admin *kadm.Client, reader broker.Grant, behind map[string]int64) error {
	var topics []string
	for _, read := range reader.Consumes {
		topics = append(topics, read.Name)
	}
	ends, err := endsOf(ctx, admin, topics...)
	if err != nil {
		return err
	}
	committed, err := admin.FetchOffsets(ctx, reader.Component.Group())
	if err != nil {
		return err
	}
	ends.Each(func(end kadm.ListedOffset) {
		read, _ := committed.Lookup(end.Topic, end.Partition)
		if left := end.Offset - max(read.At, 0); left > 0 {
			behind[string(reader.Component)+" of "+end.Topic] += left
		}
	})
	return nil
}

// A listing holds what a partition could not answer beside what the others did,
// where counting the records of each would take it for an empty one.
func endsOf(ctx context.Context, admin *kadm.Client, topics ...string) (kadm.ListedOffsets, error) {
	listed, err := admin.ListEndOffsets(ctx, topics...)
	if err == nil {
		err = listed.Error()
	}
	return listed, err
}

// How two lists of what should be the same differ, each named a few at a time.
func differ(want, held []string) string {
	count := func(list []string) map[string]int {
		counted := map[string]int{}
		for _, one := range list {
			counted[one]++
		}
		return counted
	}
	wanted, stored := count(want), count(held)
	var missing, extra, repeated []string
	for one := range wanted {
		if stored[one] == 0 {
			missing = append(missing, one)
		}
	}
	for one, times := range stored {
		if wanted[one] == 0 {
			extra = append(extra, one)
		} else if times > 1 {
			repeated = append(repeated, one)
		}
	}
	var said []string
	for problem, found := range map[string][]string{"lost": missing, "that nobody sent": extra, "more than once": repeated} {
		if len(found) > 0 {
			slices.Sort(found)
			said = append(said, fmt.Sprintf("%d %s, such as %q", len(found), problem, found[:min(3, len(found))]))
		}
	}
	slices.Sort(said)
	return strings.Join(said, "; ")
}

func TestNothingAServiceTookIsLostWhenItIsStopped(t *testing.T) {
	release.stopped(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	if err := release.settled(ctx); err != nil {
		t.Fatal(err)
	}
	telemetry, err := release.telemetryStore()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = telemetry.Close() }()
	control, err := release.controlStore(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = control.Close(context.WithoutCancel(ctx)) }()

	held := func(t *testing.T, query string) []string {
		t.Helper()
		rows, err := telemetry.Query(ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		var read []string
		for rows.Next() {
			var one string
			if err := rows.Scan(&one); err != nil {
				t.Fatal(err)
			}
			read = append(read, one)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return read
	}
	recorded := func(t *testing.T, query string) []string {
		t.Helper()
		rows, err := control.Query(ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var read []string
		for rows.Next() {
			var one string
			if err := rows.Scan(&one); err != nil {
				t.Fatal(err)
			}
			read = append(read, one)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return read
	}
	of := func(table string) string {
		return " FROM " + table + " FINAL WHERE startsWith(agent_id, '" + fleetPrefix + "')"
	}

	sent := release.load
	trail := release.trail(ctx, t)
	for _, account := range []struct {
		what  string
		by    string
		taken func(*testing.T) []string
		kept  func(*testing.T) []string
	}{
		{"every event acknowledged is stored", "ingest-gateway, event-writer",
			func(*testing.T) []string { return sent.kept("events") },
			func(t *testing.T) []string { return held(t, "SELECT event_id"+of("security_events")) }},
		{"every password that failed from outside is detected", "analysis-engine, detection-writer",
			func(*testing.T) []string { return sent.kept("failures") },
			func(t *testing.T) []string {
				return held(t, "SELECT arrayJoin(source_event_ids)"+of("security_detections")+" AND rule_id = 'ssh.failed_password_from_outside'")
			}},
		{"every detection is folded into an alert", "alert-writer",
			func(t *testing.T) []string { return held(t, "SELECT detection_id"+of("security_detections")) },
			func(t *testing.T) []string { return recorded(t, "SELECT detection_id FROM alert_occurrences") }},
		{"every agent's last report is its status", "ingest-gateway, status-projector",
			func(*testing.T) []string { return sent.last("status") },
			func(t *testing.T) []string {
				return held(t, "SELECT concat(agent_id, ' ', toString(sequence))"+of("agent_status")+" AND agent_id IN ('"+strings.Join(sent.reporters(), "','")+"')")
			}},
		{"every agent's last scans are its inventory", "ingest-gateway, inventory-projector",
			func(*testing.T) []string { return slices.Concat(sent.last("package"), sent.last("operating_system")) },
			func(t *testing.T) []string {
				return held(t, "SELECT concat(agent_id, ' ', record_id)"+of("asset_inventory_scans"))
			}},
		{"every assessment acknowledged is held", "ingest-gateway, assessment-projector",
			func(*testing.T) []string { return sent.kept("assessments") },
			func(t *testing.T) []string { return held(t, "SELECT assessment_id"+of("agent_assessments")) }},
		{"every advisory the feed lists is held", "advisory-importer, advisory-writer",
			func(*testing.T) []string { return release.feed.advised() },
			func(t *testing.T) []string { return held(t, "SELECT advisory_id FROM vulnerability_advisories FINAL") }},
		{"every agent is assessed from its last scan with every advisory open", "vulnerability-matcher",
			func(*testing.T) []string {
				open := fmt.Sprintf(" %d false ", len(release.feed.advised()))
				return each(sent.last("scanned"), func(scanned string) string { return scanned + open })
			},
			func(t *testing.T) []string {
				return held(t, "SELECT concat(agent_id, ' ', toString(toUnixTimestamp64Milli(inventory_as_of)), ' ', toString(open), ' ', toString(stale), ' ', unassessable)"+
					of("vulnerability_assessments")+" AND scope = 'asset' ORDER BY inventory_as_of DESC, intelligence_as_of DESC, decided_at DESC LIMIT 1 BY agent_id")
			}},
		{"every finding decided is stored", "finding-writer",
			func(t *testing.T) []string { return release.decided(ctx, t) },
			func(t *testing.T) []string {
				return held(t, "SELECT concat(agent_id, ' ', item_id, ' ', vulnerability_id, ' ', toString(toUnixTimestamp64Milli(opened_at)), ' ', state)"+of("vulnerability_findings"))
			}},
		{"every copied installation and shared identity is found", "fleet-judge, agent-finding-writer",
			func(*testing.T) []string { return sent.last("agent findings") },
			func(t *testing.T) []string {
				return held(t, "SELECT concat(agent_id, ' ', arrayStringConcat(arraySort(groupArray(kind)), ' '))"+
					of("agent_findings")+" AND kind IN ('copied_installation', 'shared_identity') GROUP BY agent_id")
			}},
		{"every token minted is in the store and in the trail", "control-api, audit-writer",
			func(t *testing.T) []string { return recorded(t, "SELECT token_id FROM enrollment_tokens") },
			func(*testing.T) []string { return trail["minted"] }},
		{"every agent enrolled is in the trail", "control-api, audit-writer",
			func(t *testing.T) []string { return recorded(t, "SELECT agent_id FROM agent_enrollments") },
			func(*testing.T) []string { return trail["enrolled"] }},
		{"every token an operator was given is one of them", "control-api",
			func(*testing.T) []string { return sent.kept("tokens") },
			func(*testing.T) []string { return among(sent.kept("tokens"), trail["minted"]) }},
		{"every question answered is in the trail", "query-api, audit-writer",
			func(*testing.T) []string { return sent.kept("questions") },
			func(*testing.T) []string { return among(sent.kept("questions"), trail["asked"]) }},
	} {
		t.Run(account.what, func(t *testing.T) {
			taken, kept := account.taken(t), account.kept(t)
			if len(taken) == 0 {
				t.Fatal("nothing was taken, so nothing was proven")
			}
			if problem := differ(taken, kept); problem != "" {
				t.Errorf("of %d taken and %d kept, %s: that is for %s to answer", len(taken), len(kept), problem, account.by)
			}
			t.Logf("%d taken and kept", len(taken))
		})
	}

	t.Run("no record was refused", func(t *testing.T) {
		client, err := release.backbone()
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		for _, topic := range release.topology.Topics() {
			if !strings.HasSuffix(topic.Name, ".quarantine") {
				continue
			}
			ends, err := endsOf(ctx, kadm.NewClient(client), topic.Name)
			if err != nil {
				t.Fatal(err)
			}
			ends.Each(func(end kadm.ListedOffset) {
				if end.Offset > 0 {
					t.Errorf("%s holds %d records in partition %d", end.Topic, end.Offset, end.Partition)
				}
			})
		}
	})
}

func among(wanted, held []string) []string {
	return slices.DeleteFunc(slices.Clone(held), func(one string) bool { _, found := slices.BinarySearch(wanted, one); return !found })
}

func each(list []string, made func(string) string) []string {
	written := make([]string, 0, len(list))
	for _, one := range list {
		written = append(written, made(one))
	}
	return written
}

func (l *load) last(kind string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var written []string
	for _, agent := range slices.Sorted(maps.Keys(l.newest[kind])) {
		written = append(written, agent+" "+l.newest[kind][agent])
	}
	return written
}

func (l *load) reporters() []string {
	var named []string
	for _, m := range l.fleet[:reporting] {
		named = append(named, m.id)
	}
	return named
}

func (p *platform) decided(ctx context.Context, t *testing.T) []string {
	t.Helper()
	topic := p.topology.Findings.Name
	client, err := p.backbone(kgo.ConsumeTopics(topic), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ends, err := endsOf(ctx, kadm.NewClient(client), topic)
	if err != nil {
		t.Fatal(err)
	}
	left := map[int32]int64{}
	ends.Each(func(end kadm.ListedOffset) {
		if end.Offset > 0 {
			left[end.Partition] = end.Offset
		}
	})
	made := map[string]bool{}
	for len(left) > 0 {
		fetched := client.PollFetches(ctx)
		if err := fetched.Err(); err != nil {
			t.Fatalf("read %s: %v", topic, err)
		}
		fetched.EachRecord(func(record *kgo.Record) {
			if record.Offset+1 >= left[record.Partition] {
				delete(left, record.Partition)
			}
			var written vulnerabilityv1.FindingRecord
			if err := proto.Unmarshal(record.Value, &written); err != nil {
				t.Fatalf("%s holds what is no finding: %v", topic, err)
			}
			if one := written.GetFinding(); one != nil {
				state := strings.ToLower(strings.TrimPrefix(one.GetState().String(), "FINDING_STATE_"))
				made[fmt.Sprintf("%s %s %s %d %s", one.GetAgentId(), one.GetItemId(), one.GetVulnerabilityId(), one.GetOpenedAt().AsTime().UnixMilli(), state)] = true
			}
		})
	}
	return slices.Sorted(maps.Keys(made))
}

// The trail as an auditor reads it, its chains verified against the key of the
// platform: what each entry was about, by what was done.
func (p *platform) trail(ctx context.Context, t *testing.T) map[string][]string {
	t.Helper()
	telemetry, err := p.telemetryStore()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = telemetry.Close() }()
	rows, err := telemetry.Query(ctx, "SELECT DISTINCT chain, sequence, event FROM audit_entries ORDER BY chain, sequence")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	about, newest := map[string][]string{}, map[string]uint64{}
	for rows.Next() {
		var chain, written string
		var sequence uint64
		if err := rows.Scan(&chain, &sequence, &written); err != nil {
			t.Fatal(err)
		}
		var event auditv1.Event
		if err := proto.Unmarshal([]byte(written), &event); err != nil {
			t.Fatal(err)
		}
		newest[chain] = sequence
		if event.GetOutcome() != auditv1.Event_OUTCOME_SUCCEEDED {
			continue
		}
		switch event.GetAction() {
		case auditv1.Event_ACTION_ENROLLMENT_TOKEN_MINTED:
			about["minted"] = append(about["minted"], event.GetTarget().GetId())
		case auditv1.Event_ACTION_AGENT_ENROLLED:
			about["enrolled"] = append(about["enrolled"], event.GetTarget().GetId())
		case auditv1.Event_ACTION_QUESTION_ASKED:
			about["asked"] = append(about["asked"], event.GetQuestion().GetRange().GetStart().AsTime().Format(time.RFC3339Nano))
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	auditor, err := p.caller(p.material.operators, administrator)
	if err != nil {
		t.Fatal(err)
	}
	for chain, entries := range newest {
		var verified auditv1.Verification
		for asked := (&auditv1.VerificationQuery{Chain: chain}); ; asked.Cursor = verified.GetNextCursor() {
			verified.Reset()
			if err := exchange(ctx, auditor, queryPlane+hunt.AuditVerificationPath, "", asked, http.StatusOK, &verified); err != nil {
				t.Fatalf("verify the chain %q: %v", chain, err)
			}
			if verified.GetVerdict() != auditv1.Verification_VERDICT_INTACT || verified.GetNextCursor() == "" {
				break
			}
		}
		if verified.GetVerdict() != auditv1.Verification_VERDICT_INTACT || verified.GetSealedThrough() < entries {
			t.Errorf("the chain %q of %d entries is %s and sealed through %d", chain, entries, verified.GetVerdict(), verified.GetSealedThrough())
		}
	}
	return about
}
