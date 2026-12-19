//go:build soak

package soak_test

import (
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/internal/vulnerability"
	"github.com/dynasmon/Seagull-backend-v2/tests/fixtures"
	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
	vulnerabilityv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/vulnerability/v1"
)

// The engine's state is sized as docs/configuration.md sizes it for a single
// tenant: a rule of the reference fleet held at most 6,401 groups inside its
// window, through a burst, so a rule may hold 16,384, the two stateful rules
// shipped twice that, and the tenant the whole store. A key is taken back only
// when the room is needed, so the store fills within half an hour and holds.
const (
	advisedSources     = 50
	fixedVersion       = "2:0"
	stateKeysPerRule   = 16384
	stateKeysPerTenant = 2 * stateKeysPerRule
)

// Every process of the data plane, each started with the settings compose.yaml
// gives it, on the soak's own broker and stores. The control and read planes
// are not run, nor the advisory importer, which reads the internet: the suite
// publishes the advisories it would.
type platform struct {
	address   string
	gateway   *harness.Process
	processes []*harness.Process
	consumed  map[string][]broker.Topic
	admin     *kadm.Client
	readers   map[string]*harness.Process
	stopped   map[*harness.Process]int
}

func launchPlatform(t *testing.T, s *soak) *platform {
	t.Helper()
	deployed := func(name ...string) string {
		path, err := filepath.Abs(filepath.Join(append([]string{"..", "..", "deploy"}, name...)...))
		if err != nil {
			t.Fatal(err)
		}
		return path
	}
	address := harness.FreeAddress(t)
	stores := map[broker.Component]string{
		broker.EventWriter:          "SEAGULL_EVENT_STORE",
		broker.DetectionWriter:      "SEAGULL_DETECTION_STORE",
		broker.InventoryProjector:   "SEAGULL_INVENTORY_STORE",
		broker.VulnerabilityMatcher: "SEAGULL_VULNERABILITY_MATCHER_STORE",
		broker.FindingWriter:        "SEAGULL_FINDING_STORE",
		broker.AdvisoryWriter:       "SEAGULL_ADVISORY_STORE",
		broker.StatusProjector:      "SEAGULL_STATUS_STORE",
		broker.AgentFindingWriter:   "SEAGULL_AGENT_FINDING_STORE",
		broker.AssessmentProjector:  "SEAGULL_ASSESSMENT_STORE",
	}
	own := map[broker.Component]map[string]string{
		broker.IngestGateway: {
			"SEAGULL_GATEWAY_ADDRESS":  address,
			"SEAGULL_GATEWAY_TLS_CERT": filepath.Join(s.Material, "gateway.pem"),
			"SEAGULL_GATEWAY_TLS_KEY":  filepath.Join(s.Material, "gateway-key.pem"),
			"SEAGULL_GATEWAY_AGENT_CA": filepath.Join(s.Material, "agent-ca.pem"),
		},
		broker.AnalysisEngine: {
			"SEAGULL_DETECTION_RULES":                 deployed("rules"),
			"SEAGULL_DETECTION_STATE_WINDOW":          "1h",
			"SEAGULL_DETECTION_STATE_SOLE_READER":     "true",
			"SEAGULL_DETECTION_STATE_KEYS":            strconv.Itoa(stateKeysPerTenant),
			"SEAGULL_DETECTION_STATE_KEYS_PER_TENANT": strconv.Itoa(stateKeysPerTenant),
			"SEAGULL_DETECTION_STATE_KEYS_PER_RULE":   strconv.Itoa(stateKeysPerRule),
		},
		broker.AlertWriter: {
			"SEAGULL_ALERT_SEVERITY_FLOOR": "medium",
			"SEAGULL_ALERTING_DOCUMENT":    deployed("alerting.yml"),
		},
		broker.FleetJudge: {},
	}
	maps.Copy(own[broker.AlertWriter], s.AlertStore())
	for component, prefix := range stores {
		own[component] = s.StoreFor(prefix, string(component))
	}

	p := &platform{
		address:  "https://" + address,
		consumed: map[string][]broker.Topic{},
		admin:    kadm.NewClient(s.Client(t)),
		readers:  map[string]*harness.Process{},
		stopped:  map[*harness.Process]int{},
	}
	for _, grant := range s.Topics.Grants() {
		settings, runs := own[grant.Component]
		if !runs {
			continue
		}
		started := s.Launch(t, string(grant.Component), s.WithBackbone(settings))
		p.processes = append(p.processes, started)
		if grant.Component == broker.IngestGateway {
			p.gateway = started
		}
		if len(grant.Consumes) > 0 {
			p.consumed[grant.Component.Group()] = grant.Consumes
			p.readers[grant.Component.Group()] = started
		}
	}
	if len(p.processes) != len(own) {
		t.Fatalf("the soak runs %d components and the backbone grants %d of them", len(own), len(p.processes))
	}
	for _, started := range p.processes {
		started.AwaitReady(t, readyBound)
	}
	return p
}

// Advisories as the importer publishes them from Debian's feed, each naming a
// source package every agent of the fleet holds and fixed past the version it
// holds, so each agent's first inventory is decided vulnerable to every one.
func (p *platform) advise(t *testing.T, s *soak, held []fixtures.Installed) {
	t.Helper()
	publisher, err := broker.NewAdvisories(s.Publishing(t, s.Topics.Advisories))
	if err != nil {
		t.Fatalf("build an advisory publisher: %v", err)
	}
	defer publisher.Close()
	now := time.Now().UTC().Truncate(time.Millisecond)
	records := make([]*vulnerabilityv1.Record, 0, advisedSources+1)
	for n := range advisedSources {
		id := fmt.Sprintf("DEBIAN-SOAK-%04d", n)
		records = append(records, &vulnerabilityv1.Record{Record: &vulnerabilityv1.Record_Advisory{Advisory: &vulnerabilityv1.Advisory{
			SchemaVersion: vulnerability.SchemaVersion,
			Source:        "osv",
			Id:            id,
			Modified:      timestamppb.New(now.Add(-time.Hour)),
			Upstream:      []string{fmt.Sprintf("CVE-2026-%05d", 90000+n)},
			Provenance: &vulnerabilityv1.Provenance{
				Feed:          "Debian",
				FeedVersion:   `"soak-1"`,
				Location:      "https://osv.example/Debian/" + id + ".json",
				FetchedAt:     timestamppb.New(now),
				Digest:        strings.Repeat("ab", 32),
				Format:        "osv 1.9.0",
				Normalization: 1,
			},
			Affected: []*vulnerabilityv1.Affected{{
				Ecosystem: "Debian:12",
				Name:      strings.Fields(held[n*len(held)/advisedSources].Source)[0],
				Ranges: []*vulnerabilityv1.Range{{Type: vulnerabilityv1.Range_TYPE_ECOSYSTEM, Events: []*vulnerabilityv1.Event{
					{Boundary: &vulnerabilityv1.Event_Introduced{Introduced: "0"}},
					{Boundary: &vulnerabilityv1.Event_Fixed{Fixed: fixedVersion}},
				}}},
			}},
		}}})
	}
	records = append(records, &vulnerabilityv1.Record{Record: &vulnerabilityv1.Record_Sync{Sync: &vulnerabilityv1.FeedSync{
		Source: "osv", Feed: "Debian", CheckedAt: timestamppb.New(now), Outcome: vulnerabilityv1.FeedSync_OUTCOME_COMPLETE, SyncedAt: timestamppb.New(now),
	}}})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := publisher.Publish(ctx, records); err != nil {
		t.Fatalf("publish the advisories and the sync of their feed: %v", err)
	}
	if behind := p.drained(readyBound, broker.AdvisoryWriter.Group(), broker.VulnerabilityMatcher.Group()); behind != "" {
		t.Fatalf("the advisories were not taken within %s: %s", readyBound, behind)
	}
}

// Drained is what the backbone says of every group of the platform, or of the
// ones named: each has committed the end of every partition of every topic it
// consumes. It answers what is still behind, or nothing once nothing is.
func (p *platform) drained(within time.Duration, groups ...string) string {
	if len(groups) == 0 {
		groups = slices.Sorted(maps.Keys(p.consumed))
	}
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	behind := ""
	harness.AwaitCondition(ctx, time.Second, func() bool {
		behind = p.behind(ctx, groups)
		return behind == ""
	})
	return behind
}

func (p *platform) behind(ctx context.Context, groups []string) string {
	asked, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	lags, err := p.admin.Lag(asked, groups...)
	if err != nil {
		return err.Error()
	}
	var gaps []string
	for _, group := range groups {
		described := lags[group]
		if failed := described.Error(); failed != nil {
			gaps = append(gaps, fmt.Sprintf("%s: %v", group, failed))
			continue
		}
		for _, topic := range p.consumed[group] {
			held := described.Lag[topic.Name]
			if len(held) < int(topic.Partitions) {
				gaps = append(gaps, fmt.Sprintf("%s holds %d of the %d partitions of %s", group, len(held), topic.Partitions, topic.Name))
			}
			for _, partition := range held {
				if partition.Err != nil || partition.Lag != 0 {
					gaps = append(gaps, fmt.Sprintf("%s is %d behind on %s/%d %v", group, partition.Lag, topic.Name, partition.Partition, partition.Err))
				}
			}
		}
	}
	slices.Sort(gaps)
	return strings.Join(gaps, "; ")
}
