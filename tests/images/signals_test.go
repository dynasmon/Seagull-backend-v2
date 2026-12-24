//go:build images

package images_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"

	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
	"github.com/dynasmon/Seagull-backend-v2/tests/signals"
)

// Every scrape adds to what a process was seen to export, since a labelled
// series is born with the first thing it counts.
func (p *platform) scrape(ctx context.Context, service string) (map[string]*dto.MetricFamily, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(service, operationsPort)+"/metrics", nil)
	if err != nil {
		return nil, err
	}
	answer, err := p.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = answer.Body.Close() }()
	parser := expfmt.NewTextParser(model.LegacyValidation)
	families, err := parser.TextToMetricFamilies(answer.Body)
	if err != nil {
		return nil, fmt.Errorf("read what %s exports: %w", service, err)
	}
	p.scraping.Lock()
	defer p.scraping.Unlock()
	if p.exported[service] == nil {
		p.exported[service] = map[string]bool{}
	}
	if len(families["seagull_build_info"].GetMetric()) != 1 {
		return nil, fmt.Errorf("%s does not export which build it is", service)
	}
	for name, family := range families {
		for _, series := range family.GetMetric() {
			seen := signals.Signal{Name: name, Kind: strings.ToLower(family.GetType().String())}
			for _, label := range series.GetLabel() {
				seen.Labels = append(seen.Labels, label.GetName())
			}
			p.exported[service][spelled(seen)] = true
		}
	}
	return families, nil
}

func spelled(signal signals.Signal) string {
	signal.Labels = slices.Sorted(slices.Values(signal.Labels))
	return signal.String()
}

func total(family *dto.MetricFamily) float64 {
	sum := 0.0
	for _, series := range family.GetMetric() {
		sum += series.GetCounter().GetValue() + series.GetGauge().GetValue() + float64(series.GetHistogram().GetSampleCount())
	}
	return sum
}

// A reader counts a record when it fetches it and times it once it committed
// what it did with it, so the difference is what it has in its hands.
func (p *platform) inHand(ctx context.Context, service string) (float64, error) {
	families, err := p.scrape(ctx, service)
	if err != nil {
		return 0, err
	}
	switch service {
	case "ingest-gateway":
		return total(families["seagull_ingest_inflight_requests"]), nil
	case "fleet-judge":
		return p.load.undecided()
	case "advisory-importer":
		return total(families["seagull_advisoryfeed_owed_advisories"]), nil
	}
	return total(families["seagull_backbone_records_fetched_total"]) - total(families["seagull_backbone_record_delay_seconds"]), nil
}

func (p *platform) flowing(ctx context.Context) error {
	waiting := map[string]string{
		"ingest-gateway": "seagull_ingest_batches_total", "control-api": "seagull_control_enrollment_tokens_total", "query-api": "seagull_hunt_queries_total",
		"fleet-judge": "seagull_fleetjudge_decisions_total", "advisory-importer": "seagull_advisoryfeed_advisories_total",
	}
	for service := range p.contract.Services {
		if waiting[service] == "" {
			waiting[service] = "seagull_backbone_record_delay_seconds"
		}
	}
	if !harness.AwaitCondition(ctx, 500*time.Millisecond, func() bool {
		maps.DeleteFunc(waiting, func(service, done string) bool {
			families, err := p.scrape(ctx, service)
			return err == nil && total(families[done]) > 0
		})
		return len(waiting) == 0 || p.load.failure() != nil
	}) {
		return errors.Join(p.load.failure(), fmt.Errorf("under load these never counted anything done: %v", waiting))
	}
	return p.load.failure()
}

type line struct {
	event string
	level string
	held  map[string]any
}

// All a process writes that is no log line is why it ended, so such a line is
// kept in its own words and at no level.
func (p *platform) logged(service string) ([]line, error) {
	written, err := p.compose("logs", "--no-color", "--no-log-prefix", service)
	if err != nil {
		return nil, err
	}
	var lines []line
	for _, text := range strings.Split(strings.TrimSpace(string(written)), "\n") {
		one := line{held: map[string]any{}}
		if err := json.Unmarshal([]byte(text), &one.held); err != nil {
			one.held = map[string]any{"msg": text}
		}
		one.event, _ = one.held["msg"].(string)
		one.level, _ = one.held["level"].(string)
		lines = append(lines, one)
	}
	return lines, nil
}

func lastWords(lines []line) string {
	var said []string
	for _, one := range lines {
		if one.level == "" {
			said = append(said, one.event)
		}
	}
	return strings.Join(said, "; ")
}

// A labelled series is born with the first thing it counts, and these count
// what this load does not do every time: what fails or is refused, what an
// operator asks for, and what one alone of the readers that carry it does.
var unmoved = strings.Fields(`
	seagull_advisorystore_refusals_total seagull_agentfindingstore_refusals_total seagull_analysis_refusals_total
	seagull_assessmentstore_refusals_total seagull_auditstore_refusals_total seagull_detectionstore_refusals_total
	seagull_eventstore_refusals_total seagull_findingstore_refusals_total seagull_hunt_refusals_total
	seagull_inventorystore_refusals_total seagull_statusstore_refusals_total
	seagull_ingest_rejections_total seagull_ingest_assessment_rejections_total seagull_ingest_inventory_rejections_total
	seagull_ingest_status_rejections_total
	seagull_alertstore_incidents_total seagull_alertstore_skipped_total seagull_alertstore_suppressed_total
	seagull_alertstore_unspoken_key_parts_total seagull_analysis_normalized_total seagull_analysis_unrouted_total
	seagull_backbone_consumer_lag_refresh_errors_total seagull_backbone_fetch_errors_total
	seagull_backbone_records_quarantined_total seagull_backbone_state_rebuild_incomplete_total seagull_http_handler_panics_total

	seagull_control_agent_certificates_issued_total seagull_control_agent_certificates_renewed_total
	seagull_control_agent_findings_published_total seagull_control_agent_packages_served_total
	seagull_control_agent_policies_published_total seagull_control_agent_policies_served_total
	seagull_control_agent_rollout_gates_total seagull_control_agent_rollout_readings_total
	seagull_control_agent_updates_offered_total seagull_control_agent_updates_published_total
	seagull_control_agents_moved_total seagull_control_alerts_moved_total seagull_control_incidents_moved_total
	seagull_control_policy_reloads_total seagull_control_rulesets_activated_total seagull_control_rulesets_published_total
	seagull_control_sessions_ended_total seagull_control_vulnerability_dispositions_total seagull_ruleset_reloads_total

	seagull_backbone_state_rebuild_partitions_total seagull_backbone_state_rebuild_records_total
`)

func TestEveryServiceExportsWhatItsContractDeclares(t *testing.T) {
	services := release.served(t)
	release.stopped(t)
	named := map[string]bool{}
	for _, service := range services {
		t.Run(service, func(t *testing.T) {
			families, err := release.scrape(t.Context(), service)
			if err != nil {
				t.Fatal(err)
			}
			declares := release.images.images[slices.IndexFunc(release.images.images, func(listed image) bool { return listed.Component == service })].declares.Labels
			for _, built := range families["seagull_build_info"].GetMetric()[0].GetLabel() {
				if labelled, says := declares["org.opencontainers.image."+built.GetName()]; says && labelled != built.GetValue() {
					t.Errorf("it says its %s is %q, and its image is labelled %q", built.GetName(), built.GetValue(), labelled)
				}
			}
			declared := map[string]bool{}
			var collectors []string
			for _, signal := range release.contract.DeclaredFor(t, service) {
				if collector, whole := strings.CutSuffix(signal.Name, "*"); whole {
					collectors = append(collectors, collector)
					continue
				}
				named[signal.Name] = true
				declared[spelled(signal)] = len(signal.Labels) > 0 && slices.Contains(unmoved, signal.Name)
			}
			for seen := range release.exported[service] {
				if _, says := declared[seen]; !says && !slices.ContainsFunc(collectors, func(prefix string) bool { return strings.HasPrefix(seen, prefix) }) {
					t.Errorf("it exports %s, which its contract does not declare", seen)
				}
			}
			for signal, mayWait := range declared {
				if !release.exported[service][signal] && !mayWait {
					t.Errorf("under load it never exported %s", signal)
				}
			}
		})
	}
	for _, name := range unmoved {
		if !named[name] {
			t.Errorf("%s is listed as one the load may not move, and no service declares it", name)
		}
	}
}
