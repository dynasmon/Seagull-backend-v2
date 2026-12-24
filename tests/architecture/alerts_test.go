package architecture_test

import (
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/dynasmon/Seagull-backend-v2/tests/signals"
)

var (
	promqlString   = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	promqlSelector = regexp.MustCompile(`([A-Za-z_:][A-Za-z0-9_:]*)\s*\{([^}]*)\}`)
	promqlMatcher  = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*(=~|!~|!=|=)\s*"((?:[^"\\]|\\.)*)"`)
	promqlGrouping = regexp.MustCompile(`\b(?:by|without|on|ignoring|group_left|group_right)\s*\([^)]*\)`)
	promqlBlock    = regexp.MustCompile(`\{[^}]*\}|\[[^\]]*\]`)
	promqlName     = regexp.MustCompile(`\b([A-Za-z_:][A-Za-z0-9_:]*)(\s*\()?`)
	promqlKeywords = []string{"and", "or", "unless", "atan2", "bool", "offset", "by", "without", "on", "ignoring", "group_left", "group_right"}
	defaultTopic   = regexp.MustCompile(`"SEAGULL_BACKBONE_[A-Z_]+_TOPIC",\s*"([^"]+)"`)
	namedAlert     = regexp.MustCompile("`(Seagull[A-Z][A-Za-z]+)`")
	recordedRate   = regexp.MustCompile(`_rate([0-9]+[smhdwy])$`)
	promqlRange    = regexp.MustCompile(`\[([^\]:]+)(?::[^\]]*)?\]`)
	alertSeverity  = []string{"warning", "critical"}

	prometheusSeries = map[string]signals.Signal{
		"up":     {Name: "up", Kind: "scraped"},
		"ALERTS": {Name: "ALERTS", Kind: "scraped", Labels: []string{"alertname", "alertstate", "severity"}},
	}
)

const prometheusConfig = "prometheus.yml"

type alertRules struct {
	Groups []struct {
		Rules []struct {
			Record string            `yaml:"record"`
			Alert  string            `yaml:"alert"`
			Expr   string            `yaml:"expr"`
			Labels map[string]string `yaml:"labels"`
		} `yaml:"rules"`
	} `yaml:"groups"`
}

type alertTests struct {
	RuleFiles []string `yaml:"rule_files"`
	Tests     []struct {
		AlertRuleTest []struct {
			Alertname string `yaml:"alertname"`
			ExpAlerts []struct {
				ExpLabels map[string]string `yaml:"exp_labels"`
			} `yaml:"exp_alerts"`
		} `yaml:"alert_rule_test"`
	} `yaml:"tests"`
}

func readAlertRules(t *testing.T) (map[string]alertRules, map[string]alertTests) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(moduleRoot(t), "deploy", "prometheus"))
	if err != nil {
		t.Fatal(err)
	}
	rules, tests := map[string]alertRules{}, map[string]alertTests{}
	for _, entry := range entries {
		name := entry.Name()
		switch {
		case name == prometheusConfig:
		case strings.HasSuffix(name, ".test.yml"):
			var parsed alertTests
			if err := yaml.Unmarshal(read(t, "deploy", "prometheus", name), &parsed); err != nil {
				t.Fatalf("deploy/prometheus/%s: %v", name, err)
			}
			tests[name] = parsed
		case strings.HasSuffix(name, ".yml"):
			var parsed alertRules
			if err := yaml.Unmarshal(read(t, "deploy", "prometheus", name), &parsed); err != nil {
				t.Fatalf("deploy/prometheus/%s: %v", name, err)
			}
			rules[name] = parsed
		}
	}
	if len(rules) == 0 {
		t.Fatal("deploy/prometheus holds no rules, so nothing was checked")
	}
	return rules, tests
}

type seriesSelector struct {
	name     string
	matchers [][]string
}

func seriesRead(expression string) []seriesSelector {
	var selected []seriesSelector
	for _, found := range promqlSelector.FindAllStringSubmatch(expression, -1) {
		selector := seriesSelector{name: found[1]}
		for _, matcher := range promqlMatcher.FindAllStringSubmatch(found[2], -1) {
			selector.matchers = append(selector.matchers, matcher[1:])
		}
		selected = append(selected, selector)
	}
	bare := promqlString.ReplaceAllString(expression, `""`)
	bare = promqlGrouping.ReplaceAllString(bare, " ")
	bare = promqlBlock.ReplaceAllString(bare, " ")
	for _, found := range promqlName.FindAllStringSubmatch(bare, -1) {
		if found[2] != "" || slices.Contains(promqlKeywords, found[1]) {
			continue
		}
		selected = append(selected, seriesSelector{name: found[1]})
	}
	return selected
}

// Prometheus 3 stores a bucket bound as OpenMetrics writes a float, whatever the
// exposition said, so a selector written le="1" matches no series at all.
func storedBound(bound float64) string {
	if math.IsInf(bound, 1) {
		return "+Inf"
	}
	written := strconv.FormatFloat(bound, 'g', -1, 64)
	if strings.ContainsAny(written, "e.") {
		return written
	}
	return written + ".0"
}

func (s *instrumentedSource) bucketsByName(t *testing.T) map[string][]float64 {
	t.Helper()
	bounds := map[string][]float64{}
	for _, entry := range s.functions {
		for _, declared := range entry.declares {
			if declared.Kind != "histogram" {
				continue
			}
			if earlier, twice := bounds[declared.Name]; twice && !slices.Equal(earlier, declared.buckets) {
				t.Errorf("%s declares %s with the buckets %v, and another function with %v", entry.where, declared.Name, declared.buckets, earlier)
			}
			bounds[declared.Name] = declared.buckets
		}
	}
	return bounds
}

func defaultTopics(t *testing.T) []string {
	t.Helper()
	var topics []string
	for _, found := range defaultTopic.FindAllSubmatch(read(t, "internal", "broker", "topics.go"), -1) {
		topics = append(topics, string(found[1]))
	}
	if len(topics) == 0 {
		t.Fatal("internal/broker/topics.go names no topic, so no selector was checked")
	}
	return topics
}

func everySignal(document signals.Document) map[string]signals.Signal {
	everything := map[string]signals.Signal{}
	for _, set := range document.Sets {
		for _, declared := range set {
			everything[declared.Name] = declared
		}
	}
	for _, service := range document.Services {
		for _, declared := range service.Signals {
			everything[declared.Name] = declared
		}
	}
	return everything
}

func resolveSignal(everything map[string]signals.Signal, name string) (signals.Signal, string, bool) {
	if series, ok := prometheusSeries[name]; ok {
		return series, "", true
	}
	for _, collector := range []string{"go_", "process_"} {
		if declared, ok := everything[collector+"*"]; ok && strings.HasPrefix(name, collector) {
			return declared, "", true
		}
	}
	if declared, ok := everything[name]; ok {
		return declared, "", true
	}
	for _, suffix := range []string{"_bucket", "_count", "_sum"} {
		base, cut := strings.CutSuffix(name, suffix)
		declared, ok := everything[base]
		if cut && ok && (declared.Kind == "histogram" || (declared.Kind == "summary" && suffix != "_bucket")) {
			return declared, suffix, true
		}
	}
	return signals.Signal{}, "", false
}

type queryContract struct {
	document   signals.Document
	everything map[string]signals.Signal
	buckets    map[string][]float64
	topics     []string
	recorded   map[string]bool
}

func readQueryContract(t *testing.T) queryContract {
	t.Helper()
	document := signals.Read(t)
	contract := queryContract{
		document:   document,
		everything: everySignal(document),
		buckets:    readInstrumentedSource(t).bucketsByName(t),
		topics:     defaultTopics(t),
		recorded:   map[string]bool{},
	}
	rules, _ := readAlertRules(t)
	for _, file := range rules {
		for _, group := range file.Groups {
			for _, rule := range group.Rules {
				if rule.Record != "" {
					contract.recorded[rule.Record] = true
				}
			}
		}
	}
	return contract
}

func (c queryContract) check(t *testing.T, where, expression string) {
	t.Helper()
	for _, selector := range seriesRead(expression) {
		if strings.Contains(selector.name, ":") {
			if !c.recorded[selector.name] {
				t.Errorf("%s reads %s, which no rule records", where, selector.name)
			}
			continue
		}
		declared, suffix, known := resolveSignal(c.everything, selector.name)
		if !known {
			t.Errorf("%s reads %s, which docs/%s declares for no process", where, selector.name, signalContract)
			continue
		}
		for _, matcher := range selector.matchers {
			label, operator, value := matcher[0], matcher[1], matcher[2]
			switch {
			case label == "job" && operator == "=":
				_, isService := c.document.Services[value]
				exported := declared.Kind == "scraped" || slices.ContainsFunc(c.document.DeclaredFor(t, value), func(carried signals.Signal) bool { return carried.Name == declared.Name })
				if !isService || !exported {
					t.Errorf("%s reads %s of the job %q, and docs/%s declares no service by that name exporting it", where, selector.name, value, signalContract)
				}
			case label == "job" || label == "instance":
			case label == "le" && suffix == "_bucket":
				bound, err := strconv.ParseFloat(value, 64)
				switch {
				case operator != "=" || err != nil:
					t.Errorf("%s selects %s by le%s%q, and a threshold is one bucket bound", where, selector.name, operator, value)
				case !math.IsInf(bound, 1) && !slices.Contains(c.buckets[declared.Name], bound):
					t.Errorf("%s selects %s at le=%q, and %s has no bucket there (it has %v)", where, selector.name, value, declared.Name, c.buckets[declared.Name])
				case value != storedBound(bound):
					t.Errorf("%s selects %s at le=%q, and Prometheus stores that bound as le=%q", where, selector.name, value, storedBound(bound))
				}
			case !slices.Contains(declared.Labels, label):
				t.Errorf("%s selects %s by %s, a label it does not carry", where, selector.name, label)
			case label == "topic" && operator == "=" && !slices.Contains(c.topics, value):
				t.Errorf("%s selects %s on the topic %q, which the backbone topology does not name by default", where, selector.name, value)
			}
		}
	}
}

func TestEveryAlertRuleReadsWhatTheSignalContractDeclares(t *testing.T) {
	contract := readQueryContract(t)
	rules, _ := readAlertRules(t)
	for file, parsed := range rules {
		for _, group := range parsed.Groups {
			for _, rule := range group.Rules {
				contract.check(t, fmt.Sprintf("deploy/prometheus/%s: %s%s", file, rule.Record, rule.Alert), rule.Expr)
			}
		}
	}
}

func TestEveryRecordedRateReadsTheWindowItsNameSays(t *testing.T) {
	rules, _ := readAlertRules(t)
	for file, parsed := range rules {
		for _, group := range parsed.Groups {
			for _, rule := range group.Rules {
				named := recordedRate.FindStringSubmatch(rule.Record)
				if named == nil {
					continue
				}
				ranges := promqlRange.FindAllStringSubmatch(promqlString.ReplaceAllString(rule.Expr, `""`), -1)
				if len(ranges) == 0 {
					t.Errorf("deploy/prometheus/%s: %s is named for a rate over %s, and reads no range", file, rule.Record, named[1])
				}
				for _, window := range ranges {
					if window[1] != named[1] {
						t.Errorf("deploy/prometheus/%s: %s is named for a rate over %s, and reads one over %s", file, rule.Record, named[1], window[1])
					}
				}
			}
		}
	}
}

func TestEveryAlertFiresInATestOfItsRules(t *testing.T) {
	rules, tests := readAlertRules(t)
	for file, parsed := range rules {
		for _, group := range parsed.Groups {
			for _, rule := range group.Rules {
				if rule.Alert == "" {
					continue
				}
				severity := rule.Labels["severity"]
				if !slices.Contains(alertSeverity, severity) {
					t.Errorf("deploy/prometheus/%s: %s is labelled with the severity %q, and an alert is one of %v", file, rule.Alert, severity, alertSeverity)
					continue
				}
				if !firesInTests(tests, file, rule.Alert, severity) {
					t.Errorf("deploy/prometheus/%s declares %s at %s, and no test of that file sees it fire", file, rule.Alert, severity)
				}
			}
		}
	}
}

func firesInTests(tests map[string]alertTests, file, alert, severity string) bool {
	for _, parsed := range tests {
		if !slices.Contains(parsed.RuleFiles, file) {
			continue
		}
		for _, test := range parsed.Tests {
			for _, expected := range test.AlertRuleTest {
				if expected.Alertname != alert {
					continue
				}
				for _, fired := range expected.ExpAlerts {
					if fired.ExpLabels["severity"] == severity {
						return true
					}
				}
			}
		}
	}
	return false
}

func TestEveryAlertIsNamedInTheSignalContract(t *testing.T) {
	rules, _ := readAlertRules(t)
	declared := map[string]string{}
	for file, parsed := range rules {
		for _, group := range parsed.Groups {
			for _, rule := range group.Rules {
				if rule.Alert != "" {
					declared[rule.Alert] = file
				}
			}
		}
	}
	named := map[string]bool{}
	for _, found := range namedAlert.FindAllStringSubmatch(string(read(t, "docs", signalContract)), -1) {
		named[found[1]] = true
	}
	for _, alert := range slices.Sorted(maps.Keys(declared)) {
		if !named[alert] {
			t.Errorf("deploy/prometheus/%s declares %s, and docs/%s does not say what it means", declared[alert], alert, signalContract)
		}
	}
	for _, alert := range slices.Sorted(maps.Keys(named)) {
		if declared[alert] == "" {
			t.Errorf("docs/%s names the alert %s, and no rule in deploy/prometheus declares it", signalContract, alert)
		}
	}
}
