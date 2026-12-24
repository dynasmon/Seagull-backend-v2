package architecture_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/dynasmon/Seagull-backend-v2/tests/signals"
)

const (
	dashboardsRecording = "SEAGULL_RECORD_DASHBOARDS"
	dashboardWidth      = 24
	dashboardSchema     = 42
	rateWindow          = "[$__rate_interval]"
)

var (
	markdownLink   = regexp.MustCompile(`\[([^\]]+)\]\([^)]+\)`)
	paragraphBreak = regexp.MustCompile(`\n{3,}`)
)

type dashboardDatasource struct {
	Type string `json:"type"`
	UID  string `json:"uid"`
}

type dashboardTarget struct {
	RefID        string `json:"refId"`
	Expr         string `json:"expr"`
	LegendFormat string `json:"legendFormat,omitempty"`
	Instant      bool   `json:"instant,omitempty"`
}

type gridPosition struct {
	H int `json:"h"`
	W int `json:"w"`
	X int `json:"x"`
	Y int `json:"y"`
}

type dashboardPanel struct {
	ID          int                  `json:"id"`
	Type        string               `json:"type"`
	Title       string               `json:"title"`
	Description string               `json:"description,omitempty"`
	Collapsed   *bool                `json:"collapsed,omitempty"`
	GridPos     gridPosition         `json:"gridPos"`
	Datasource  *dashboardDatasource `json:"datasource,omitempty"`
	Targets     []dashboardTarget    `json:"targets,omitempty"`
	FieldConfig map[string]any       `json:"fieldConfig,omitempty"`
	Options     map[string]any       `json:"options,omitempty"`
	Panels      *[]dashboardPanel    `json:"panels,omitempty"`
}

type dashboard struct {
	UID    string           `json:"uid"`
	Title  string           `json:"title"`
	Panels []dashboardPanel `json:"panels"`
}

type dashboardLayout struct {
	job        string
	datasource dashboardDatasource
	panels     []dashboardPanel
	x, y, line int
}

func (l *dashboardLayout) place(panel dashboardPanel, width, height int) {
	if l.x+width > dashboardWidth {
		l.x, l.y, l.line = 0, l.y+l.line, 0
	}
	panel.ID = len(l.panels) + 1
	panel.GridPos = gridPosition{H: height, W: width, X: l.x, Y: l.y}
	l.x += width
	l.line = max(l.line, height)
	l.panels = append(l.panels, panel)
}

func (l *dashboardLayout) row(title string) {
	open := false
	l.place(dashboardPanel{Type: "row", Title: title, Collapsed: &open, Panels: &[]dashboardPanel{}}, dashboardWidth, 1)
}

func (l *dashboardLayout) text(title, content string) {
	height := min(14, 3+strings.Count(content, "\n\n")+len(content)/180)
	l.place(dashboardPanel{Type: "text", Title: title, Options: map[string]any{"mode": "markdown", "content": content}}, dashboardWidth, height)
}

func (l *dashboardLayout) series(title, says, unit string, targets ...dashboardTarget) {
	for index := range targets {
		targets[index].RefID = string(rune('A' + index))
	}
	l.place(dashboardPanel{
		Type: "timeseries", Title: title, Description: says, Datasource: &l.datasource, Targets: targets,
		FieldConfig: map[string]any{"defaults": map[string]any{"unit": unit}, "overrides": []any{}},
		Options: map[string]any{
			"legend":  map[string]any{"displayMode": "list", "placement": "bottom", "showLegend": true},
			"tooltip": map[string]any{"mode": "multi", "sort": "desc"},
		},
	}, 8, 7)
}

func (l *dashboardLayout) stat(title, says, textMode, colorMode string, defaults map[string]any, target dashboardTarget) {
	target.RefID = "A"
	l.place(dashboardPanel{
		Type: "stat", Title: title, Description: says, Datasource: &l.datasource, Targets: []dashboardTarget{target},
		FieldConfig: map[string]any{"defaults": defaults, "overrides": []any{}},
		Options: map[string]any{
			"colorMode": colorMode, "graphMode": "none", "textMode": textMode,
			"reduceOptions": map[string]any{"calcs": []string{"lastNotNull"}, "fields": "", "values": false},
		},
	}, 8, 7)
}

func (l *dashboardLayout) up() {
	l.stat("up", "Whether the process answered its last scrape: the scraper's view of it, which SeagullProcessDown reads.", "value_and_name", "background",
		map[string]any{
			"mappings": []any{map[string]any{"type": "value", "options": map[string]any{
				"0": map[string]any{"text": "down", "color": "red"},
				"1": map[string]any{"text": "up", "color": "green"},
			}}},
			"thresholds": map[string]any{"mode": "absolute", "steps": []any{
				map[string]any{"color": "red", "value": nil},
				map[string]any{"color": "green", "value": 1},
			}},
		},
		dashboardTarget{Expr: fmt.Sprintf("up{job=%q}", l.job), LegendFormat: "{{instance}}"})
}

func (l *dashboardLayout) legend(labels []string) string {
	if len(labels) == 0 {
		return l.job
	}
	parts := make([]string, len(labels))
	for index, label := range labels {
		parts[index] = "{{" + label + "}}"
	}
	return strings.Join(parts, " ")
}

func aggregate(operator string, labels []string, expression string) string {
	if len(labels) == 0 {
		return operator + "(" + expression + ")"
	}
	return fmt.Sprintf("%s by (%s) (%s)", operator, strings.Join(labels, ", "), expression)
}

func unitOf(name string) string {
	switch {
	case strings.HasSuffix(name, "_bytes"):
		return "bytes"
	case strings.HasSuffix(name, "_seconds"):
		return "s"
	}
	return "short"
}

func (l *dashboardLayout) signal(t *testing.T, signal signals.Signal) {
	t.Helper()
	selector := fmt.Sprintf("%s{job=%q}", signal.Name, l.job)
	legend := l.legend(signal.Labels)
	switch {
	case signal.Kind == "counter":
		l.series(signal.Name, signal.Says, "cps", dashboardTarget{Expr: aggregate("sum", signal.Labels, "rate("+selector+rateWindow+")"), LegendFormat: legend})
	case signal.Kind == "histogram":
		buckets := aggregate("sum", append([]string{"le"}, signal.Labels...), fmt.Sprintf("rate(%s_bucket{job=%q}%s)", signal.Name, l.job, rateWindow))
		l.series(signal.Name, signal.Says, unitOf(signal.Name),
			dashboardTarget{Expr: "histogram_quantile(0.5, " + buckets + ")", LegendFormat: "p50 " + legend},
			dashboardTarget{Expr: "histogram_quantile(0.99, " + buckets + ")", LegendFormat: "p99 " + legend})
	case signal.Kind == "gauge" && strings.HasSuffix(signal.Name, "_info"):
		l.stat(signal.Name, signal.Says, "name", "none", map[string]any{"unit": "none"},
			dashboardTarget{Expr: aggregate("max", signal.Labels, selector), LegendFormat: legend, Instant: true})
	case signal.Kind == "gauge" && strings.HasSuffix(signal.Name, "_timestamp_seconds"):
		l.series(signal.Name, signal.Says+" Drawn as the time since.", "s", dashboardTarget{Expr: "time() - " + aggregate("max", signal.Labels, selector), LegendFormat: legend})
	case signal.Kind == "gauge":
		l.series(signal.Name, signal.Says, unitOf(signal.Name), dashboardTarget{Expr: aggregate("max", signal.Labels, selector), LegendFormat: legend})
	case signal.Kind == "collector":
		l.collector(t, signal)
	default:
		t.Errorf("docs/%s declares %s as a %s, which no panel draws", signalContract, signal.Name, signal.Kind)
	}
}

// A collector exports a family of series the contract names by its prefix; its
// panels draw the members that say whether the process is healthy.
func (l *dashboardLayout) collector(t *testing.T, signal signals.Signal) {
	t.Helper()
	job := fmt.Sprintf("{job=%q}", l.job)
	with := func(expression string) dashboardTarget {
		return dashboardTarget{Expr: expression, LegendFormat: "{{instance}}"}
	}
	switch signal.Name {
	case "go_*":
		l.series("go_goroutines", signal.Says, "short", with("go_goroutines"+job))
		l.series("go_memstats_heap_inuse_bytes", signal.Says, "bytes", with("go_memstats_heap_inuse_bytes"+job))
		l.series("go_gc_duration_seconds", signal.Says+" Drawn as the share of time spent in pauses.", "percentunit", with("rate(go_gc_duration_seconds_sum"+job+rateWindow+")"))
	case "process_*":
		l.series("process_start_time_seconds", signal.Says+" Drawn as the time since.", "s", with("time() - process_start_time_seconds"+job))
		l.series("process_cpu_seconds_total", signal.Says+" Drawn as the share of one core.", "percentunit", with("rate(process_cpu_seconds_total"+job+rateWindow+")"))
		l.series("process_resident_memory_bytes", signal.Says, "bytes", with("process_resident_memory_bytes"+job))
		l.series("process_open_fds", signal.Says+" Drawn as the share of the most it may hold open.", "percentunit", with("process_open_fds"+job+" / process_max_fds"+job))
	default:
		t.Errorf("docs/%s declares the collector %s, which no panel draws", signalContract, signal.Name)
	}
}

func proseOf(service *signals.Service) string {
	written := markdownLink.ReplaceAllString(strings.Join(service.Prose, "\n"), "$1")
	return paragraphBreak.ReplaceAllString(strings.TrimSpace(written), "\n\n")
}

func drawServiceDashboard(t *testing.T, document signals.Document, datasource dashboardDatasource, name string) []byte {
	t.Helper()
	service := document.Services[name]
	layout := &dashboardLayout{job: name, datasource: datasource}
	layout.text("docs/"+signalContract, proseOf(service))
	for _, anchor := range service.Carries {
		layout.row(document.SetTitles[anchor])
		if slices.ContainsFunc(document.Sets[anchor], func(signal signals.Signal) bool { return signal.Name == "process_*" }) {
			layout.up()
		}
		for _, signal := range document.Sets[anchor] {
			layout.signal(t, signal)
		}
	}
	layout.row(name)
	for _, signal := range service.Signals {
		layout.signal(t, signal)
	}
	return renderDashboard(t, "seagull-"+name, name, layout.panels)
}

// One panel to a line, so a signal added, changed or dropped is one line of
// the diff and a reviewer reads the change rather than the formatting.
func renderDashboard(t *testing.T, uid, title string, panels []dashboardPanel) []byte {
	t.Helper()
	compact := func(value any) string {
		var encoded bytes.Buffer
		encoder := json.NewEncoder(&encoded)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(value); err != nil {
			t.Fatal(err)
		}
		return strings.TrimSuffix(encoded.String(), "\n")
	}
	header := []struct {
		key   string
		value any
	}{
		{"uid", uid},
		{"title", title},
		{"tags", []string{"seagull"}},
		{"editable", false},
		{"graphTooltip", 1},
		{"schemaVersion", dashboardSchema},
		{"time", map[string]string{"from": "now-6h", "to": "now"}},
		{"refresh", "30s"},
		{"links", []map[string]any{{"type": "dashboards", "tags": []string{"seagull"}, "asDropdown": true, "title": "Seagull", "keepTime": true}}},
	}
	var rendered strings.Builder
	rendered.WriteString("{\n")
	for _, field := range header {
		fmt.Fprintf(&rendered, "  %s: %s,\n", compact(field.key), compact(field.value))
	}
	rendered.WriteString("  \"panels\": [\n")
	for index, panel := range panels {
		separator := ","
		if index == len(panels)-1 {
			separator = ""
		}
		fmt.Fprintf(&rendered, "    %s%s\n", compact(panel), separator)
	}
	rendered.WriteString("  ]\n}\n")
	return []byte(rendered.String())
}

func provisionedPrometheus(t *testing.T) (dashboardDatasource, string) {
	t.Helper()
	var provisioned struct {
		Datasources []struct {
			Type     string `yaml:"type"`
			UID      string `yaml:"uid"`
			JSONData struct {
				TimeInterval string `yaml:"timeInterval"`
			} `yaml:"jsonData"`
		} `yaml:"datasources"`
	}
	if err := yaml.Unmarshal(read(t, "deploy", "grafana", "provisioning", "datasources", "prometheus.yml"), &provisioned); err != nil {
		t.Fatal(err)
	}
	if len(provisioned.Datasources) != 1 || provisioned.Datasources[0].Type != "prometheus" || provisioned.Datasources[0].UID == "" {
		t.Fatalf("Grafana is provisioned with %+v, and the dashboards ask one Prometheus named by its uid", provisioned.Datasources)
	}
	source := provisioned.Datasources[0]
	return dashboardDatasource{Type: source.Type, UID: source.UID}, source.JSONData.TimeInterval
}

func readDashboards(t *testing.T) map[string]dashboard {
	t.Helper()
	root := moduleRoot(t)
	found := map[string]dashboard{}
	err := filepath.WalkDir(filepath.Join(root, "deploy", "grafana", "dashboards"), func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if filepath.Ext(path) != ".json" {
			return fmt.Errorf("%s is not a dashboard, and Grafana is given the whole directory", relative)
		}
		var parsed dashboard
		if err := json.Unmarshal(read(t, relative), &parsed); err != nil {
			return fmt.Errorf("%s: %w", relative, err)
		}
		found[filepath.ToSlash(relative)] = parsed
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) == 0 {
		t.Fatal("deploy/grafana/dashboards holds no dashboard, so nothing was checked")
	}
	return found
}

func everyPanel(panels []dashboardPanel) []dashboardPanel {
	var flat []dashboardPanel
	for _, panel := range panels {
		flat = append(flat, panel)
		if panel.Panels != nil {
			flat = append(flat, everyPanel(*panel.Panels)...)
		}
	}
	return flat
}

func recordDashboards(t *testing.T, into string, drawn map[string][]byte) {
	t.Helper()
	if err := os.MkdirAll(into, 0o755); err != nil {
		t.Fatal(err)
	}
	held, err := filepath.Glob(filepath.Join(into, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range held {
		if _, drawing := drawn[filepath.Base(file)]; !drawing {
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
		}
	}
	for file, content := range drawn {
		if err := os.WriteFile(filepath.Join(into, file), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("drew %d dashboards into %s", len(drawn), into)
}

func TestTheServiceDashboardsAreTheOnesTheContractDraws(t *testing.T) {
	document := signals.Read(t)
	datasource, _ := provisionedPrometheus(t)
	drawn := map[string][]byte{}
	for name := range document.Services {
		drawn[name+".json"] = drawServiceDashboard(t, document, datasource, name)
	}
	if into := os.Getenv(dashboardsRecording); into != "" {
		recordDashboards(t, into, drawn)
	}

	entries, err := os.ReadDir(filepath.Join(moduleRoot(t), "deploy", "grafana", "dashboards", "services"))
	if err != nil {
		t.Fatal(err)
	}
	held := map[string]bool{}
	for _, entry := range entries {
		held[entry.Name()] = true
		if drawn[entry.Name()] == nil {
			t.Errorf("deploy/grafana/dashboards/services/%s draws no service docs/%s declares: make record-dashboards removes it", entry.Name(), signalContract)
		}
	}
	for _, file := range slices.Sorted(maps.Keys(drawn)) {
		switch {
		case !held[file]:
			t.Errorf("deploy/grafana/dashboards/services holds no %s: make record-dashboards draws it", file)
		case !bytes.Equal(read(t, "deploy", "grafana", "dashboards", "services", file), drawn[file]):
			t.Errorf("deploy/grafana/dashboards/services/%s is not what docs/%s draws: make record-dashboards draws it again", file, signalContract)
		}
	}
}

func TestEveryDashboardReadsWhatTheSignalContractDeclares(t *testing.T) {
	contract := readQueryContract(t)
	dashboards := readDashboards(t)
	owners := map[string]string{}
	for _, file := range slices.Sorted(maps.Keys(dashboards)) {
		board := dashboards[file]
		if owner, taken := owners[board.UID]; taken || board.UID == "" {
			t.Errorf("%s is named %q, which %s already is: Grafana loads one of them", file, board.UID, owner)
		}
		owners[board.UID] = file
		queries := 0
		for _, panel := range everyPanel(board.Panels) {
			for _, target := range panel.Targets {
				queries++
				contract.check(t, fmt.Sprintf("%s: %s", file, panel.Title), target.Expr)
			}
		}
		if queries == 0 {
			t.Errorf("%s reads nothing", file)
		}
	}
}

func TestEveryDashboardAsksTheProvisionedPrometheus(t *testing.T) {
	datasource, interval := provisionedPrometheus(t)
	var scrape struct {
		Global struct {
			ScrapeInterval string `yaml:"scrape_interval"`
		} `yaml:"global"`
	}
	if err := yaml.Unmarshal(read(t, "deploy", "prometheus", prometheusConfig), &scrape); err != nil {
		t.Fatal(err)
	}
	if interval != scrape.Global.ScrapeInterval {
		t.Errorf("Grafana is told Prometheus scrapes every %q, and it scrapes every %q: a rate over $__rate_interval would span the wrong number of scrapes", interval, scrape.Global.ScrapeInterval)
	}
	for file, board := range readDashboards(t) {
		for _, panel := range everyPanel(board.Panels) {
			if len(panel.Targets) > 0 && (panel.Datasource == nil || *panel.Datasource != datasource) {
				t.Errorf("%s: %s asks %+v, and Grafana is provisioned with %+v", file, panel.Title, panel.Datasource, datasource)
			}
		}
	}
}

func TestGrafanaFindsTheDashboardsWhereItsProvisioningLooks(t *testing.T) {
	var provisioned struct {
		Providers []struct {
			Options struct {
				Path string `yaml:"path"`
			} `yaml:"options"`
		} `yaml:"providers"`
	}
	if err := yaml.Unmarshal(read(t, "deploy", "grafana", "provisioning", "dashboards", "seagull.yml"), &provisioned); err != nil {
		t.Fatal(err)
	}
	if len(provisioned.Providers) != 1 || provisioned.Providers[0].Options.Path == "" {
		t.Fatalf("Grafana is provisioned with %+v, and it loads the dashboards from one directory", provisioned.Providers)
	}
	directory := provisioned.Providers[0].Options.Path
	grafana := readObservedStack(t).Services["grafana"]
	for _, mount := range []string{"./grafana/provisioning:/etc/grafana/provisioning:ro", "./grafana/dashboards:" + directory + ":ro"} {
		if !slices.Contains(grafana.Volumes, mount) {
			t.Errorf("grafana mounts %v, and nothing as %s", grafana.Volumes, mount)
		}
	}
	home := grafana.Environment["GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH"]
	file, inside := strings.CutPrefix(home, directory+"/")
	if _, loaded := readDashboards(t)["deploy/grafana/dashboards/"+file]; !inside || !loaded {
		t.Errorf("grafana opens on %q, which is no dashboard it loads", home)
	}
}
