// Package signals reads docs/observability.md, the contract of what every
// process exports, reports ready and logs, so that every suite that holds a
// process to it reads the same document the same way.
package signals

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const Contract = "observability.md"

var (
	levelOrder  = []string{"debug", "info", "warn", "error"}
	placeholder = regexp.MustCompile(`<[a-z_-]+>`)

	contractSection = regexp.MustCompile(`^## (.+)$`)
	contractHeading = regexp.MustCompile(`^### (.+)$`)
	contractLabel   = regexp.MustCompile("^\\| `([a-z_]+)` \\| (.+) \\|$")
	contractSignal  = regexp.MustCompile("^\\| `([a-z_*]+)` \\| ([a-z]+) \\| ([^|]*) \\| (.+) \\|$")
	contractEvent   = regexp.MustCompile("^\\| `([a-z0-9_]+)` \\| ([a-z, ]+) \\| ([^|]*) \\| (.+) \\|$")
	contractField   = regexp.MustCompile("^\\| `([a-z0-9_]+)` \\| ([^|]+) \\| (.+) \\|$")
	contractCarries = regexp.MustCompile(`\]\(#([a-z0-9-]+)\)`)
	backticked      = regexp.MustCompile("`([^`]+)`")
)

type Signal struct {
	Name   string
	Kind   string
	Labels []string
	Says   string
}

func (s Signal) String() string {
	if len(s.Labels) == 0 {
		return fmt.Sprintf("%s (%s)", s.Name, s.Kind)
	}
	return fmt.Sprintf("%s (%s by %s)", s.Name, s.Kind, strings.Join(s.Labels, ", "))
}

func (s Signal) Same(other Signal) bool {
	return s.Name == other.Name && s.Kind == other.Kind &&
		slices.Equal(slices.Sorted(slices.Values(s.Labels)), slices.Sorted(slices.Values(other.Labels)))
}

type Event struct {
	Name   string
	Levels []string
	Fields []string
}

func (e Event) String() string {
	fields := "no field"
	if len(e.Fields) > 0 {
		fields = strings.Join(e.Fields, ", ")
	}
	return fmt.Sprintf("%s (%s: %s)", e.Name, strings.Join(e.Levels, ", "), fields)
}

func (e Event) Same(other Event) bool {
	return e.Name == other.Name && slices.Equal(e.Levels, other.Levels) && slices.Equal(e.Fields, other.Fields)
}

func (e Event) Canonical() Event {
	e.Levels = slices.Compact(slices.SortedFunc(slices.Values(e.Levels), func(a, b string) int { return severity(a) - severity(b) }))
	e.Fields = slices.Compact(slices.Sorted(slices.Values(e.Fields)))
	return e
}

func severity(level string) int { return slices.Index(levelOrder, level) }

type Service struct {
	Carries   []string
	Readiness []string
	Signals   []Signal
	Logs      []Event
	Prose     []string
}

type Document struct {
	Labels    map[string]string
	Fields    map[string]string
	Sets      map[string][]Signal
	SetLogs   map[string][]Event
	SetTitles map[string]string
	Services  map[string]*Service
	Jobs      []string
	JobLogs   map[string][]Event
}

// Read takes the document as the module holds it, from a suite beside this
// package.
func Read(t *testing.T) Document {
	t.Helper()
	written, err := os.ReadFile(filepath.Join("..", "..", "docs", Contract))
	if err != nil {
		t.Fatal(err)
	}
	document := Document{
		Labels:    map[string]string{},
		Fields:    map[string]string{},
		Sets:      map[string][]Signal{},
		SetLogs:   map[string][]Event{},
		SetTitles: map[string]string{},
		Services:  map[string]*Service{},
		JobLogs:   map[string][]Event{},
	}
	section, heading, logging := "", "", false
	for number, line := range strings.Split(string(written), "\n") {
		if found := contractSection.FindStringSubmatch(line); found != nil {
			section, heading, logging = found[1], "", false
			continue
		}
		if found := contractHeading.FindStringSubmatch(line); found != nil {
			heading, logging = found[1], false
			switch section {
			case "Shared signals":
				document.SetTitles[slug(heading)] = heading
				heading = slug(heading)
				document.Sets[heading] = nil
			case "Services":
				document.Services[heading] = &Service{}
			case "Jobs":
				document.Jobs = append(document.Jobs, heading)
			}
			continue
		}
		if section == "Labels" {
			if found := contractLabel.FindStringSubmatch(line); found != nil {
				document.Labels[found[1]] = strings.TrimSpace(found[2])
			}
			continue
		}
		if section == "Log lines" {
			if found := contractField.FindStringSubmatch(line); found != nil {
				document.Fields[found[1]] = strings.TrimSpace(found[2])
			}
			continue
		}
		if heading == "" || (section != "Shared signals" && section != "Services" && section != "Jobs") {
			continue
		}
		if line == "Logs:" {
			logging = true
			continue
		}
		if logging {
			document.readLogRow(t, number, section, heading, line)
			continue
		}
		if section == "Jobs" {
			continue
		}
		if service := document.Services[heading]; section == "Services" && !strings.HasPrefix(line, "|") && !strings.HasPrefix(line, "Carries ") {
			service.Prose = append(service.Prose, line)
		}
		if service := document.Services[heading]; section == "Services" && strings.HasPrefix(line, "Carries ") {
			for _, anchor := range contractCarries.FindAllStringSubmatch(line, -1) {
				service.Carries = append(service.Carries, anchor[1])
			}
			continue
		}
		if service := document.Services[heading]; section == "Services" && strings.HasPrefix(line, "Readiness: ") {
			for _, check := range backticked.FindAllStringSubmatch(line, -1) {
				service.Readiness = append(service.Readiness, check[1])
			}
			continue
		}
		found := contractSignal.FindStringSubmatch(line)
		if found == nil {
			if strings.HasPrefix(line, "| `") {
				t.Errorf("docs/%s:%d is a row that does not read as | `signal` | type | labels | meaning |", Contract, number+1)
			}
			continue
		}
		declared := Signal{Name: found[1], Kind: found[2], Says: strings.TrimSpace(found[4])}
		for _, label := range backticked.FindAllStringSubmatch(found[3], -1) {
			declared.Labels = append(declared.Labels, label[1])
		}
		if section == "Shared signals" {
			document.Sets[heading] = append(document.Sets[heading], declared)
		} else {
			document.Services[heading].Signals = append(document.Services[heading].Signals, declared)
		}
	}
	if len(document.Services) == 0 || len(document.Labels) == 0 {
		t.Fatalf("docs/%s declares no service or no label, so nothing was checked", Contract)
	}
	return document
}

func (d Document) DeclaredFor(t *testing.T, name string) []Signal {
	t.Helper()
	service := d.Services[name]
	declared := slices.Clone(service.Signals)
	for _, anchor := range service.Carries {
		set, known := d.Sets[anchor]
		if !known {
			t.Errorf("docs/%s: %s carries #%s, which is no set of shared signals", Contract, name, anchor)
		}
		declared = append(declared, set...)
	}
	return declared
}

func (d Document) LogsFor(t *testing.T, executable string) ([]Event, bool) {
	t.Helper()
	if service, isService := d.Services[executable]; isService {
		declared := slices.Clone(service.Logs)
		for _, anchor := range service.Carries {
			declared = append(declared, d.SetLogs[anchor]...)
		}
		return declared, true
	}
	declared, isJob := d.JobLogs[executable]
	return declared, isJob || slices.Contains(d.Jobs, executable)
}

func (d *Document) readLogRow(t *testing.T, number int, section, heading, line string) {
	t.Helper()
	if line == "" || strings.HasPrefix(line, "| Event |") || strings.HasPrefix(line, "| --- |") {
		return
	}
	found := contractEvent.FindStringSubmatch(line)
	if found == nil {
		t.Errorf("docs/%s:%d follows Logs: and does not read as | `event` | levels | fields | meaning |", Contract, number+1)
		return
	}
	event := Event{Name: found[1]}
	for _, level := range strings.Split(found[2], ",") {
		level = strings.TrimSpace(level)
		if severity(level) < 0 {
			t.Errorf("docs/%s:%d logs %s at %q, which is no level", Contract, number+1, event.Name, level)
		}
		event.Levels = append(event.Levels, level)
	}
	for _, field := range backticked.FindAllStringSubmatch(found[3], -1) {
		event.Fields = append(event.Fields, placeholder.ReplaceAllString(field[1], "*"))
	}
	event = event.Canonical()
	switch section {
	case "Shared signals":
		d.SetLogs[heading] = append(d.SetLogs[heading], event)
	case "Services":
		d.Services[heading].Logs = append(d.Services[heading].Logs, event)
	case "Jobs":
		d.JobLogs[heading] = append(d.JobLogs[heading], event)
	}
}

func slug(heading string) string {
	var built strings.Builder
	for _, character := range strings.ToLower(heading) {
		switch {
		case character >= 'a' && character <= 'z', character >= '0' && character <= '9', character == '-':
			built.WriteRune(character)
		case character == ' ':
			built.WriteRune('-')
		}
	}
	return built.String()
}
