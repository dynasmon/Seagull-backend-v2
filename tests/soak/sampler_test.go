//go:build soak

package soak_test

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"

	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
)

var (
	gauges = map[string]string{
		"resident":          "process_resident_memory_bytes",
		"fds":               "process_open_fds",
		"cpu":               "process_cpu_seconds_total",
		"goroutines":        "go_goroutines",
		"heap":              "go_memstats_heap_inuse_bytes",
		"next_gc":           "go_memstats_next_gc_bytes",
		"allocated":         "go_memstats_alloc_bytes_total",
		"gc_count":          "go_gc_duration_seconds_count",
		"gc_pause":          "go_gc_duration_seconds_sum",
		"ingested":          "seagull_ingest_events_total",
		"inflight_requests": "seagull_ingest_inflight_requests",
		"inflight_bytes":    "seagull_ingest_inflight_bytes",
		"state_keys":        "seagull_detection_state_keys",
		"state_tenant_keys": "seagull_detection_state_fullest_tenant_keys",
		"state_rule_keys":   "seagull_detection_state_fullest_rule_keys",
	}
	delayBounds   = []string{"1", "5", "30"}
	publishBounds = []string{"0.1", "1"}
)

// Every sampleEvery, one scrape of each process, the fleet's own counts and
// the end of every partition of the events topic: written to series.jsonl as
// it is taken, and kept as a column of floats per series for the verdicts.
type sampler struct {
	p      *platform
	f      *fleet
	topic  string
	admin  *kadm.Client
	file   *os.File
	encode *json.Encoder

	mu     sync.Mutex
	index  map[string]int
	names  []string
	rows   []row
	failed error

	stop chan struct{}
	done chan struct{}
}

type row struct {
	at     time.Time
	values []float64
}

type point struct {
	at    time.Time
	value float64
}

func startSampler(t *testing.T, directory string, s *soak, p *platform, f *fleet) *sampler {
	t.Helper()
	file, err := os.Create(filepath.Join(directory, "series.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	m := &sampler{
		p:      p,
		f:      f,
		topic:  s.Topics.Events.Name,
		admin:  kadm.NewClient(s.Client(t)),
		file:   file,
		encode: json.NewEncoder(file),
		index:  map[string]int{},
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	go m.run()
	t.Cleanup(func() {
		m.halt()
		_ = file.Close()
	})
	return m
}

func (m *sampler) run() {
	defer close(m.done)
	ticker := time.NewTicker(sampleEvery)
	defer ticker.Stop()
	for {
		m.take()
		select {
		case <-m.stop:
			return
		case <-ticker.C:
		}
	}
}

func (m *sampler) halt() {
	select {
	case <-m.stop:
	default:
		close(m.stop)
	}
	<-m.done
}

func (m *sampler) finish(t *testing.T) {
	t.Helper()
	m.halt()
	m.take()
	if err := m.failure(); err != nil {
		t.Errorf("the series were not all written: %v", err)
	}
}

func (m *sampler) take() {
	now := time.Now()
	values := map[string]float64{}
	for _, process := range m.p.processes {
		values[process.Name+"/logged"] = float64(process.Book.Written())
		scraped, err := process.Scrape()
		if err != nil {
			values[process.Name+"/unread"] = 1
			continue
		}
		read(process.Name, scraped, values)
	}
	m.f.sample(values, now)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if ends, err := m.admin.ListEndOffsets(ctx, m.topic); err == nil {
		ends.Each(func(end kadm.ListedOffset) {
			values[fmt.Sprintf("backbone/end/%02d", end.Partition)] = float64(end.Offset)
		})
	}
	m.record(now, values)
}

func read(process string, scraped map[string][]harness.Sample, values map[string]float64) {
	for key, series := range gauges {
		for _, held := range scraped[series] {
			values[process+"/"+key] += held.Value
		}
	}
	for _, held := range scraped["seagull_backbone_consumer_lag_records"] {
		values[process+"/lag_records/"+held.Labels["topic"]] += held.Value
	}
	for _, held := range scraped["seagull_backbone_consumer_lag_seconds"] {
		key := process + "/lag_seconds/" + held.Labels["topic"]
		values[key] = max(values[key], held.Value)
	}
	for _, held := range scraped["seagull_backbone_records_fetched_total"] {
		values[process+"/fetched/"+held.Labels["topic"]] += held.Value
	}
	for _, held := range scraped["seagull_backbone_records_quarantined_total"] {
		values[process+"/quarantined/"+held.Labels["topic"]] += held.Value
	}
	for _, held := range scraped["seagull_backbone_record_delay_seconds_bucket"] {
		if slices.Contains(delayBounds, held.Labels["le"]) {
			values[process+"/delay/"+held.Labels["topic"]+"/"+held.Labels["le"]] += held.Value
		}
	}
	for _, held := range scraped["seagull_backbone_record_delay_seconds_count"] {
		values[process+"/delay/"+held.Labels["topic"]+"/+Inf"] += held.Value
	}
	for _, held := range scraped["seagull_ingest_publish_duration_seconds_bucket"] {
		if slices.Contains(publishBounds, held.Labels["le"]) {
			values[process+"/publish/"+held.Labels["le"]] += held.Value
		}
	}
	for _, held := range scraped["seagull_ingest_publish_duration_seconds_count"] {
		values[process+"/publish/+Inf"] += held.Value
	}
	for _, held := range scraped["seagull_ingest_batches_total"] {
		values[process+"/batches/"+held.Labels["outcome"]] += held.Value
	}
	for _, held := range scraped["seagull_detection_state_observations_total"] {
		values[process+"/observations/"+held.Labels["outcome"]] += held.Value
	}
}

func (m *sampler) record(at time.Time, values map[string]float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := row{at: at, values: make([]float64, len(m.names))}
	for index := range kept.values {
		kept.values[index] = math.NaN()
	}
	for _, name := range sortedKeys(values) {
		index, known := m.index[name]
		if !known {
			index = len(m.names)
			m.index[name] = index
			m.names = append(m.names, name)
			kept.values = append(kept.values, math.NaN())
		}
		kept.values[index] = values[name]
	}
	m.rows = append(m.rows, kept)
	line := struct {
		At     time.Time          `json:"at"`
		Values map[string]float64 `json:"values"`
	}{at.UTC(), values}
	if err := m.encode.Encode(line); err != nil && m.failed == nil {
		m.failed = err
	}
}

func (m *sampler) failure() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.failed
}

func (m *sampler) column(name string) []point {
	m.mu.Lock()
	defer m.mu.Unlock()
	index, known := m.index[name]
	if !known {
		return nil
	}
	var points []point
	for _, kept := range m.rows {
		if index < len(kept.values) && !math.IsNaN(kept.values[index]) {
			points = append(points, point{at: kept.at, value: kept.values[index]})
		}
	}
	return points
}

func (m *sampler) worst(names []string) []point {
	m.mu.Lock()
	defer m.mu.Unlock()
	var points []point
	for _, kept := range m.rows {
		highest := math.Inf(-1)
		for _, name := range names {
			if index := m.index[name]; index < len(kept.values) && !math.IsNaN(kept.values[index]) {
				highest = max(highest, kept.values[index])
			}
		}
		if !math.IsInf(highest, -1) {
			points = append(points, point{at: kept.at, value: highest})
		}
	}
	return points
}

func (m *sampler) named(prefix, infix string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var found []string
	for _, name := range m.names {
		if strings.HasPrefix(name, prefix) && strings.Contains(name, infix) {
			found = append(found, name)
		}
	}
	slices.Sort(found)
	return found
}

func (m *sampler) last() (time.Time, map[string]float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.rows) == 0 {
		return time.Time{}, nil
	}
	kept := m.rows[len(m.rows)-1]
	values := map[string]float64{}
	for index, value := range kept.values {
		if !math.IsNaN(value) {
			values[m.names[index]] = value
		}
	}
	return kept.at, values
}

func sortedKeys(values map[string]float64) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
