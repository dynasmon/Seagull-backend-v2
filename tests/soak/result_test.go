//go:build soak

package soak_test

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// What a run leaves to be read and compared with another: the machine and the
// commit it ran, the workload and its seed, every verdict with what it was
// judged on, and the series it was judged from beside it. It is written when
// the test ends, however it ends, so a run cut short still says how far it got.
type result struct {
	Commit     string                        `json:"commit"`
	Started    time.Time                     `json:"started"`
	Ended      time.Time                     `json:"ended"`
	Duration   string                        `json:"duration"`
	Completed  bool                          `json:"completed"`
	Machine    machine                       `json:"machine"`
	Workload   map[string]string             `json:"workload"`
	Verdicts   []verdict                     `json:"verdicts"`
	Growth     []growth                      `json:"growth"`
	Recoveries []recovery                    `json:"recoveries"`
	Drained    map[string]map[string]float64 `json:"drained"`
	Fleet      map[string]float64            `json:"fleet"`
}

type machine struct {
	Cores       int    `json:"cores"`
	MemoryBytes uint64 `json:"memory_bytes"`
	Processor   string `json:"processor"`
	Kernel      string `json:"kernel"`
	System      string `json:"system"`
	Toolchain   string `json:"toolchain"`
}

type record struct {
	directory string
	mu        sync.Mutex
	result
}

func openRecord(t *testing.T, s *soak, w workload) *record {
	t.Helper()
	started := time.Now().UTC()
	commit := s.commit
	if len(commit) > 12 {
		commit = commit[:12]
	}
	directory := filepath.Join(s.results, started.Format("20060102T150405Z")+"-"+commit)
	if err := os.MkdirAll(directory, 0o750); err != nil {
		t.Fatal(err)
	}
	r := &record{directory: directory, result: result{
		Commit:   s.commit,
		Started:  started,
		Duration: s.duration.String(),
		Machine:  describeMachine(),
		Workload: w.described(),
	}}
	t.Cleanup(func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.Ended = time.Now().UTC()
		encoded, err := json.MarshalIndent(r.result, "", "  ")
		if err == nil {
			err = os.WriteFile(filepath.Join(directory, "result.json"), append(encoded, '\n'), 0o600)
		}
		if err != nil {
			t.Errorf("write the result: %v", err)
			return
		}
		t.Logf("the result and its series are in %s", directory)
	})
	return r
}

func (r *record) judged(found ...verdict) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Verdicts = append(r.Verdicts, found...)
}

func (r *record) update(change func(*result)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	change(&r.result)
}

func (w workload) described() map[string]string {
	described := map[string]string{}
	value := reflect.ValueOf(w)
	for index := range value.NumField() {
		field := value.Field(index)
		if lasting, isDuration := field.Interface().(time.Duration); isDuration {
			described[value.Type().Field(index).Name] = lasting.String()
			continue
		}
		described[value.Type().Field(index).Name] = fmt.Sprint(field.Interface())
	}
	return described
}

func describeMachine() machine {
	described := machine{Cores: runtime.NumCPU(), System: runtime.GOOS + "/" + runtime.GOARCH, Toolchain: runtime.Version()}
	if release, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		described.Kernel = strings.TrimSpace(string(release))
	}
	described.Processor = procField("/proc/cpuinfo", "model name")
	if total := procField("/proc/meminfo", "MemTotal"); total != "" {
		var kibibytes uint64
		if _, err := fmt.Sscanf(total, "%d kB", &kibibytes); err == nil {
			described.MemoryBytes = kibibytes << 10
		}
	}
	return described
}

func procField(path, name string) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if key, value, found := strings.Cut(scanner.Text(), ":"); found && strings.TrimSpace(key) == name {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
