//go:build chaos

package chaos_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	firstRestartDelay = 200 * time.Millisecond
	lastRestartDelay  = 5 * time.Second
	steadyRun         = 10 * time.Second
	heldLines         = 200_000
)

// A component of the platform, run from its executable and started again
// whenever it exits, as Compose's `restart: unless-stopped` starts its
// container: after a delay that doubles to a ceiling, and from the first delay
// again once a run lasted.
type process struct {
	name   string
	binary string
	env    []string
	ops    string
	book   *logBook

	mu      sync.Mutex
	running *os.Process
	halted  bool
	starts  int
	exits   []string
	exited  []time.Time
	ended   chan struct{}
}

func (i *installation) launch(t *testing.T, component string, settings map[string]string) *process {
	t.Helper()
	return i.launchAs(t, component, component, settings)
}

func (i *installation) launchAs(t *testing.T, name, component string, settings map[string]string) *process {
	t.Helper()
	settings = maps.Clone(settings)
	settings["SEAGULL_OPS_ADDRESS"] = freeAddress(t)
	settings["SEAGULL_LOG_FORMAT"] = "json"
	if i.secured != nil {
		password, err := i.secured.password(component)
		if err != nil {
			t.Fatal(err)
		}
		settings["SEAGULL_BACKBONE_SASL_PASSWORD"] = password
	}

	scenario := strings.NewReplacer("/", "_", " ", "_").Replace(t.Name())
	file, err := os.Create(filepath.Join(i.logs, scenario+"."+name+".log"))
	if err != nil {
		t.Fatal(err)
	}
	started := &process{
		name:   name,
		binary: filepath.Join(i.binaries, component),
		env:    environment(settings),
		ops:    settings["SEAGULL_OPS_ADDRESS"],
		book:   &logBook{file: file},
		ended:  make(chan struct{}),
	}
	go started.supervise()
	go started.probe()
	t.Cleanup(func() {
		started.stop(t)
		if t.Failed() {
			started.book.tail(t, started.name, 30)
		}
		_ = file.Close()
	})
	return started
}

func (p *process) supervise() {
	defer close(p.ended)
	delay := firstRestartDelay
	for {
		command := exec.Command(p.binary)
		command.Env = p.env
		command.Stdout = &lineWriter{book: p.book}
		command.Stderr = &lineWriter{book: p.book}
		command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}

		began := time.Now()
		started, err := p.begin(command)
		if !started {
			return
		}
		if err == nil {
			err = command.Wait()
		}
		p.mu.Lock()
		p.running = nil
		p.exits = append(p.exits, fmt.Sprintf("%v after %s", err, time.Since(began).Round(time.Millisecond)))
		p.exited = append(p.exited, time.Now())
		halted := p.halted
		p.mu.Unlock()
		if halted {
			return
		}
		if time.Since(began) >= steadyRun {
			delay = firstRestartDelay
		}
		time.Sleep(delay)
		delay = min(2*delay, lastRestartDelay)
	}
}

// Asked as an orchestrator asks it, so a process says when it stops being ready
// and when it is ready again, as it would in a deployment.
func (p *process) probe() {
	for {
		select {
		case <-p.ended:
			return
		case <-time.After(500 * time.Millisecond):
			_, _, _ = p.get("/readyz")
		}
	}
}

func (p *process) begin(command *exec.Cmd) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.halted {
		return false, nil
	}
	p.book.run(p.starts + 1)
	if err := command.Start(); err != nil {
		return true, err
	}
	p.running = command.Process
	p.starts++
	return true, nil
}

func (p *process) signal(sent syscall.Signal) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.running != nil && p.running.Signal(sent) == nil
}

func (p *process) kill(t *testing.T) {
	t.Helper()
	if !p.signal(syscall.SIGKILL) {
		t.Fatalf("%s was not running when it was to be killed", p.name)
	}
}

func (p *process) freeze() bool { return p.signal(syscall.SIGSTOP) }

func (p *process) thaw() bool { return p.signal(syscall.SIGCONT) }

func (p *process) stop(t *testing.T) {
	t.Helper()
	p.mu.Lock()
	p.halted = true
	if p.running != nil {
		_ = p.running.Signal(syscall.SIGTERM)
		_ = p.running.Signal(syscall.SIGCONT)
	}
	p.mu.Unlock()
	select {
	case <-p.ended:
	case <-time.After(45 * time.Second):
		p.signal(syscall.SIGKILL)
		<-p.ended
		t.Errorf("%s did not stop within 45s of being asked and was killed", p.name)
	}
}

func (p *process) exitTimes() []time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]time.Time(nil), p.exited...)
}

func (p *process) runs() (int, []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.starts, append([]string(nil), p.exits...)
}

func (p *process) get(path string) (int, []byte, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Get("http://" + p.ops + path)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	return response.StatusCode, body, err
}

func (p *process) awaitReady(t *testing.T, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		status, body, err := p.get("/readyz")
		if err == nil && status == http.StatusOK {
			return
		}
		if time.Now().After(deadline) {
			starts, exits := p.runs()
			t.Fatalf("%s was not ready within %s (%d starts, exits %q): %d %s %v", p.name, within, starts, exits, status, body, err)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (p *process) metric(t *testing.T, series string, labels map[string]string) float64 {
	t.Helper()
	value, err := p.read(series, labels)
	if err != nil {
		t.Fatalf("read %s from %s: %v", series, p.name, err)
	}
	return value
}

// The sum of every sample of a series whose labels include the ones asked for,
// read from the text exposition the process serves on its operational listener.
func (p *process) read(series string, labels map[string]string) (float64, error) {
	values, err := p.matching(series, labels)
	total := 0.0
	for _, value := range values {
		total += value
	}
	return total, err
}

func (p *process) matching(series string, labels map[string]string) ([]float64, error) {
	found, err := p.samples(series)
	if err != nil {
		return nil, err
	}
	var values []float64
	for _, held := range found {
		matches := true
		for key, wanted := range labels {
			matches = matches && held.labels[key] == wanted
		}
		if matches {
			values = append(values, held.value)
		}
	}
	return values, nil
}

type metricSample struct {
	labels map[string]string
	value  float64
}

func (p *process) samples(series string) ([]metricSample, error) {
	status, body, err := p.get("/metrics")
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("the metrics were answered %d", status)
	}
	var found []metricSample
	for line := range strings.Lines(string(body)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if name, labels, value, ok := sample(line); ok && name == series {
			found = append(found, metricSample{labels: labels, value: value})
		}
	}
	return found, nil
}

func sample(line string) (string, map[string]string, float64, bool) {
	cut := strings.LastIndexByte(line, ' ')
	if cut < 0 {
		return "", nil, 0, false
	}
	value, err := strconv.ParseFloat(line[cut+1:], 64)
	if err != nil {
		return "", nil, 0, false
	}
	head := line[:cut]
	labels := map[string]string{}
	open := strings.IndexByte(head, '{')
	if open < 0 {
		return head, labels, value, true
	}
	rest := strings.TrimSuffix(head[open+1:], "}")
	for rest != "" {
		key, after, found := strings.Cut(rest, `="`)
		if !found {
			return "", nil, 0, false
		}
		var text strings.Builder
		index := 0
		for ; index < len(after) && after[index] != '"'; index++ {
			if after[index] == '\\' && index+1 < len(after) {
				index++
			}
			text.WriteByte(after[index])
		}
		labels[key] = text.String()
		rest = strings.TrimPrefix(after[min(index+1, len(after)):], ",")
	}
	return head[:open], labels, value, true
}

func freeAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	return address
}

type logEntry struct {
	run   int
	text  string
	event map[string]any
}

// Every line a process wrote on either stream, in order, kept in memory to be
// asked about and copied to a file for whoever reads a failed run.
type logBook struct {
	mu      sync.Mutex
	file    *os.File
	current int
	entries []logEntry
	dropped int
}

func (b *logBook) run(index int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.current = index
}

func (b *logBook) add(line []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, _ = b.file.Write(append(append([]byte(nil), line...), '\n'))
	if len(b.entries) >= heldLines {
		b.dropped++
		return
	}
	entry := logEntry{run: b.current, text: string(line)}
	var decoded map[string]any
	if json.Unmarshal(line, &decoded) == nil {
		entry.event = decoded
	}
	b.entries = append(b.entries, entry)
}

func (b *logBook) events(message string) []map[string]any {
	b.mu.Lock()
	defer b.mu.Unlock()
	var found []map[string]any
	for _, entry := range b.entries {
		if entry.event != nil && entry.event["msg"] == message {
			found = append(found, entry.event)
		}
	}
	return found
}

func (b *logBook) runsSaying(message string) map[int]bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	said := map[int]bool{}
	for _, entry := range b.entries {
		if entry.event != nil && entry.event["msg"] == message {
			said[entry.run] = true
		}
	}
	return said
}

func (b *logBook) sequence(message string, steps ...func(map[string]any) bool) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(steps) == 0 {
		steps = append(steps, nil)
	}
	step := 0
	for _, entry := range b.entries {
		if step == len(steps) {
			break
		}
		if entry.event == nil || entry.event["msg"] != message {
			continue
		}
		if steps[step] == nil || steps[step](entry.event) {
			step++
		}
	}
	return step == len(steps)
}

func (b *logBook) tail(t *testing.T, name string, lines int) {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	from := max(0, len(b.entries)-lines)
	for _, entry := range b.entries[from:] {
		t.Logf("%s[%d]: %s", name, entry.run, entry.text)
	}
}

type lineWriter struct {
	book    *logBook
	partial []byte
}

func (w *lineWriter) Write(written []byte) (int, error) {
	w.partial = append(w.partial, written...)
	for {
		end := bytes.IndexByte(w.partial, '\n')
		if end < 0 {
			return len(written), nil
		}
		w.book.add(w.partial[:end])
		w.partial = w.partial[end+1:]
	}
}

func awaitCondition(ctx context.Context, every time.Duration, done func() bool) bool {
	for {
		if done() {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(every):
		}
	}
}
