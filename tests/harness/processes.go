//go:build chaos || images || soak

package harness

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
type Process struct {
	Name   string
	binary string
	env    []string
	ops    string
	Book   *LogBook

	mu      sync.Mutex
	running *os.Process
	halted  bool
	starts  int
	exits   []string
	exited  []time.Time
	ended   chan struct{}
	held    chan struct{}
}

func (i *Installation) Launch(t *testing.T, component string, settings map[string]string) *Process {
	t.Helper()
	return i.LaunchAs(t, component, component, settings)
}

func (i *Installation) LaunchAs(t *testing.T, name, component string, settings map[string]string) *Process {
	t.Helper()
	settings = maps.Clone(settings)
	settings["SEAGULL_OPS_ADDRESS"] = FreeAddress(t)
	settings["SEAGULL_LOG_FORMAT"] = "json"
	if i.Secured != nil {
		password, err := i.Secured.Password(component)
		if err != nil {
			t.Fatal(err)
		}
		settings["SEAGULL_BACKBONE_SASL_PASSWORD"] = password
	}

	scenario := strings.NewReplacer("/", "_", " ", "_").Replace(t.Name())
	file, err := os.Create(filepath.Join(i.Logs, scenario+"."+name+".log"))
	if err != nil {
		t.Fatal(err)
	}
	started := &Process{
		Name:   name,
		binary: filepath.Join(i.Binaries, component),
		env:    environment(settings),
		ops:    settings["SEAGULL_OPS_ADDRESS"],
		Book:   &LogBook{file: file},
		ended:  make(chan struct{}),
	}
	go started.supervise()
	go started.probe()
	t.Cleanup(func() {
		started.stop(t)
		if t.Failed() {
			started.Book.tail(t, started.Name, 30)
		}
		_ = file.Close()
	})
	return started
}

func (p *Process) supervise() {
	defer close(p.ended)
	delay := firstRestartDelay
	for {
		command := exec.Command(p.binary)
		command.Env = p.env
		command.Stdout = &lineWriter{book: p.Book}
		command.Stderr = &lineWriter{book: p.Book}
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
		halted, held := p.halted, p.held
		p.mu.Unlock()
		if halted {
			return
		}
		if held != nil {
			<-held
			delay = firstRestartDelay
			continue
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
func (p *Process) probe() {
	for {
		select {
		case <-p.ended:
			return
		case <-time.After(500 * time.Millisecond):
			_, _, _ = p.get("/readyz")
		}
	}
}

func (p *Process) begin(command *exec.Cmd) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.halted {
		return false, nil
	}
	p.Book.run(p.starts + 1)
	if err := command.Start(); err != nil {
		return true, err
	}
	p.running = command.Process
	p.starts++
	return true, nil
}

func (p *Process) signal(sent syscall.Signal) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.running != nil && p.running.Signal(sent) == nil
}

func (p *Process) Kill(t *testing.T) {
	t.Helper()
	if !p.signal(syscall.SIGKILL) {
		t.Fatalf("%s was not running when it was to be killed", p.Name)
	}
}

func (p *Process) Freeze() bool { return p.signal(syscall.SIGSTOP) }

func (p *Process) Thaw() bool { return p.signal(syscall.SIGCONT) }

func (p *Process) Hold() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.halted || p.held != nil || p.running == nil {
		return false
	}
	p.held = make(chan struct{})
	if p.running.Signal(syscall.SIGTERM) != nil {
		p.held = nil
		return false
	}
	return true
}

func (p *Process) Release() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.held != nil {
		close(p.held)
		p.held = nil
	}
}

func (p *Process) stop(t *testing.T) {
	t.Helper()
	p.mu.Lock()
	p.halted = true
	if p.held != nil {
		close(p.held)
		p.held = nil
	}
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
		t.Errorf("%s did not stop within 45s of being asked and was killed", p.Name)
	}
}

func (p *Process) exitTimes() []time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]time.Time(nil), p.exited...)
}

func (p *Process) Runs() (int, []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.starts, append([]string(nil), p.exits...)
}

func (p *Process) get(path string) (int, []byte, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Get("http://" + p.ops + path)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	return response.StatusCode, body, err
}

func (p *Process) AwaitReady(t *testing.T, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		status, body, err := p.get("/readyz")
		if err == nil && status == http.StatusOK {
			return
		}
		if time.Now().After(deadline) {
			starts, exits := p.Runs()
			t.Fatalf("%s was not ready within %s (%d starts, exits %q): %d %s %v", p.Name, within, starts, exits, status, body, err)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (p *Process) AwaitLogged(t *testing.T, message string, match func(map[string]any) bool, within time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if !AwaitCondition(ctx, 250*time.Millisecond, func() bool { return p.Book.Sequence(message, match) }) {
		t.Fatalf("%s did not log %s within %s", p.Name, message, within)
	}
}

func (p *Process) AwaitExit(t *testing.T, within time.Duration) time.Time {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if !AwaitCondition(ctx, 100*time.Millisecond, func() bool { return len(p.exitTimes()) > 0 }) {
		t.Fatalf("%s did not exit within %s", p.Name, within)
	}
	return p.exitTimes()[0]
}

func (p *Process) AwaitHolding(t *testing.T, topic string, within time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if !AwaitCondition(ctx, 500*time.Millisecond, func() bool {
		holding, err := p.Read("seagull_backbone_partitions_held", map[string]string{"topic": topic})
		return err == nil && holding > 0
	}) {
		t.Fatalf("%s was handed no partition of %s within %s", p.Name, topic, within)
	}
}

func (p *Process) Metric(t *testing.T, series string, labels map[string]string) float64 {
	t.Helper()
	value, err := p.Read(series, labels)
	if err != nil {
		t.Fatalf("read %s from %s: %v", series, p.Name, err)
	}
	return value
}

// The sum of every sample of a series whose labels include the ones asked for,
// read from the text exposition the process serves on its operational listener.
func (p *Process) Read(series string, labels map[string]string) (float64, error) {
	values, err := p.Matching(series, labels)
	total := 0.0
	for _, value := range values {
		total += value
	}
	return total, err
}

func (p *Process) Matching(series string, labels map[string]string) ([]float64, error) {
	found, err := p.Samples(series)
	if err != nil {
		return nil, err
	}
	var values []float64
	for _, held := range found {
		matches := true
		for key, wanted := range labels {
			matches = matches && held.Labels[key] == wanted
		}
		if matches {
			values = append(values, held.Value)
		}
	}
	return values, nil
}

type Sample struct {
	Labels map[string]string
	Value  float64
}

func (p *Process) Samples(series string) ([]Sample, error) {
	scraped, err := p.Scrape()
	if err != nil {
		return nil, err
	}
	return scraped[series], nil
}

func (p *Process) Scrape() (map[string][]Sample, error) {
	status, body, err := p.get("/metrics")
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("the metrics were answered %d", status)
	}
	found := map[string][]Sample{}
	for line := range strings.Lines(string(body)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if name, labels, value, ok := sample(line); ok {
			found[name] = append(found[name], Sample{Labels: labels, Value: value})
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

func FreeAddress(t *testing.T) string {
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
type LogBook struct {
	mu      sync.Mutex
	file    *os.File
	current int
	entries []logEntry
	dropped int
	written int64
}

func (b *LogBook) run(index int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.current = index
}

func (b *LogBook) add(line []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	written, _ := b.file.Write(append(append([]byte(nil), line...), '\n'))
	b.written += int64(written)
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

func (b *LogBook) Written() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.written
}

func (b *LogBook) Events(message string) []map[string]any {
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

func (b *LogBook) RunsSaying(message string) map[int]bool {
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

func (b *LogBook) Sequence(message string, steps ...func(map[string]any) bool) bool {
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

func (b *LogBook) tail(t *testing.T, name string, lines int) {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	from := max(0, len(b.entries)-lines)
	for _, entry := range b.entries[from:] {
		t.Logf("%s[%d]: %s", name, entry.run, entry.text)
	}
}

type lineWriter struct {
	book    *LogBook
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

func AwaitCondition(ctx context.Context, every time.Duration, done func() bool) bool {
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
