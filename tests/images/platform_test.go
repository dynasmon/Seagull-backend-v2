//go:build images

package images_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
	"github.com/dynasmon/Seagull-backend-v2/tests/signals"
)

const (
	operationsPort = "9100"
	becomesReady   = 2 * time.Minute
)

var (
	brokers = []string{"redpanda", "redpanda-1", "redpanda-2"}
	stores  = []string{"clickhouse", "postgres"}
)

type container struct {
	ID    string
	Image string
	State struct {
		Status     string
		Running    bool
		Pid        int
		ExitCode   int
		OOMKilled  bool
		FinishedAt time.Time
	}
	Config struct {
		User  string
		Env   []string
		Image string
	}
	NetworkSettings struct {
		Networks map[string]struct{ IPAddress string }
	}
}

type platform struct {
	images    *registry
	material  *material
	feed      *feed
	directory string
	command   []string
	settings  []string
	client    *http.Client

	mu        sync.Mutex
	addresses map[string]string

	storing, migrating, serving, loading, stopping phase
	jobs                                           map[string]*jobRuns
	starts                                         map[string]int
	load                                           *load
	stops                                          map[string]*stop
	contract                                       signals.Document
	topology                                       broker.Topology

	scraping sync.Mutex
	exported map[string]map[string]bool
}

// The project is taken down before it is brought up, so a run never finds what
// an interrupted one left, and nothing the caller exports reaches it: the same
// images are run the same way wherever the suite is run.
func prepare(archives, command, directory string) (prepared *platform, err error) {
	p := &platform{directory: directory, command: strings.Fields(command), addresses: map[string]string{}, starts: map[string]int{}, stops: map[string]*stop{}, exported: map[string]map[string]bool{}}
	defer func() {
		if err != nil {
			err = errors.Join(err, p.close())
		}
	}()
	if p.topology, err = harness.TopologyOf(map[string]string{}); err != nil {
		return nil, err
	}
	if p.images, err = serve(archives); err != nil {
		return nil, err
	}
	if p.material, err = mint(filepath.Join(directory, "material"), p.topology); err != nil {
		return nil, err
	}
	host, err := p.hostAddress()
	if err != nil {
		return nil, err
	}
	if p.feed, err = listen(host, p.material.feed); err != nil {
		return nil, err
	}
	p.feed.advise(4)
	for _, variable := range os.Environ() {
		if !strings.HasPrefix(variable, "SEAGULL_") && !strings.HasPrefix(variable, "COMPOSE_") {
			p.settings = append(p.settings, variable)
		}
	}
	p.settings = append(p.settings,
		"SEAGULL_IMAGES_MATERIAL="+p.material.directory,
		"SEAGULL_IMAGES_BACKBONE_PASSWORD="+p.material.passwords["backbone/"+harness.Migrator],
		"SEAGULL_IMAGES_FEED="+p.feed.export)

	var named strings.Builder
	named.WriteString("services:\n")
	for _, listed := range p.images.images {
		fmt.Fprintf(&named, "  %s:\n    image: %s\n", listed.Component, listed.reference)
	}
	digests := p.material.path("digests.yaml")
	if err := os.WriteFile(digests, []byte(named.String()), 0o600); err != nil {
		return nil, err
	}
	p.command = append(p.command, "--env-file", os.DevNull, "-f", digests)
	p.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: p.dial}}
	_, err = p.compose("down", "--volumes", "--remove-orphans")
	return p, err
}

func (p *platform) close() error {
	var failures []error
	if p.load != nil {
		p.load.cancel()
	}
	if len(p.settings) > 0 {
		failures = append(failures, p.keepLogs())
		_, err := p.compose("down", "--volumes", "--remove-orphans")
		failures = append(failures, err)
		for _, listed := range p.images.images {
			if _, err := p.docker("image", "inspect", listed.reference); err == nil {
				_, err := p.docker("image", "rm", listed.reference)
				failures = append(failures, err)
			}
		}
	}
	if p.feed != nil {
		failures = append(failures, p.feed.close())
	}
	if p.images != nil {
		failures = append(failures, p.images.close())
	}
	if p.material != nil {
		failures = append(failures, os.RemoveAll(p.material.directory))
	}
	return errors.Join(failures...)
}

func (p *platform) keepLogs() error {
	logs := filepath.Join(p.directory, "logs")
	if err := errors.Join(os.RemoveAll(logs), os.MkdirAll(logs, 0o755)); err != nil {
		return err
	}
	running, err := p.compose("ps", "--all", "--services")
	if err != nil {
		return err
	}
	for _, service := range strings.Fields(string(running)) {
		written, err := p.compose("logs", "--no-color", "--no-log-prefix", service)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(logs, service+".log"), written, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (p *platform) compose(arguments ...string) ([]byte, error) {
	return p.run(append(slices.Clone(p.command), arguments...)...)
}

func (p *platform) docker(arguments ...string) ([]byte, error) {
	return p.run(append([]string{"docker"}, arguments...)...)
}

func (p *platform) run(words ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, words[0], words[1:]...)
	command.Env = p.settings
	var refused bytes.Buffer
	command.Stderr = &refused
	answered, err := command.Output()
	if err != nil {
		asked := words[max(0, len(words)-6):]
		return answered, fmt.Errorf("docker ... %s: %w: %s", strings.Join(asked, " "), err, strings.TrimSpace(refused.String()))
	}
	return answered, nil
}

// Every container of the services named, as the engine describes it now. An
// address is the network's to give, so it is learned again at every start.
func (p *platform) inspect(services ...string) (map[string]container, error) {
	found := map[string]container{}
	for _, service := range services {
		id, err := p.compose("ps", "--all", "--quiet", service)
		if err != nil {
			return nil, err
		}
		if len(bytes.Fields(id)) != 1 {
			return nil, fmt.Errorf("%s has the containers %q, want one", service, id)
		}
		found[service] = container{ID: string(bytes.TrimSpace(id))}
	}
	arguments := []string{"inspect"}
	for _, service := range services {
		arguments = append(arguments, found[service].ID)
	}
	described, err := p.docker(arguments...)
	if err != nil {
		return nil, err
	}
	var read []container
	if err := json.Unmarshal(described, &read); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for index, service := range services {
		found[service] = read[index]
		for _, network := range read[index].NetworkSettings.Networks {
			if network.IPAddress != "" {
				p.addresses[service] = network.IPAddress
			}
		}
	}
	return found, nil
}

func (p *platform) dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	at, known := p.addresses[host]
	p.mu.Unlock()
	if !known {
		return nil, fmt.Errorf("%s has no address on this platform", host)
	}
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, net.JoinHostPort(at, port))
}

func (p *platform) stored(t *testing.T) {
	t.Helper()
	p.storing.enter(t, func() error {
		if _, err := p.compose(append([]string{"up", "--detach", "--wait", "--wait-timeout", "180"}, append(slices.Clone(brokers), stores...)...)...); err != nil {
			return err
		}
		var authorities [][]byte
		for _, broker := range brokers {
			authority, err := p.compose("exec", "-T", broker, "cat", "/tmp/tls/authority.pem")
			if err != nil {
				return err
			}
			authorities = append(authorities, authority)
		}
		if err := p.material.trustBackbone(authorities...); err != nil {
			return err
		}
		_, err := p.inspect(append(slices.Clone(brokers), stores...)...)
		return err
	})
}

func (p *platform) served(t *testing.T) []string {
	t.Helper()
	p.migrated(t)
	p.contract = signals.Read(t)
	services := slices.Sorted(maps.Keys(p.contract.Services))
	p.serving.enter(t, func() error { return p.start(services...) })
	return services
}

func (p *platform) start(services ...string) error {
	if _, err := p.compose(append([]string{"up", "--detach", "--no-deps"}, services...)...); err != nil {
		return err
	}
	for _, service := range services {
		p.starts[service]++
	}
	return p.ready(services...)
}

// A service says service_configured whenever it begins, and what is no log line
// only when it ends as a failure, so this finds the one that ended on its own at
// any time of the run, whichever tests ran.
func (p *platform) steady() error {
	var failures []error
	for _, service := range slices.Sorted(maps.Keys(p.starts)) {
		lines, err := p.logged(service)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		began := 0
		for _, said := range lines {
			if said.event == "service_configured" {
				began++
			}
		}
		if ended := lastWords(lines); began != p.starts[service] || ended != "" {
			failures = append(failures, fmt.Errorf("%s was started %d times and began %d, and ended saying %q", service, p.starts[service], began, ended))
		}
	}
	return errors.Join(failures...)
}

func (p *platform) ready(services ...string) error {
	if _, err := p.inspect(services...); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), becomesReady)
	defer cancel()
	waiting := slices.Clone(services)
	if !harness.AwaitCondition(ctx, 200*time.Millisecond, func() bool {
		waiting = slices.DeleteFunc(waiting, func(service string) bool { return p.verdict(service, "/readyz") == http.StatusOK })
		return len(waiting) == 0
	}) {
		return fmt.Errorf("%v were not ready within %s", waiting, becomesReady)
	}
	return nil
}

func (p *platform) verdict(service, path string) int {
	answer, err := p.client.Get("http://" + net.JoinHostPort(service, operationsPort) + path)
	if err != nil {
		return 0
	}
	defer func() { _ = answer.Body.Close() }()
	return answer.StatusCode
}
