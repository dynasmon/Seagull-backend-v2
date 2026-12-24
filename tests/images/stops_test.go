//go:build images

package images_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/dynasmon/Seagull-backend-v2/internal/ingest"
	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
)

const (
	serviceGrace = 20 * time.Second
	beat         = time.Second
	holdsAtMost  = 10
)

// How a service ended when it was asked to while what it needed did not
// answer, so that the stop found work in its hands every time and not by luck.
type stop struct {
	during   string
	inHand   float64
	took     time.Duration
	after    container
	answered error
	logged   []line
}

type hold struct {
	what     string
	services []string
	within   time.Duration
	begin    func(attempt int) (release func() error, err error)
}

func (p *platform) stopped(t *testing.T) map[string]*stop {
	t.Helper()
	p.loaded(t)
	p.stopping.enter(t, func() error {
		for _, round := range p.holds() {
			if err := p.stopEach(round); err != nil {
				return fmt.Errorf("stop %v while %s did not answer: %w", round.services, round.what, err)
			}
		}
		return p.load.finish()
	})
	return p.stops
}

// One thing that a service needs is silent at a time, and of the brokers one of
// three, which the platform is declared to go without: the one that leads
// where what the service has in hand must be written.
func (p *platform) holds() []hold {
	silent := func(name string) func(int) (func() error, error) {
		return func(int) (func() error, error) { return p.silence(name) }
	}
	return []hold{
		{what: "the advisory feed", services: []string{"advisory-importer"}, within: 20 * time.Second, begin: func(int) (func() error, error) {
			answer := p.feed.hold()
			return func() error { answer(); return nil }, p.importMore()
		}},
		{what: "clickhouse", within: 10 * time.Second, services: []string{"event-writer", "detection-writer", "inventory-projector",
			"status-projector", "assessment-projector", "agent-finding-writer", "audit-writer", "advisory-writer", "vulnerability-matcher",
			"finding-writer", "query-api"}, begin: func(int) (func() error, error) {
			answer, err := p.silence("clickhouse")
			return answer, errors.Join(err, p.importMore())
		}},
		{what: "postgres", within: 10 * time.Second, services: []string{"alert-writer", "control-api"}, begin: silent("postgres")},
		{what: "the broker its events go to", within: beat, services: []string{"ingest-gateway"}, begin: func(int) (func() error, error) {
			return p.silenceLeader(p.topology.Events.Name, p.load.fleet[0].id)
		}},
		{what: "a broker its detections go to", within: 10 * time.Second, services: []string{"analysis-engine"}, begin: func(attempt int) (func() error, error) {
			return p.silenceLeader(p.topology.Detections.Name, p.load.fleet[attempt%reporting].id)
		}},
		{what: "the broker its decision goes to", within: beat, services: []string{"fleet-judge"}, begin: func(attempt int) (func() error, error) {
			if err := p.load.copyOnce(attempt); err != nil {
				return nil, err
			}
			return p.silenceLeader(p.topology.AgentFindings.Name, p.load.copied)
		}},
	}
}

func (p *platform) silenceLeader(topic, key string) (release func() error, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, err := p.backbone()
	if err != nil {
		return nil, err
	}
	defer client.Close()
	admin, leader := kadm.NewClient(client), int32(-1)
	if !harness.AwaitCondition(ctx, 250*time.Millisecond, func() bool {
		var described kadm.TopicDetails
		if described, err = admin.ListTopics(ctx, topic); err != nil {
			return false
		}
		led := described[topic].Partitions
		leader = -1
		if len(led) > 0 {
			leader = led[int32(kgo.StickyKeyPartitioner(nil).ForTopic(topic).Partition(&kgo.Record{Key: []byte(key)}, len(led)))].Leader
		}
		return leader >= 0 && int(leader) < len(brokers)
	}) {
		return nil, errors.Join(fmt.Errorf("the records of %s on %s are led by the broker %d", key, topic, leader), err)
	}
	return p.silence(brokers[leader])
}

func (p *platform) silence(containers ...string) (release func() error, err error) {
	described, err := p.inspect(containers...)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, name := range containers {
		ids = append(ids, described[name].ID)
	}
	_, err = p.docker(append([]string{"pause"}, ids...)...)
	return func() error {
		_, err := p.docker(append([]string{"unpause"}, ids...)...)
		return err
	}, err
}

func (p *platform) importMore() error {
	p.feed.advise(3)
	if _, err := p.compose("restart", "advisory-importer"); err != nil {
		return err
	}
	p.starts["advisory-importer"]++
	_, err := p.inspect("advisory-importer")
	return err
}

func (p *platform) stopEach(round hold) error {
	pending := slices.Clone(round.services)
	for attempt := range holdsAtMost {
		release, err := round.begin(attempt)
		if err != nil {
			if release != nil {
				err = errors.Join(err, release())
			}
			return err
		}
		found := p.awaitInHand(pending, round.within)
		if err := p.stopHolding(round.what, found, release); err != nil {
			return err
		}
		pending = slices.DeleteFunc(pending, func(service string) bool { return p.stops[service] != nil })
		if len(pending) == 0 {
			return p.load.failure()
		}
	}
	return fmt.Errorf("%v had nothing in hand in %d tries", pending, holdsAtMost)
}

func (p *platform) awaitInHand(services []string, within time.Duration) map[string]float64 {
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	found := map[string]float64{}
	harness.AwaitCondition(ctx, 250*time.Millisecond, func() bool {
		clear(found)
		for _, service := range services {
			if held, err := p.inHand(ctx, service); err == nil && (held > 0 || p.load.once(service) != nil) {
				found[service] = held
			}
		}
		return len(found) == len(services)
	})
	return found
}

func (p *platform) stopHolding(what string, found map[string]float64, release func() error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	services := slices.Sorted(maps.Keys(found))
	if len(services) == 0 {
		return release()
	}
	before, err := p.inspect(services...)
	if err != nil {
		return errors.Join(err, release())
	}
	answers := map[string]chan error{}
	var ids []string
	for _, service := range services {
		ids = append(ids, before[service].ID)
		if request := p.load.once(service); request != nil {
			answer := make(chan error, 1)
			answers[service] = answer
			go func() { answer <- request(ctx) }()
		}
	}
	time.Sleep(beat)
	for service, answer := range answers {
		if len(answer) > 0 {
			return errors.Join(fmt.Errorf("%s had no request in hand when it was to be asked to stop: it had answered %v", service, <-answer), release())
		}
	}
	asked := time.Now()
	stopping := make(chan error, 1)
	go func() {
		_, err := p.docker(append([]string{"stop"}, ids...)...)
		stopping <- err
	}()
	time.Sleep(beat)
	if err := errors.Join(release(), <-stopping); err != nil {
		return err
	}
	after, err := p.inspect(services...)
	if err != nil {
		return err
	}
	for _, service := range services {
		ended := &stop{during: what, inHand: found[service], took: after[service].State.FinishedAt.Sub(asked), after: after[service]}
		if answer := answers[service]; answer != nil {
			ended.inHand++
			ended.answered = <-answer
		}
		if ended.logged, err = p.logged(service); err != nil {
			return err
		}
		p.stops[service] = ended
	}
	return p.start(services...)
}

// One request a service has in its hands when it is asked to stop, put to it
// once: whoever sent it is owed the answer.
func (l *load) once(service string) func(context.Context) error {
	switch service {
	case "ingest-gateway":
		return func(ctx context.Context) error {
			made := l.events(l.fleet[0], lastRound)
			err := l.send(ctx, l.fleet[0], ingest.EventsPath, made)
			if err == nil {
				made.kept()
			}
			return err
		}
	case "control-api":
		return l.token
	case "query-api":
		return func(ctx context.Context) error { return l.question(ctx, 0) }
	}
	return nil
}

func TestEveryServiceAskedToStopWithWorkInItsHandsEndsWithinItsGrace(t *testing.T) {
	stops := release.stopped(t)
	for _, service := range release.served(t) {
		t.Run(service, func(t *testing.T) {
			ended, stopped := stops[service]
			if !stopped {
				t.Fatal("it was never asked to stop with work in its hands")
			}
			t.Logf("%v in hand while %s did not answer, ended in %s", ended.inHand, ended.during, ended.took.Round(time.Millisecond))
			if ended.after.State.ExitCode != 0 || ended.after.State.OOMKilled {
				t.Errorf("it exited %d (out of memory: %t) having said %q, want 0", ended.after.State.ExitCode, ended.after.State.OOMKilled, lastWords(ended.logged))
			}
			if ended.took > serviceGrace {
				t.Errorf("it took %s, and gives what is in flight %s", ended.took, serviceGrace)
			}
			if ended.answered != nil {
				t.Errorf("the request it had in hand was not answered as done: %v", ended.answered)
			}
			var said map[string]any
			for _, written := range ended.logged {
				if written.event == "shutdown_started" || written.event == "shutdown_completed" {
					said = written.held
				}
			}
			if said["msg"] != "shutdown_completed" || said["failures"] != 0.0 {
				t.Errorf("the last it said of its stop was %v, want shutdown_completed with no failure", said)
			}
			if verdict := release.verdict(service, "/readyz"); verdict != http.StatusOK {
				t.Errorf("started again and out of load, it answers %d of its readiness", verdict)
			}
		})
	}
}
