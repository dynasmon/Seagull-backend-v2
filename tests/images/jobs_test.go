//go:build images

package images_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"

	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
)

const (
	jobGrace   = 20 * time.Second
	jobTimeout = 3 * time.Minute
)

type jobRun struct {
	steps   []string
	refused string
	exit    int
	stopped time.Duration
	seen    posture
}

type jobRuns struct{ interrupted, finished, repeated jobRun }

func (r *jobRun) read(line []byte) bool {
	var logged struct {
		Message   string `json:"msg"`
		Migration string `json:"migration"`
		Change    string `json:"change"`
	}
	if json.Unmarshal(line, &logged) != nil {
		return false
	}
	switch {
	case logged.Message == "migration_applied":
		r.steps = append(r.steps, logged.Migration)
	case strings.HasSuffix(logged.Message, "_changed") && logged.Change != "":
		r.steps = append(r.steps, logged.Change)
	default:
		return false
	}
	return true
}

func (p *platform) runJob(id string, halfway func(progress <-chan struct{}) error) (jobRun, error) {
	ctx, cancel := context.WithTimeout(context.Background(), jobTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, "docker", "start", "--attach", id)
	command.Env = p.settings
	var refused strings.Builder
	command.Stderr = &refused
	written, err := command.StdoutPipe()
	if err != nil {
		return jobRun{}, err
	}
	if err := command.Start(); err != nil {
		return jobRun{}, err
	}
	var run jobRun
	progress := make(chan struct{}, 1)
	read := make(chan struct{})
	go func() {
		defer close(read)
		for lines := bufio.NewScanner(written); lines.Scan(); {
			if run.read(lines.Bytes()) {
				select {
				case progress <- struct{}{}:
				default:
				}
			}
		}
	}()

	var asked time.Time
	var failure error
	if halfway != nil {
		if failure = halfway(progress); failure == nil {
			run.seen, failure = p.freeze(id)
		}
		asked = time.Now()
		if _, err := p.docker("kill", "--signal", "TERM", id); err != nil {
			failure = errors.Join(failure, err)
		}
	}
	<-read
	ended := command.Wait()
	if halfway != nil {
		run.stopped = time.Since(asked)
	}
	var exited *exec.ExitError
	if ended != nil && !errors.As(ended, &exited) {
		failure = errors.Join(failure, ended)
	}
	run.exit, run.refused = command.ProcessState.ExitCode(), strings.TrimSpace(refused.String())
	return run, failure
}

func (p *platform) freeze(id string) (posture, error) {
	if _, err := p.docker("pause", id); err != nil {
		return posture{}, err
	}
	var held []container
	described, err := p.docker("inspect", id)
	if err != nil {
		return posture{}, err
	}
	if err := json.Unmarshal(described, &held); err != nil {
		return posture{}, err
	}
	return postureOf(held[0].State.Pid)
}

type interruption struct {
	halfway func(progress <-chan struct{}) error
	release func() error
}

func (p *platform) migrated(t *testing.T) map[string]*jobRuns {
	t.Helper()
	p.stored(t)
	p.migrating.enter(t, func() error {
		p.jobs = map[string]*jobRuns{"backbone-migrator": {}, "store-migrator": {}, "control-migrator": {}}
		interruptions := map[string]func() (interruption, error){
			"backbone-migrator": p.untilTheFirstTopic,
			"store-migrator":    p.untilTheFirstTable,
			"control-migrator":  p.untilTheFirstChange,
		}
		var running sync.WaitGroup
		failures := make(chan error, len(p.jobs))
		for name, runs := range p.jobs {
			running.Go(func() {
				if err := p.interruptThenFinish(name, runs, interruptions[name]); err != nil {
					failures <- fmt.Errorf("%s: %w", name, err)
				}
			})
		}
		running.Wait()
		close(failures)
		var failed []error
		for failure := range failures {
			failed = append(failed, failure)
		}
		return errors.Join(failed...)
	})
	return p.jobs
}

func (p *platform) interruptThenFinish(name string, runs *jobRuns, interrupt func() (interruption, error)) error {
	if _, err := p.compose("up", "--no-start", "--no-deps", name); err != nil {
		return err
	}
	described, err := p.inspect(name)
	if err != nil {
		return err
	}
	id := described[name].ID
	interrupted, err := interrupt()
	if err != nil {
		return err
	}
	runs.interrupted, err = p.runJob(id, interrupted.halfway)
	if err := errors.Join(err, interrupted.release()); err != nil {
		return err
	}
	if runs.finished, err = p.runJob(id, nil); err != nil {
		return err
	}
	if runs.finished.exit != 0 {
		return fmt.Errorf("exited %d after the run that was interrupted: %s", runs.finished.exit, runs.finished.refused)
	}
	runs.repeated, err = p.runJob(id, nil)
	return err
}

// A topic held by three brokers takes most of a second to make, and the job
// makes one at a time, so the first is there long before the last.
func (p *platform) untilTheFirstTopic() (interruption, error) {
	client, err := p.backbone()
	if err != nil {
		return interruption{}, err
	}
	halfway := func(<-chan struct{}) error {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		var refused error
		if !harness.AwaitCondition(ctx, 100*time.Millisecond, func() bool {
			var held kadm.TopicDetails
			held, refused = kadm.NewClient(client).ListTopics(ctx)
			return refused == nil && slices.ContainsFunc(held.Names(), func(topic string) bool { return strings.HasPrefix(topic, "security.") })
		}) {
			return fmt.Errorf("no topic was made: %w", errors.Join(refused, ctx.Err()))
		}
		return nil
	}
	return interruption{halfway: halfway, release: func() error { client.Close(); return nil }}, nil
}

// ClickHouse makes a table in less time than the engine takes to freeze a
// container, so it is given a tenth of a processor while the job is caught.
func (p *platform) untilTheFirstTable() (interruption, error) {
	described, err := p.inspect("clickhouse")
	if err != nil {
		return interruption{}, err
	}
	allow := func(quota string) error {
		_, err := p.docker("update", "--cpu-period", "100000", "--cpu-quota", quota, described["clickhouse"].ID)
		return err
	}
	halfway := func(progress <-chan struct{}) error {
		select {
		case <-progress:
			return nil
		case <-time.After(time.Minute):
			return errors.New("no migration was reported as applied")
		}
	}
	return interruption{halfway: halfway, release: func() error { return allow("-1") }}, allow("10000")
}

// PostgreSQL makes the job wait where its second migration changes a table the
// first one made, for a lock the suite holds.
func (p *platform) untilTheFirstChange() (interruption, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	store, err := p.controlStore(ctx)
	if err != nil {
		return interruption{}, err
	}
	halfway := func(<-chan struct{}) error {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		var waiting bool
		var refused error
		if !harness.AwaitCondition(ctx, 50*time.Millisecond, func() bool {
			refused = store.QueryRow(ctx, "SELECT EXISTS (SELECT FROM pg_locks WHERE locktype = 'advisory' AND NOT granted)").Scan(&waiting)
			return refused != nil || waiting
		}) {
			return errors.New("the job never reached the change it is held at")
		}
		return refused
	}
	release := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, err := store.Exec(ctx, "DROP EVENT TRIGGER hold; DROP FUNCTION hold()")
		return errors.Join(err, store.Close(ctx))
	}
	_, err = store.Exec(ctx, `
		CREATE FUNCTION hold() RETURNS event_trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(1); END $$;
		CREATE EVENT TRIGGER hold ON ddl_command_start WHEN TAG IN ('ALTER TABLE') EXECUTE FUNCTION hold();
		SELECT pg_advisory_lock(1)`)
	return interruption{halfway: halfway, release: release}, err
}

// A job that ends on a signal must not be taken for one that did its work, and
// what it left must cost the next run nothing but doing it. A job sets every
// credential again on every run, since no store says what it holds.
func TestAJobStoppedHalfwayIsFinishedByTheNextRunAndTheOneAfterFindsNothingLeft(t *testing.T) {
	for name, runs := range release.migrated(t) {
		t.Run(name, func(t *testing.T) {
			interrupted, finished := runs.interrupted, runs.finished
			if len(interrupted.steps) == 0 || len(finished.steps) == 0 {
				t.Fatalf("%d steps were taken before the job was stopped and %d after, so it was not stopped halfway", len(interrupted.steps), len(finished.steps))
			}
			if interrupted.exit == 0 || interrupted.exit > 128 || !strings.HasPrefix(interrupted.refused, name+": ") {
				t.Errorf("stopped halfway it exited %d saying %q, want a failure it reports itself", interrupted.exit, interrupted.refused)
			}
			if interrupted.stopped > jobGrace {
				t.Errorf("it took %s to stop, and gives itself %s", interrupted.stopped, jobGrace)
			}
			for _, step := range interrupted.steps {
				if slices.Contains(finished.steps, step) {
					t.Errorf("%q was done by the run that was stopped and again by the next", step)
				}
			}
			if finished.exit != 0 || runs.repeated.exit != 0 {
				t.Errorf("the next runs exited %d and %d: %s %s", finished.exit, runs.repeated.exit, finished.refused, runs.repeated.refused)
			}
			left := slices.DeleteFunc(slices.Clone(runs.repeated.steps), func(step string) bool { return strings.HasPrefix(step, "set the credential of ") })
			if len(left) > 0 {
				t.Errorf("once finished, another run still did %q", left)
			}
			t.Logf("%d steps, stopped in %s, then %d steps", len(interrupted.steps), interrupted.stopped.Round(time.Millisecond), len(finished.steps))
		})
	}
}
