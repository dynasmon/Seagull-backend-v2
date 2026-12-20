package broker

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"

	platformmetrics "github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
)

// What franz-go hands back when it gave a commit up because the broker it went
// to was gone: the refused dial itself, as it wraps it.
func unreachedBroker(t *testing.T) error {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := listener.Addr().String()
	_ = listener.Close()
	conn, err := net.Dial("tcp", gone)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("%s answered after its listener closed", gone)
	}
	return fmt.Errorf("unable to dial: %w", err)
}

func TestACommitThatReachedNoBrokerIsMadeAgain(t *testing.T) {
	gone := unreachedBroker(t)
	attempts := 0
	commit := func(context.Context) error {
		attempts++
		if attempts == 1 {
			return gone
		}
		return nil
	}

	if err := commitAgain(context.Background(), commit, time.Second, time.Millisecond); err != nil {
		t.Fatalf("a commit that reached no broker once was given up: %v", err)
	}
	if attempts != 2 {
		t.Errorf("the commit was attempted %d times, want 2", attempts)
	}
}

// What franz-go hands back when the TLS connection it opened for a commit was
// closed before its handshake was answered, as a proxy does in front of a broker
// that is still starting: franz-go takes that for a misconfigured client and
// does not try again.
func closedAtOnce(t *testing.T) error {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	client, err := kgo.NewClient(
		kgo.SeedBrokers(listener.Addr().String()),
		kgo.DialTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12}),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = client.Ping(ctx)
	if eof := (*kgo.ErrFirstReadEOF)(nil); !errors.As(err, &eof) {
		t.Fatalf("a broker that closes every connection at once answered %v", err)
	}
	return err
}

func TestACommitWhoseConnectionWasClosedAtOnceIsMadeAgain(t *testing.T) {
	closed := closedAtOnce(t)
	attempts := 0
	commit := func(context.Context) error {
		attempts++
		if attempts == 1 {
			return closed
		}
		return nil
	}

	if err := commitAgain(context.Background(), commit, time.Second, time.Millisecond); err != nil {
		t.Fatalf("a commit whose connection was closed at once was given up: %v", err)
	}
	if attempts != 2 {
		t.Errorf("the commit was attempted %d times, want 2", attempts)
	}
}

func TestARefusedCommitIsNotMadeAgain(t *testing.T) {
	attempts := 0
	commit := func(context.Context) error {
		attempts++
		return kerr.GroupAuthorizationFailed
	}

	if err := commitAgain(context.Background(), commit, time.Second, time.Millisecond); !errors.Is(err, kerr.GroupAuthorizationFailed) {
		t.Fatalf("a refused commit ended with %v, want the refusal", err)
	}
	if attempts != 1 {
		t.Errorf("a refused commit was attempted %d times, want 1", attempts)
	}
}

func TestACommitThatReachesNoBrokerIsGivenUpWithinItsBudget(t *testing.T) {
	gone := unreachedBroker(t)
	attempts := 0
	commit := func(context.Context) error {
		attempts++
		return gone
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	began := time.Now()
	err := commitAgain(ctx, commit, 50*time.Millisecond, 10*time.Millisecond)
	if took := time.Since(began); !errors.Is(err, gone) || took > time.Second {
		t.Fatalf("a commit that reaches no broker ended with %v after %s, want the refused dial within its 50ms budget", err, took)
	}
	if attempts < 2 {
		t.Errorf("the commit was attempted %d times within its budget, want it made again", attempts)
	}
}

func settling(t *testing.T, commit func(context.Context) error) (*Consumer, *platformmetrics.Registry, *bytes.Buffer) {
	t.Helper()
	registry := platformmetrics.New("test")
	written := &bytes.Buffer{}
	return &Consumer{
		topics:        []string{"security.events.raw"},
		metrics:       NewConsumerMetrics(registry),
		logger:        slog.New(slog.NewJSONHandler(written, nil)),
		commitOffsets: commit,
	}, registry, written
}

func TestACommitRefusedForASessionTheGroupNoLongerKnowsIsALostBatchAndTheReaderGoesOn(t *testing.T) {
	for _, c := range []struct {
		refusal error
		reason  string
	}{
		{kerr.UnknownMemberID, "unknown_member_id"},
		{kerr.IllegalGeneration, "illegal_generation"},
	} {
		attempts := 0
		consumer, registry, written := settling(t, func(context.Context) error {
			attempts++
			return c.refusal
		})

		committed, err := consumer.settle(context.Background())
		if err != nil || committed {
			t.Fatalf("a commit refused with %v ended as committed %v, %v; want the batch lost and the reader going on", c.refusal, committed, err)
		}
		if attempts != 1 {
			t.Errorf("a commit refused with %v was made %d times, want once", c.refusal, attempts)
		}
		if got := metricValue(t, registry, `seagull_backbone_batches_lost_total{reason="`+c.reason+`"}`); got != 1 {
			t.Errorf("seagull_backbone_batches_lost_total{reason=%q} is %v after one refusal, want 1", c.reason, got)
		}
		if got := metricValue(t, registry, "seagull_backbone_commit_errors_total"); got != 0 {
			t.Errorf("a lost batch counted %v commit errors, want none", got)
		}
		lines := strings.Split(strings.TrimSpace(written.String()), "\n")
		if len(lines) != 1 {
			t.Fatalf("a lost batch wrote %d lines, want one: %q", len(lines), written.String())
		}
		var line map[string]any
		if err := json.Unmarshal([]byte(lines[0]), &line); err != nil {
			t.Fatal(err)
		}
		want := map[string]any{"level": "WARN", "msg": "batch_lost", "topic": "security.events.raw", "reason": c.reason}
		for field, value := range want {
			if line[field] != value {
				t.Errorf("the lost batch's line says %s=%v, want %v: %v", field, line[field], value, line)
			}
		}
	}
}

func TestAnyOtherRefusedCommitEndsTheReader(t *testing.T) {
	for _, refusal := range []error{kerr.GroupAuthorizationFailed, kerr.RebalanceInProgress, kerr.FencedInstanceID, kerr.UnknownTopicOrPartition} {
		consumer, registry, _ := settling(t, func(context.Context) error { return refusal })

		committed, err := consumer.settle(context.Background())
		if !errors.Is(err, refusal) || committed {
			t.Errorf("a commit refused with %v ended as committed %v, %v; want the refusal", refusal, committed, err)
		}
		if got := metricValue(t, registry, "seagull_backbone_commit_errors_total"); got != 1 {
			t.Errorf("a commit refused with %v counted %v commit errors, want 1", refusal, got)
		}
		for _, reason := range []string{"unknown_member_id", "illegal_generation"} {
			if got := metricValue(t, registry, `seagull_backbone_batches_lost_total{reason="`+reason+`"}`); got != 0 {
				t.Errorf("a commit refused with %v counted %v batches lost as %s, want none", refusal, got, reason)
			}
		}
	}
}

func TestACommitThatReachedNoBrokerIsMadeAgainRatherThanCountedLost(t *testing.T) {
	gone := unreachedBroker(t)
	attempts := 0
	consumer, registry, _ := settling(t, func(context.Context) error {
		attempts++
		if attempts == 1 {
			return gone
		}
		return nil
	})

	committed, err := consumer.settle(context.Background())
	if err != nil || !committed {
		t.Fatalf("a commit that reached no broker once ended as committed %v, %v; want it made again", committed, err)
	}
	if attempts != 2 {
		t.Errorf("the commit was attempted %d times, want 2", attempts)
	}
	for _, reason := range []string{"unknown_member_id", "illegal_generation"} {
		if got := metricValue(t, registry, `seagull_backbone_batches_lost_total{reason="`+reason+`"}`); got != 0 {
			t.Errorf("a commit made again counted %v batches lost as %s, want none", got, reason)
		}
	}
}

func TestABackboneConsumerWithoutALoggerIsRefused(t *testing.T) {
	config := ConsumerConfig{
		Brokers:      []string{"localhost:9092"},
		Topic:        "security.events.raw",
		Group:        "event-writer",
		MaxRecords:   1,
		FetchMaxWait: 100 * time.Millisecond,
		Metrics:      NewConsumerMetrics(platformmetrics.New("test")),
	}
	if consumer, err := NewConsumer(config); err == nil {
		consumer.Close()
		t.Fatal("a backbone consumer was built without a logger, so the lost batches its contract says it logs would reach nothing")
	}
	config.Logger = slog.New(slog.DiscardHandler)
	consumer, err := NewConsumer(config)
	if err != nil {
		t.Fatalf("a backbone consumer given a logger was refused: %v", err)
	}
	consumer.Close()
}
