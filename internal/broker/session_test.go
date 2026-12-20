package broker

import (
	"context"
	"log/slog"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
)

func TestPartitionsLostWithTheGroupSessionAreHandedBackLikeRevokedOnes(t *testing.T) {
	registry := metrics.New("test")
	var asked []map[string]int32
	consumer := &Consumer{
		topics:   []string{stream},
		metrics:  NewConsumerMetrics(registry),
		assigned: map[string]map[int32]struct{}{},
		ownership: func(held map[string]int32) error {
			asked = append(asked, maps.Clone(held))
			return nil
		},
	}
	consumer.took(map[string][]int32{stream: {0, 1, 2}})
	for partition := range int32(3) {
		consumer.metrics.observe(fetchedPartition(partition, 0, 9, 10), -1)
	}

	consumer.lost(map[string][]int32{stream: {0, 1}})

	if got := consumer.Assigned(stream); !slices.Equal(got, []int32{2}) {
		t.Errorf("the reader holds %v of %s after losing 0 and 1 with its session, want [2]", got, stream)
	}
	if got := metricValue(t, registry, `seagull_backbone_partitions_held{topic="security.events.raw"}`); got != 1 {
		t.Errorf("the reader says it holds %v partitions, want 1", got)
	}
	if got := asked[len(asked)-1][stream]; got != 1 {
		t.Errorf("the reader was last asked whether it may hold %d partitions, want 1", got)
	}
	for _, partition := range []string{"0", "1"} {
		if metricExposed(t, registry, `seagull_backbone_consumer_lag_records{partition="`+partition+`",topic="security.events.raw"}`) {
			t.Errorf("the reader still says how far behind it is on partition %s, which it lost", partition)
		}
	}
	if !metricExposed(t, registry, `seagull_backbone_consumer_lag_records{partition="2",topic="security.events.raw"}`) {
		t.Error("the reader no longer says how far behind it is on partition 2, which it kept")
	}
	if !metricExposed(t, registry, `seagull_backbone_partitions_moved_total{movement="lost",topic="security.events.raw"}`) {
		t.Fatal("the reader did not count the partitions it lost with its session")
	}
	if got := metricValue(t, registry, `seagull_backbone_partitions_moved_total{movement="lost",topic="security.events.raw"}`); got != 2 {
		t.Errorf("the reader counted %v partitions lost with its session, want 2", got)
	}
}

func TestTheEndOfAGroupSessionIsNotReadAsAFetch(t *testing.T) {
	registry := metrics.New("test")
	client, err := kgo.NewClient(kgo.SeedBrokers("127.0.0.1:1"))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	denials := NewDenials(registry)
	consumer := &Consumer{topics: []string{stream}, metrics: NewConsumerMetrics(registry), client: client, denials: denials}

	refused := kerr.GroupAuthorizationFailed
	denials.OnGroupManageError(refused)
	consumer.report(kgo.Fetches{{Topics: []kgo.FetchTopic{{
		Partitions: []kgo.FetchPartition{{Partition: 0, Err: &kgo.ErrGroupSession{Err: refused}}},
	}}}})

	if metricExposed(t, registry, `seagull_backbone_fetch_errors_total{partition="0",topic=""}`) {
		t.Error("the end of the group session was counted as a failed fetch of a topic with no name")
	}
	if metricExposed(t, registry, `seagull_backbone_consumer_lag_records{partition="0",topic=""}`) {
		t.Error("the end of the group session was given a lag, as if it were a partition of a topic with no name")
	}
	if got := metricValue(t, registry, `seagull_backbone_denials_total{reason="authorization"}`); got != 1 {
		t.Errorf("the refusal that ended the group session was counted %v times, want once", got)
	}
}

func TestAReaderThatClosesAsksToLeaveItsGroupWithinABudget(t *testing.T) {
	consumer, err := NewConsumer(ConsumerConfig{
		Brokers:      []string{"127.0.0.1:1"},
		Topic:        stream,
		Group:        "closing",
		MaxRecords:   1,
		FetchMaxWait: time.Second,
		Metrics:      NewConsumerMetrics(metrics.New("test")),
		Logger:       slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	var (
		asked, bounded, open bool
		deadline             time.Time
	)
	leave := consumer.leave
	consumer.leave = func(ctx context.Context) error {
		asked = true
		deadline, bounded = ctx.Deadline()
		open = consumer.client.Context().Err() == nil
		return leave(ctx)
	}

	consumer.Close()
	closed := time.Now()

	switch {
	case !asked:
		t.Fatal("the reader closed without asking its group to let it go, so the client leaves on its own and waits as long as its retries last")
	case !bounded:
		t.Error("the reader asked its group to let it go with no deadline")
	case deadline.After(closed.Add(leaveBudget)):
		t.Errorf("the reader gave its group until %v after it closed to let it go, want at most %v", deadline.Sub(closed), leaveBudget)
	}
	if !open {
		t.Error("the reader asked to leave once its client was closed, and the client's own leave, which waits on its retries, came first")
	}
	if consumer.client.Context().Err() == nil {
		t.Error("the reader left its group and kept its client open")
	}
}
