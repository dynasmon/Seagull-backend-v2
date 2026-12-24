package broker

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"

	platformmetrics "github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
)

func TestLagIncludesFetchedRecordsUntilTheyAreCommitted(t *testing.T) {
	registry := platformmetrics.New("test")
	instruments := NewConsumerMetrics(registry)
	partition := kgo.FetchTopicPartition{
		Topic: "security.events.raw",
		FetchPartition: kgo.FetchPartition{
			Partition:     2,
			HighWatermark: 5000,
			Records: []*kgo.Record{
				{Topic: "security.events.raw", Partition: 2, Offset: 0},
				{Topic: "security.events.raw", Partition: 2, Offset: 4999},
			},
		},
	}

	instruments.observe(partition, -1)

	if got := metricValue(t, registry, `seagull_backbone_consumer_lag_records{partition="2",topic="security.events.raw"}`); got != 5000 {
		t.Fatalf("lag is %.0f, want all 5000 uncommitted records", got)
	}
}

func TestLagKeepsGrowingWithoutAnotherPoll(t *testing.T) {
	registry := platformmetrics.New("test")
	instruments := NewConsumerMetrics(registry)
	partition := fetchedPartition(2, 0, 4999, 5000)
	instruments.observe(partition, -1)

	consumer := Consumer{
		topics:  []string{partition.Topic},
		metrics: instruments,
		endOffsets: staticEndOffsets{offsets: kadm.ListedOffsets{
			partition.Topic: {
				partition.Partition: {
					Topic: partition.Topic, Partition: partition.Partition, Offset: 7500,
				},
			},
		}},
	}
	consumer.refreshLag(context.Background())

	metric := `seagull_backbone_consumer_lag_records{partition="2",topic="security.events.raw"}`
	if got := metricValue(t, registry, metric); got != 7500 {
		t.Fatalf("lag is %.0f, want the uncommitted batch plus newly arrived records", got)
	}

	instruments.committed(fetchesFor(partition), time.Now())
	if got := metricValue(t, registry, metric); got != 2500 {
		t.Fatalf("lag after commit is %.0f, want only records that arrived later", got)
	}
}

func TestLagRefreshFailureIsObservable(t *testing.T) {
	registry := platformmetrics.New("test")
	instruments := NewConsumerMetrics(registry)
	instruments.observe(fetchedPartition(2, 0, 4999, 5000), -1)
	consumer := Consumer{
		topics:     []string{"security.events.raw"},
		metrics:    instruments,
		endOffsets: staticEndOffsets{err: errors.New("broker unavailable")},
	}

	consumer.refreshLag(context.Background())

	metric := `seagull_backbone_consumer_lag_refresh_errors_total{topic="security.events.raw"}`
	if got := metricValue(t, registry, metric); got != 1 {
		t.Fatalf("lag refresh errors are %.0f, want 1", got)
	}
}

const lagSeconds = `seagull_backbone_consumer_lag_seconds{partition="2",topic="security.events.raw"}`

func TestLagInSecondsIsTheAgeOfTheOldestRecordNotYetCommitted(t *testing.T) {
	registry := platformmetrics.New("test")
	instruments := NewConsumerMetrics(registry)
	written := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	instruments.observe(timedPartition(0, written, 5000), -1)

	instruments.aged(written.Add(90 * time.Second))
	if got := metricValue(t, registry, lagSeconds); got != 90 {
		t.Fatalf("lag is %.0f s, want the 90 s the oldest uncommitted record has waited", got)
	}

	instruments.aged(written.Add(10 * time.Minute))
	if got := metricValue(t, registry, lagSeconds); got != 600 {
		t.Fatalf("lag is %.0f s, want it to keep growing while the batch is held, without another poll", got)
	}
}

func TestLagInSecondsIsKeptBetweenACommitAndTheNextBatch(t *testing.T) {
	registry := platformmetrics.New("test")
	instruments := NewConsumerMetrics(registry)
	written := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	first := timedPartition(0, written, 5000)
	instruments.observe(first, -1)
	instruments.aged(written.Add(time.Minute))

	instruments.committed(fetchesFor(first), time.Now())
	instruments.refresh(first.Topic, first.Partition, 7500)
	instruments.aged(written.Add(2 * time.Minute))
	if got := metricValue(t, registry, lagSeconds); got != 60 {
		t.Fatalf("lag is %.0f s while records wait to be fetched, want the last age kept rather than a zero the reader has not reached", got)
	}

	instruments.observe(timedPartition(5000, written.Add(100*time.Second), 7500), 5000)
	instruments.aged(written.Add(3 * time.Minute))
	if got := metricValue(t, registry, lagSeconds); got != 80 {
		t.Fatalf("lag is %.0f s, want the age of the oldest record of the next batch", got)
	}
}

func TestLagInSecondsIsZeroOnceTheReaderReachesTheEnd(t *testing.T) {
	registry := platformmetrics.New("test")
	instruments := NewConsumerMetrics(registry)
	written := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	partition := timedPartition(0, written, 5000)
	instruments.observe(partition, -1)
	instruments.aged(written.Add(time.Minute))

	instruments.committed(fetchesFor(partition), time.Now())
	instruments.aged(written.Add(2 * time.Minute))
	if got := metricValue(t, registry, lagSeconds); got != 0 {
		t.Fatalf("lag is %.0f s with nothing left to read, want 0", got)
	}
}

func TestLagInSecondsIgnoresRecordsReplayedToRebuildState(t *testing.T) {
	registry := platformmetrics.New("test")
	instruments := NewConsumerMetrics(registry)
	replayed := time.Date(2026, 12, 3, 11, 0, 0, 0, time.UTC)
	waiting := replayed.Add(50 * time.Minute)
	instruments.observe(kgo.FetchTopicPartition{
		Topic: "security.events.raw",
		FetchPartition: kgo.FetchPartition{
			Partition:     2,
			HighWatermark: 5000,
			Records: []*kgo.Record{
				{Topic: "security.events.raw", Partition: 2, Offset: 1000, Timestamp: replayed},
				{Topic: "security.events.raw", Partition: 2, Offset: 3000, Timestamp: waiting},
				{Topic: "security.events.raw", Partition: 2, Offset: 4999, Timestamp: waiting.Add(time.Minute)},
			},
		},
	}, 3000)

	instruments.aged(waiting.Add(30 * time.Second))
	if got := metricValue(t, registry, lagSeconds); got != 30 {
		t.Fatalf("lag is %.0f s, want the age of the first record past the committed position, not of one re-read to rebuild state", got)
	}
}

func TestLagInSecondsIsNeverNegative(t *testing.T) {
	registry := platformmetrics.New("test")
	instruments := NewConsumerMetrics(registry)
	written := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	instruments.observe(timedPartition(0, written, 5000), -1)

	instruments.aged(written.Add(-time.Minute))
	if got := metricValue(t, registry, lagSeconds); got != 0 {
		t.Fatalf("lag is %.0f s for a record stamped ahead of this reader's clock, want 0", got)
	}
}

func TestARevokedPartitionStopsReportingLagInSeconds(t *testing.T) {
	registry := platformmetrics.New("test")
	instruments := NewConsumerMetrics(registry)
	written := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	instruments.observe(timedPartition(0, written, 5000), -1)
	instruments.aged(written.Add(time.Minute))

	instruments.forget(map[string][]int32{"security.events.raw": {2}})
	instruments.aged(written.Add(2 * time.Minute))
	if metricExposed(t, registry, lagSeconds) {
		t.Fatal("a revoked partition still reports its lag in seconds")
	}
}

func TestEveryRecordCommittedIsTimedFromItsPublication(t *testing.T) {
	registry := platformmetrics.New("test")
	instruments := NewConsumerMetrics(registry)
	written := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	partition := timedPartition(0, written, 5000)
	instruments.observe(partition, -1)

	instruments.committed(fetchesFor(partition), written.Add(2*time.Minute))
	if got := metricValue(t, registry, `seagull_backbone_record_delay_seconds_count{topic="security.events.raw"}`); got != 2 {
		t.Fatalf("%.0f records were timed, want both committed", got)
	}
	if got := metricValue(t, registry, `seagull_backbone_record_delay_seconds_sum{topic="security.events.raw"}`); got != 180 {
		t.Fatalf("the committed records waited %.0f s in all, want 120 s and 60 s", got)
	}
}

func TestRecordsReadBackToRebuildStateAreNotTimed(t *testing.T) {
	registry := platformmetrics.New("test")
	instruments := NewConsumerMetrics(registry)
	written := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	partition := kgo.FetchTopicPartition{
		Topic: "security.events.raw",
		FetchPartition: kgo.FetchPartition{
			Partition:     2,
			HighWatermark: 5000,
			Records: []*kgo.Record{
				{Topic: "security.events.raw", Partition: 2, Offset: 1000, Timestamp: written.Add(-time.Hour)},
				{Topic: "security.events.raw", Partition: 2, Offset: 3000, Timestamp: written},
				{Topic: "security.events.raw", Partition: 2, Offset: 4999, Timestamp: written},
			},
		},
	}
	instruments.observe(partition, 3000)

	instruments.committed(fetchesFor(partition), written.Add(time.Second))
	if got := metricValue(t, registry, `seagull_backbone_record_delay_seconds_count{topic="security.events.raw"}`); got != 2 {
		t.Fatalf("%.0f records were timed, want the 2 past the committed position and not the one re-read", got)
	}
	if got := metricValue(t, registry, `seagull_backbone_record_delay_seconds_sum{topic="security.events.raw"}`); got != 2 {
		t.Fatalf("the committed records waited %.0f s in all, want 1 s each", got)
	}
}

// The quarantine objective divides what a reader quarantined, counted from zero
// once its quarantine is made, by what it fetched. A fetch count born at its
// first batch hides that batch from rate(), and a poison record among the first
// would read as a share of almost nothing.
func TestAReaderExportsWhatItFetchesAndHowLongItTookAtZeroForEveryTopicItReads(t *testing.T) {
	registry := platformmetrics.New("test")
	topics := []string{"security.events.raw", "security.detections"}
	consumer, err := NewConsumer(ConsumerConfig{
		Brokers:      []string{"127.0.0.1:1"},
		Topics:       topics,
		Group:        "test",
		MaxRecords:   1,
		FetchMaxWait: time.Second,
		Metrics:      NewConsumerMetrics(registry),
		Logger:       slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("build the consumer: %v", err)
	}
	defer consumer.Close()

	for _, topic := range topics {
		if got := metricValue(t, registry, `seagull_backbone_records_fetched_total{topic="`+topic+`"}`); got != 0 {
			t.Errorf("a reader that fetched nothing from %s counts %.0f records", topic, got)
		}
		if got := metricValue(t, registry, `seagull_backbone_record_delay_seconds_count{topic="`+topic+`"}`); got != 0 {
			t.Errorf("a reader that committed nothing from %s timed %.0f records", topic, got)
		}
	}
}

func TestAReaderSaysItHoldsNoPartitionOfATopicBeforeTheGroupHandsItOne(t *testing.T) {
	registry := platformmetrics.New("test")
	topics := []string{"security.events.raw", "security.detections"}
	consumer, err := NewConsumer(ConsumerConfig{
		Brokers:      []string{"127.0.0.1:1"},
		Topics:       topics,
		Group:        "test",
		MaxRecords:   1,
		FetchMaxWait: time.Second,
		Metrics:      NewConsumerMetrics(registry),
		Logger:       slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("build the consumer: %v", err)
	}
	defer consumer.Close()

	for _, topic := range topics {
		held := `seagull_backbone_partitions_held{topic="` + topic + `"}`
		if !metricExposed(t, registry, held) {
			t.Errorf("a reader the group has handed nothing says nothing of the partitions of %s it holds, so no rule sees that no replica reads it", topic)
			continue
		}
		if got := metricValue(t, registry, held); got != 0 {
			t.Errorf("a reader the group has handed nothing says it holds %v partitions of %s", got, topic)
		}
	}
}

type staticEndOffsets struct {
	starts  kadm.ListedOffsets
	offsets kadm.ListedOffsets
	after   kadm.ListedOffsets
	err     error
}

func (s staticEndOffsets) ListStartOffsets(context.Context, string, []int32) (kadm.ListedOffsets, error) {
	return s.starts, s.err
}

func (s staticEndOffsets) ListEndOffsets(context.Context, ...string) (kadm.ListedOffsets, error) {
	return s.offsets, s.err
}

func (s staticEndOffsets) ListOffsetsAfter(context.Context, string, map[int32]int64) (kadm.ListedOffsets, error) {
	return s.after, s.err
}

func fetchedPartition(partition int32, first, last, highWatermark int64) kgo.FetchTopicPartition {
	return kgo.FetchTopicPartition{
		Topic: "security.events.raw",
		FetchPartition: kgo.FetchPartition{
			Partition:     partition,
			HighWatermark: highWatermark,
			Records: []*kgo.Record{
				{Topic: "security.events.raw", Partition: partition, Offset: first},
				{Topic: "security.events.raw", Partition: partition, Offset: last},
			},
		},
	}
}

func timedPartition(first int64, written time.Time, highWatermark int64) kgo.FetchTopicPartition {
	return kgo.FetchTopicPartition{
		Topic: "security.events.raw",
		FetchPartition: kgo.FetchPartition{
			Partition:     2,
			HighWatermark: highWatermark,
			Records: []*kgo.Record{
				{Topic: "security.events.raw", Partition: 2, Offset: first, Timestamp: written},
				{Topic: "security.events.raw", Partition: 2, Offset: highWatermark - 1, Timestamp: written.Add(time.Minute)},
			},
		},
	}
}

func fetchesFor(partition kgo.FetchTopicPartition) kgo.Fetches {
	return kgo.Fetches{{Topics: []kgo.FetchTopic{{
		Topic:      partition.Topic,
		Partitions: []kgo.FetchPartition{partition.FetchPartition},
	}}}}
}

func metricValue(t *testing.T, registry *platformmetrics.Registry, metric string) float64 {
	t.Helper()

	recorder := httptest.NewRecorder()
	registry.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, line := range strings.Split(recorder.Body.String(), "\n") {
		if !strings.HasPrefix(line, metric+" ") {
			continue
		}
		value, err := strconv.ParseFloat(strings.TrimPrefix(line, metric+" "), 64)
		if err != nil {
			t.Fatalf("parse %s: %v", line, err)
		}
		return value
	}
	t.Fatalf("%s was not exposed", metric)
	return 0
}

func metricExposed(t *testing.T, registry *platformmetrics.Registry, metric string) bool {
	t.Helper()

	recorder := httptest.NewRecorder()
	registry.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, line := range strings.Split(recorder.Body.String(), "\n") {
		if strings.HasPrefix(line, metric+" ") {
			return true
		}
	}
	return false
}
