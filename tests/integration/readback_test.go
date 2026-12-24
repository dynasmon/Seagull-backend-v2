//go:build integration

package integration_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
)

const (
	readBackDecided  = 200
	readBackWritten  = 300
	readBackRecovery = 20 * time.Second
	readBackStart    = 179
)

// One partition of records written a second apart, the first two hundred of
// them decided and committed by a reader that has gone. A reader handed the
// partition rebuilds a twenty-second window back from the last record the group
// committed, offset 199, so it is put back to offset 179.
type decidedPartition struct {
	addresses []string
	topic     string
	group     string
	partition int32
}

func decided(t *testing.T) decidedPartition {
	t.Helper()
	addresses := brokers(t)
	held := decidedPartition{
		addresses: addresses,
		topic:     temporaryTopic(t, addresses),
		group:     fmt.Sprintf("read-back-test-%d", time.Now().UnixNano()),
	}
	written := time.Now().Add(-time.Hour).Truncate(time.Second)

	held.partition = held.write(t, written, 0, readBackDecided)
	read := held.read(t, metrics.New("integration"), 50, func(batch []broker.Record) bool {
		return batch[len(batch)-1].Offset == readBackDecided-1
	})
	if len(read) != readBackDecided {
		t.Fatalf("the first reader was delivered %d records, want the %d written", len(read), readBackDecided)
	}
	if at := held.committed(t); at != readBackDecided {
		t.Fatalf("the first reader left the group at %d, want %d", at, readBackDecided)
	}
	held.write(t, written, readBackDecided, readBackWritten)
	return held
}

func (d decidedPartition) write(t *testing.T, written time.Time, from, to int) int32 {
	t.Helper()
	client, err := kgo.NewClient(kgo.SeedBrokers(d.addresses...))
	if err != nil {
		t.Fatalf("connect to the backbone: %v", err)
	}
	defer client.Close()

	records := make([]*kgo.Record, 0, to-from)
	for index := from; index < to; index++ {
		records = append(records, &kgo.Record{
			Topic:     d.topic,
			Key:       []byte("one-agent"),
			Value:     fmt.Appendf(nil, "%d", index),
			Timestamp: written.Add(time.Duration(index) * time.Second),
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := client.ProduceSync(ctx, records...).FirstErr(); err != nil {
		t.Fatalf("publish records %d to %d: %v", from, to, err)
	}
	return records[0].Partition
}

func (d decidedPartition) read(t *testing.T, registry *metrics.Registry, batch int, enough func([]broker.Record) bool) []broker.Record {
	t.Helper()
	consumer, err := broker.NewConsumer(broker.ConsumerConfig{
		Brokers:      d.addresses,
		Topic:        d.topic,
		Group:        d.group,
		ClientID:     "integration-test",
		MaxRecords:   batch,
		FetchMaxWait: 200 * time.Millisecond,
		Metrics:      broker.NewConsumerMetrics(registry),
		Recovery:     func(int32) (time.Duration, error) { return readBackRecovery, nil },
		Logger:       slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("build the reader: %v", err)
	}
	defer consumer.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var delivered []broker.Record
	err = consumer.Consume(ctx, func(_ context.Context, records []broker.Record) error {
		delivered = append(delivered, records...)
		if enough(records) {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("the reader stopped with %v after %d records, before it had read what it was run for", err, len(delivered))
	}
	return delivered
}

func (d decidedPartition) committed(t *testing.T) int64 {
	t.Helper()
	client, err := kgo.NewClient(kgo.SeedBrokers(d.addresses...))
	if err != nil {
		t.Fatalf("connect to the backbone: %v", err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	fetched, err := kadm.NewClient(client).FetchOffsets(ctx, d.group)
	if err != nil {
		t.Fatalf("read the group's positions: %v", err)
	}
	at, found := fetched.Lookup(d.topic, d.partition)
	if !found || at.Err != nil {
		t.Fatalf("the group holds no position on partition %d: %v", d.partition, at.Err)
	}
	return at.At
}

func firstBatch([]broker.Record) bool { return true }

func TestAReaderStoppedWhileReadingBackLeavesTheGroupWhereItWas(t *testing.T) {
	held := decided(t)

	read := held.read(t, metrics.New("integration"), 10, firstBatch)
	if first := read[0].Offset; first != readBackStart {
		t.Fatalf("the reader was put back to offset %d, want %d", first, readBackStart)
	}
	if at := held.committed(t); at != readBackDecided {
		t.Fatalf("a reader stopped at offset %d of its read back left the group at %d, want %d, where the group already was",
			read[len(read)-1].Offset, at, readBackDecided)
	}
}

func TestAReadBackStoppedHalfwayIsReadBackFromWhereTheFirstStarted(t *testing.T) {
	held := decided(t)

	held.read(t, metrics.New("integration"), 10, firstBatch)
	again := held.read(t, metrics.New("integration"), 10, firstBatch)
	if first := again[0].Offset; first != readBackStart {
		t.Fatalf("the reader after a stopped read back was put back to offset %d, want %d: one recovery before the last record the group committed, and no further",
			first, readBackStart)
	}
}

func TestRecordsReadBackAreNeitherTimedNorCountedAsLag(t *testing.T) {
	held := decided(t)
	registry := metrics.New("integration")
	lag := fmt.Sprintf(`seagull_backbone_consumer_lag_records{partition="%d",topic=%q}`, held.partition, held.topic)

	lagged := -1.0
	held.read(t, registry, 10, func(batch []broker.Record) bool {
		if lagged < 0 {
			lagged = scraped(t, registry, lag)
		}
		return batch[len(batch)-1].Offset == readBackWritten-1
	})
	if lagged != readBackWritten-readBackDecided {
		t.Errorf("the lag was %v records while the reader read back, want the %d past where the group was", lagged, readBackWritten-readBackDecided)
	}
	timed := fmt.Sprintf(`seagull_backbone_record_delay_seconds_count{topic=%q}`, held.topic)
	if count := scraped(t, registry, timed); count != readBackWritten-readBackDecided {
		t.Errorf("%v records were timed, want the %d past where the group was and none of the %d read back",
			count, readBackWritten-readBackDecided, readBackDecided-readBackStart)
	}
}

// The first reader is kept inside the rebuild for longer than a heartbeat after
// the second one joins, so the group has moved on by the time it asks where its
// window starts.
func TestAReaderWhoseGroupMovesOnWhileItRebuildsGoesOnReading(t *testing.T) {
	held := decided(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	rebuilding, joining := make(chan struct{}), make(chan struct{})
	var interrupted sync.Once
	delivered := make(chan int64, 2*readBackWritten)
	ended := make(chan error, 2)
	reading := func(recovery broker.Recovery) *broker.Consumer {
		reader, err := broker.NewConsumer(broker.ConsumerConfig{
			Brokers:      held.addresses,
			Topic:        held.topic,
			Group:        held.group,
			ClientID:     "integration-test",
			MaxRecords:   50,
			FetchMaxWait: 200 * time.Millisecond,
			Metrics:      broker.NewConsumerMetrics(metrics.New("integration")),
			Recovery:     recovery,
			Logger:       slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("build a reader: %v", err)
		}
		go func() {
			ended <- reader.Consume(ctx, func(_ context.Context, records []broker.Record) error {
				for _, record := range records {
					delivered <- record.Offset
				}
				return nil
			})
		}()
		return reader
	}

	first := reading(func(int32) (time.Duration, error) {
		interrupted.Do(func() {
			close(rebuilding)
			<-joining
			time.Sleep(5 * time.Second)
		})
		return readBackRecovery, nil
	})
	defer first.Close()
	select {
	case <-rebuilding:
	case <-ctx.Done():
		t.Fatal("the first reader was never given its partitions")
	}
	second := reading(func(int32) (time.Duration, error) { return readBackRecovery, nil })
	defer second.Close()
	close(joining)

	read := map[int64]bool{}
	for !read[readBackWritten-1] {
		select {
		case offset := <-delivered:
			read[offset] = true
		case err := <-ended:
			t.Fatalf("a reader ended when its group moved on during a rebuild: %v", err)
		case <-ctx.Done():
			t.Fatalf("the readers delivered %d records and never the last one written", len(read))
		}
	}
	for offset := int64(readBackStart); offset < readBackWritten; offset++ {
		if !read[offset] {
			t.Errorf("no reader was delivered offset %d, which the window to rebuild or the undecided records held", offset)
		}
	}
	cancel()
	for range 2 {
		if err := <-ended; !errors.Is(err, context.Canceled) {
			t.Errorf("a reader ended with %v, want it stopped by the test", err)
		}
	}
}
