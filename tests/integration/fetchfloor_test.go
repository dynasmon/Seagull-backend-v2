//go:build integration

package integration_test

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/broker"
	"github.com/dynasmon/Seagull-backend-v2/tests/fixtures"
	eventv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/event/v1"
)

const (
	trickled     = 10
	trickleEvery = 100 * time.Millisecond
	floorWait    = 3 * time.Second
)

func TestAReaderWithAFetchFloorTakesWhatTrickledInDuringItsWaitAsOneBatch(t *testing.T) {
	addresses := brokers(t)

	unfloored := deliveriesOfATrickle(t, addresses, 0)
	floored := deliveriesOfATrickle(t, addresses, 1<<20)
	t.Logf("%d records trickled %v apart: %d deliveries without a floor, %d with a mebibyte's", trickled, trickleEvery, unfloored, floored)

	if unfloored < trickled/2 {
		t.Fatalf("a reader without a floor took %d records trickled %v apart in %d deliveries, so the trickle proves nothing about a floor", trickled, trickleEvery, unfloored)
	}
	if floored > 3 {
		t.Errorf("a reader holding its fetch for a mebibyte or %v took %d records trickled over %v in %d deliveries, want at most 3: the broker answered before the floor or the wait", floorWait, trickled, trickled*trickleEvery, floored)
	}
}

func deliveriesOfATrickle(t *testing.T, addresses []string, floor int) int {
	t.Helper()
	topic := temporaryTopic(t, addresses)
	publisher, err := broker.NewPublisher(broker.Config{
		Brokers: addresses, Topic: topic, MaxMessageBytes: temporaryCarriage, ClientID: "integration-test",
	})
	if err != nil {
		t.Fatalf("build publisher: %v", err)
	}
	t.Cleanup(publisher.Close)

	consumer, err := broker.NewConsumer(broker.ConsumerConfig{
		Brokers:       addresses,
		Topic:         topic,
		Group:         fmt.Sprintf("floor-test-%d", time.Now().UnixNano()),
		ClientID:      "integration-test",
		MaxRecords:    100,
		FetchMaxWait:  floorWait,
		FetchMinBytes: floor,
		Metrics:       readerMetrics(),
		Logger:        slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("build consumer: %v", err)
	}
	t.Cleanup(consumer.Close)

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var (
		mu         sync.Mutex
		deliveries int
		taken      int
	)
	everything := make(chan struct{})
	stopped := make(chan error, 1)
	go func() {
		stopped <- consumer.Consume(ctx, func(_ context.Context, records []broker.Record) error {
			mu.Lock()
			defer mu.Unlock()
			deliveries++
			taken += len(records)
			if taken == trickled {
				close(everything)
			}
			return nil
		})
	}()
	for len(consumer.Assigned(topic)) == 0 {
		select {
		case <-ctx.Done():
			t.Fatalf("the reader was never given %s", topic)
		case <-time.After(50 * time.Millisecond):
		}
	}

	for index := range trickled {
		event := fixtures.SSHAuthentication{EventID: fmt.Sprintf("20000000-0000-4000-8000-%012d", index)}.Event()
		if err := publisher.PublishEvents(ctx, []*eventv1.Event{event}); err != nil {
			t.Fatalf("publish record %d: %v", index, err)
		}
		time.Sleep(trickleEvery)
	}
	select {
	case <-everything:
	case <-ctx.Done():
		t.Fatalf("the reader with a floor of %d bytes did not take the %d records trickled in", floor, trickled)
	}
	cancel()
	<-stopped

	mu.Lock()
	defer mu.Unlock()
	return deliveries
}
