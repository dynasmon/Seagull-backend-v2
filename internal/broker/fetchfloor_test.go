package broker

import (
	"log/slog"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
)

func floored(floor int) ConsumerConfig {
	return ConsumerConfig{
		Brokers:       []string{"127.0.0.1:1"},
		Topic:         stream,
		Group:         "floored",
		MaxRecords:    1,
		FetchMaxWait:  time.Second,
		FetchMinBytes: floor,
		Metrics:       NewConsumerMetrics(metrics.New("test")),
		Logger:        slog.New(slog.DiscardHandler),
	}
}

func TestAReaderAsksTheBrokerToHoldItsFetchUntilItsFloorIsThere(t *testing.T) {
	for name, floor := range map[string]struct {
		asked int
		held  int32
	}{
		"no floor":   {asked: 0, held: 1},
		"a mebibyte": {asked: 1 << 20, held: 1 << 20},
		"a ceiling":  {asked: FetchCeiling, held: FetchCeiling},
	} {
		t.Run(name, func(t *testing.T) {
			consumer, err := NewConsumer(floored(floor.asked))
			if err != nil {
				t.Fatalf("a reader asking for a floor of %d bytes was refused: %v", floor.asked, err)
			}
			defer consumer.Close()

			if held := consumer.client.OptValue(kgo.FetchMinBytes); held != floor.held {
				t.Errorf("a reader asking for %d bytes has its fetch held for %v, want %d", floor.asked, held, floor.held)
			}
		})
	}
}

func TestAReaderRefusesAFloorNoFetchReaches(t *testing.T) {
	for _, floor := range []int{-1, FetchCeiling + 1} {
		if consumer, err := NewConsumer(floored(floor)); err == nil {
			consumer.Close()
			t.Errorf("a reader was built with a floor of %d bytes, which no fetch of at most %d reaches", floor, FetchCeiling)
		}
	}
}

func TestTheFloorCeilingIsWhatOneFetchCarries(t *testing.T) {
	consumer, err := NewConsumer(floored(0))
	if err != nil {
		t.Fatal(err)
	}
	defer consumer.Close()

	if carried := consumer.client.OptValue(kgo.FetchMaxBytes); carried != int32(FetchCeiling) {
		t.Errorf("one fetch carries %v bytes and the floor may reach %d: a floor above what a fetch carries holds every poll for its whole wait", carried, FetchCeiling)
	}
}
