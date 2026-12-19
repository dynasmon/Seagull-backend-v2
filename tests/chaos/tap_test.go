//go:build chaos

package chaos_test

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"

	"github.com/dynasmon/Seagull-backend-v2/tests/harness"
	detectionv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/detection/v1"
	eventv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/event/v1"
)

type tapped struct {
	partition int32
	offset    int64
	readable  bool
	id        string
	rule      string
	sources   []string
	message   proto.Message
}

// Everything published to one topic, read from its start by a reader of the
// suite's own outside every group, so what the platform was handed can be held
// against what it did with it.
type tap struct {
	topic string
	read  func([]byte) (tapped, bool)
	mu    sync.Mutex
	seen  []tapped
	next  map[int32]int64
}

func (i *installation) startTap(t *testing.T, topic string, read func([]byte) (tapped, bool)) *tap {
	t.Helper()
	reader := i.Client(t, kgo.ConsumeTopics(topic), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	tapping := &tap{topic: topic, read: read, next: map[int32]int64{}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			reader.PollFetches(ctx).EachRecord(tapping.add)
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return tapping
}

func readEvent(value []byte) (tapped, bool) {
	var decoded eventv1.Event
	if proto.Unmarshal(value, &decoded) != nil {
		return tapped{}, false
	}
	return tapped{id: decoded.GetEventId()}, true
}

func readDetection(value []byte) (tapped, bool) {
	var decoded detectionv1.Detection
	if proto.Unmarshal(value, &decoded) != nil {
		return tapped{}, false
	}
	return tapped{id: decoded.GetDetectionId(), rule: decoded.GetRule().GetId(), sources: decoded.GetSourceEventIds()}, true
}

func (tp *tap) add(record *kgo.Record) {
	entry, readable := tp.read(record.Value)
	entry.partition, entry.offset, entry.readable = record.Partition, record.Offset, readable
	tp.mu.Lock()
	defer tp.mu.Unlock()
	tp.seen = append(tp.seen, entry)
	tp.next[record.Partition] = record.Offset + 1
}

func (tp *tap) records() []tapped {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	return slices.Clone(tp.seen)
}

func (tp *tap) awaitEnd(ctx context.Context, admin *kadm.Client) error {
	listed, err := admin.ListEndOffsets(ctx, tp.topic)
	if err != nil {
		return err
	}
	ends := map[int32]int64{}
	listed.Each(func(end kadm.ListedOffset) { ends[end.Partition] = end.Offset })
	reached := harness.AwaitCondition(ctx, 50*time.Millisecond, func() bool {
		tp.mu.Lock()
		defer tp.mu.Unlock()
		for partition, end := range ends {
			if tp.next[partition] < end {
				return false
			}
		}
		return true
	})
	if !reached {
		return fmt.Errorf("the tap of %s did not read to %v", tp.topic, ends)
	}
	return nil
}

// What a group's reader may have acted on and not committed: the names read at
// or past where the group stands, less any read before it too, which a replay
// or a resent batch may carry again.
func (tp *tap) pastCommit(committed map[int32]int64) map[string]tapped {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	before := map[string]bool{}
	past := map[string]tapped{}
	for _, entry := range tp.seen {
		switch {
		case !entry.readable:
		case entry.offset < committed[entry.partition]:
			before[entry.id] = true
		default:
			past[entry.id] = entry
		}
	}
	for id := range before {
		delete(past, id)
	}
	return past
}
