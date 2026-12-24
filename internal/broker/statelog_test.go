package broker

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
)

const agentLog = "security.agents"

// A log of two partitions holding one record each, whose end is asked of a
// backbone that answers as given, one answer after another.
func twoPartitions(answers ...func() (kadm.ListedOffsets, error)) *StateLog {
	unread := []Record{{Topic: agentLog, Partition: 0, Key: []byte("honoured")}, {Topic: agentLog, Partition: 1, Key: []byte("revoked")}}
	return &StateLog{
		topic:     agentLog,
		delivered: map[int32]int64{},
		ends: func(context.Context) (kadm.ListedOffsets, error) {
			answer := answers[0]
			if len(answers) > 1 {
				answers = answers[1:]
			}
			return answer()
		},
		poll: func(ctx context.Context) ([]Record, error) {
			if len(unread) == 0 {
				return nil, errors.New("the log was read past its end")
			}
			next := unread[:1]
			unread = unread[1:]
			return next, ctx.Err()
		},
	}
}

func endingAt(partitions map[int32]kadm.ListedOffset) func() (kadm.ListedOffsets, error) {
	return func() (kadm.ListedOffsets, error) { return kadm.ListedOffsets{agentLog: partitions}, nil }
}

func TestALogIsReadWholeThoughAPartitionOfItIsBetweenTwoLeaders(t *testing.T) {
	log := twoPartitions(
		endingAt(map[int32]kadm.ListedOffset{
			0: {Topic: agentLog, Partition: 0, Offset: 1},
			1: {Topic: agentLog, Partition: 1, Offset: -1, Err: kerr.NotLeaderForPartition},
		}),
		endingAt(map[int32]kadm.ListedOffset{
			0: {Topic: agentLog, Partition: 0, Offset: 1},
			1: {Topic: agentLog, Partition: 1, Offset: 1},
		}),
	)

	var read []string
	err := log.Replay(context.Background(), func(_ context.Context, records []Record) error {
		for _, record := range records {
			read = append(read, string(record.Key))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("a log whose partition had no leader for one answer was not read: %v", err)
	}
	if want := []string{"honoured", "revoked"}; !slices.Equal(read, want) {
		t.Errorf("the log was said to be read whole having delivered %v, want %v", read, want)
	}
}

func TestALogWhoseEndIsRefusedIsNotRead(t *testing.T) {
	asked := 0
	log := twoPartitions(func() (kadm.ListedOffsets, error) {
		asked++
		return kadm.ListedOffsets{agentLog: {1: {Topic: agentLog, Partition: 1, Offset: -1, Err: kerr.TopicAuthorizationFailed}}}, nil
	})

	err := log.Replay(context.Background(), func(context.Context, []Record) error {
		t.Error("a record of a log whose end was refused was delivered")
		return nil
	})
	if !errors.Is(err, ErrNotAuthorized) || !strings.Contains(err.Error(), "partition 1 of "+agentLog) {
		t.Errorf("a refused partition ended the read with %v, want the refusal and the partition it is about", err)
	}
	if asked != 1 {
		t.Errorf("a refusal was asked about %d times, want once", asked)
	}
}
