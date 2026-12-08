package broker

import (
	"context"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
)

func readingBack(t *testing.T) *Consumer {
	t.Helper()

	consumer, _, _ := behind(t, timeline{times: map[int32][]time.Time{
		0: spaced(time.Now().Add(-time.Hour).Truncate(time.Second), 300, time.Second),
	}}, 20*time.Second)
	rebuilt, err := consumer.rebuild(context.Background(), committed(map[int32]int64{0: 200}))
	if err != nil {
		t.Fatalf("rebuild the assignment: %v", err)
	}
	if got := at(t, rebuilt, 0); got != 179 {
		t.Fatalf("the reader was put back to %d, want 179", got)
	}
	return consumer
}

func committing(consumer *Consumer, offset int64) (int64, bool) {
	head, held := consumer.ahead(map[string]map[int32]kgo.EpochOffset{
		stream: {0: {Epoch: -1, Offset: offset}},
	})[stream][0]
	return head.Offset, held
}

func TestAReadBackCommitsNothingBehindWhereTheGroupWas(t *testing.T) {
	consumer := readingBack(t)

	if head, held := committing(consumer, 189); held {
		t.Errorf("a read back that reached 189 would commit %d, behind the group at 200", head)
	}
	for _, reached := range []int64{200, 250} {
		if head, held := committing(consumer, reached); !held || head != reached {
			t.Errorf("a reader that reached %d commits %d (committing: %t), want %d", reached, head, held, reached)
		}
	}
}

// What the group held when one assignment read a partition back says nothing
// of the next: however the first ended, the next keeps what the group holds then.
func TestAPartitionAssignedAgainIsNotHeldBackByAnEarlierReadBack(t *testing.T) {
	consumer := readingBack(t)

	consumer.took(map[string][]int32{stream: {0}})
	if head, held := committing(consumer, 150); !held || head != 150 {
		t.Errorf("a partition assigned again commits %d (committing: %t), want 150: it is held back by where the group was when an earlier assignment read it back", head, held)
	}
}
