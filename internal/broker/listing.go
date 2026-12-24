package broker

import (
	"context"
	"fmt"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
)

const (
	unansweredBudget = 30 * time.Second
	unansweredPause  = 250 * time.Millisecond

	// The time a listing is asked about for the first record a partition holds.
	earliestHeld = -2
)

// A partition between two leaders is answered for by nobody, and franz-go asks
// no further when the metadata names no leader for it, when the leader it names
// is gone, and when two brokers say at once that they no longer lead what they
// were asked about. What a listing leaves unanswered is asked again for longer
// than an election takes, and only a refusal is not: taken for an answer, an
// unanswered partition is a log read short or a window left empty, and nothing
// would say so.
func listAgain(ctx context.Context, list func(context.Context) (kadm.ListedOffsets, error), within, pause time.Duration) (kadm.ListedOffsets, error) {
	giveUp := time.Now().Add(within)
	for {
		listed, err := list(ctx)
		if err == nil {
			err = unanswered(listed)
		}
		if err == nil {
			return listed, nil
		}
		if _, refused := refusal(err); refused || time.Now().Add(pause).After(giveUp) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(pause):
		}
	}
}

func (l offsetLister) ListStartOffsets(ctx context.Context, topic string, partitions []int32) (kadm.ListedOffsets, error) {
	starts := make(map[int32]int64, len(partitions))
	for _, partition := range partitions {
		starts[partition] = earliestHeld
	}
	return l.ListOffsetsAfter(ctx, topic, starts)
}

func unanswered(listed kadm.ListedOffsets) error {
	for topic, partitions := range listed {
		for partition, offset := range partitions {
			if offset.Err != nil {
				return fmt.Errorf("partition %d of %s: %w", partition, topic, offset.Err)
			}
		}
	}
	return nil
}
