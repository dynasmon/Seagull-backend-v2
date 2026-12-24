package broker

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
)

// What a reader must re-read before its answers are correct again, asked every
// time the group hands it partitions. State held in a process does not move
// with a partition, so a reader resuming at the committed position resumes
// with a window it never observed. A refusal stops the reader instead.
//
// It is told what it holds and not what the topic has: the topology declares
// the partition count, VerifyTopics refuses to serve when the broker disagrees,
// and the migrator refuses to repartition, so the number is already known
// without asking the brokers again at every rebalance.
type Recovery func(held int32) (time.Duration, error)

// Deciding the replayed suffix again writes what it already wrote, because a
// detection is named by the rule and the events it was decided from. The window
// is measured back from the last record each partition committed and never from
// the clock: a reader stopped or behind for longer than the window was still in
// the middle of one, and a window the topic no longer holds is reported. The
// group keeps the position it held until the read back passes it: the client
// treats a position moved here as no commit at all and would commit wherever the
// read back had reached, so a reader stopped there would be put back one more
// window at its next assignment, and its metrics would time what it re-read. A
// group that moves on meanwhile ends the context asked under: that is not the
// backbone refusing, and whoever is given the partitions next rebuilds them.
func (c *Consumer) rebuild(ctx context.Context, offsets map[string]map[int32]kgo.Offset) (map[string]map[int32]kgo.Offset, error) {
	if c.recovery == nil {
		return offsets, nil
	}

	topic := c.topics[0]
	window, err := c.recovery(c.held(topic))
	if err != nil {
		return nil, c.refuse(err)
	}
	if window <= 0 || len(offsets[topic]) == 0 {
		return offsets, nil
	}
	rebuilt, err := c.rewind(ctx, topic, offsets, window)
	switch {
	case err == nil:
		return rebuilt, nil
	case ctx.Err() != nil:
		return nil, err
	}
	return nil, c.refuse(err)
}

func (c *Consumer) rewind(ctx context.Context, topic string, offsets map[string]map[int32]kgo.Offset, window time.Duration) (map[string]map[int32]kgo.Offset, error) {
	committed := make(map[int32]int64, len(offsets[topic]))
	for partition, position := range offsets[topic] {
		if offset := position.EpochOffset().Offset; offset > 0 {
			committed[partition] = offset
		}
	}
	if len(committed) == 0 {
		return offsets, nil
	}

	starts, err := listAgain(ctx, func(ctx context.Context) (kadm.ListedOffsets, error) {
		return c.endOffsets.ListStartOffsets(ctx, topic, slices.Collect(maps.Keys(committed)))
	}, unansweredBudget, unansweredPause)
	if err != nil {
		return nil, fmt.Errorf("read where %s starts to rebuild detection state: %w", topic, err)
	}
	held := make(map[int32]int64, len(committed))
	for partition, position := range committed {
		start, found := starts.Lookup(topic, partition)
		if !found || start.Offset < 0 {
			return nil, fmt.Errorf("the backbone did not say where partition %d of %s starts", partition, topic)
		}
		switch {
		case position < start.Offset:
			c.cut(topic, partition, position, "undecided_records_gone")
		case position-1 < start.Offset:
			c.cut(topic, partition, position, "last_committed_record_gone")
		default:
			held[partition] = position
		}
	}
	if len(held) == 0 {
		return offsets, nil
	}

	stopped, err := c.lastRecordTimes(ctx, held)
	if err != nil {
		return nil, fmt.Errorf("read the last records %s committed to rebuild detection state: %w", topic, err)
	}
	from := make(map[int32]int64, len(held))
	for partition, position := range held {
		last, found := stopped[partition]
		if !found {
			c.cut(topic, partition, position, "last_committed_record_gone")
			continue
		}
		from[partition] = last.Add(-window).UnixMilli()
	}
	if len(from) == 0 {
		return offsets, nil
	}

	listed, err := listAgain(ctx, func(ctx context.Context) (kadm.ListedOffsets, error) {
		return c.endOffsets.ListOffsetsAfter(ctx, topic, from)
	}, unansweredBudget, unansweredPause)
	if err != nil {
		return nil, fmt.Errorf("read back %s of %s to rebuild detection state: %w", window, topic, err)
	}
	rebuilt := maps.Clone(offsets)
	rebuilt[topic] = maps.Clone(offsets[topic])
	for partition := range from {
		position := held[partition]
		earliest, found := listed.Lookup(topic, partition)
		if !found {
			return nil, fmt.Errorf("the backbone did not say where the last %s of partition %d of %s start", window, partition, topic)
		}
		if earliest.Offset < 0 || earliest.Offset >= position {
			continue
		}
		rebuilt[topic][partition] = kgo.NewOffset().At(earliest.Offset).WithEpoch(-1)
		c.metrics.rebuilt(topic, position-earliest.Offset)
		c.readBack(topic, partition, position)
	}
	return rebuilt, nil
}

func (c *Consumer) readBack(topic string, partition int32, position int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.groupAt == nil {
		c.groupAt = make(map[string]map[int32]int64, len(c.topics))
	}
	if c.groupAt[topic] == nil {
		c.groupAt[topic] = make(map[int32]int64)
	}
	c.groupAt[topic][partition] = position
}

func (c *Consumer) groupPosition(topic string, partition int32) (int64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	position, found := c.groupAt[topic][partition]
	return position, found
}

func (c *Consumer) ahead(uncommitted map[string]map[int32]kgo.EpochOffset) map[string]map[int32]kgo.EpochOffset {
	c.mu.Lock()
	defer c.mu.Unlock()
	for topic, partitions := range uncommitted {
		for partition, head := range partitions {
			if position, found := c.groupAt[topic][partition]; found && head.Offset < position {
				delete(partitions, partition)
			}
		}
		if len(partitions) == 0 {
			delete(uncommitted, topic)
		}
	}
	return uncommitted
}

func (c *Consumer) cut(topic string, partition int32, position int64, reason string) {
	c.metrics.cut(topic, partition)
	c.logger.Warn("state_rebuild_incomplete",
		slog.String("topic", topic),
		slog.Int("partition", int(partition)),
		slog.Int64("position", position),
		slog.String("reason", reason),
	)
}

func (c *Consumer) took(assigned map[string][]int32) {
	c.mu.Lock()
	for _, topic := range c.topics {
		if c.assigned[topic] == nil {
			c.assigned[topic] = make(map[int32]struct{})
		}
		for _, partition := range assigned[topic] {
			c.assigned[topic][partition] = struct{}{}
			delete(c.groupAt[topic], partition)
		}
	}
	held := c.heldLocked()
	c.mu.Unlock()

	for _, topic := range c.topics {
		c.metrics.moved(topic, "assigned", len(assigned[topic]))
		c.metrics.holding(topic, int(held[topic]))
	}
	c.owned(held)
}

func (c *Consumer) gave(revoked map[string][]int32) { c.handBack(revoked, "revoked") }

func (c *Consumer) lost(lost map[string][]int32) { c.handBack(lost, "lost") }

func (c *Consumer) handBack(partitions map[string][]int32, movement string) {
	c.mu.Lock()
	for _, topic := range c.topics {
		for _, partition := range partitions[topic] {
			delete(c.assigned[topic], partition)
		}
	}
	held := c.heldLocked()
	c.mu.Unlock()

	c.metrics.forget(partitions)
	for _, topic := range c.topics {
		c.metrics.moved(topic, movement, len(partitions[topic]))
		c.metrics.holding(topic, int(held[topic]))
	}
	c.answerable(held[c.topics[0]])
	c.owned(held)
}

// Losing a partition changes what a reader can answer as much as gaining one
// does, and a member that only loses them is never asked for offsets to adjust.
func (c *Consumer) answerable(held int32) {
	if c.recovery == nil {
		return
	}
	if _, err := c.recovery(held); err != nil {
		_ = c.refuse(err)
	}
}

func (c *Consumer) held(topic string) int32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return int32(len(c.assigned[topic]))
}

func (c *Consumer) heldLocked() map[string]int32 {
	held := make(map[string]int32, len(c.topics))
	for _, topic := range c.topics {
		held[topic] = int32(len(c.assigned[topic]))
	}
	return held
}

// Held rather than only returned: the group session that asked is not the
// caller waiting on Consume, and rejoining would meet the same topology.
func (c *Consumer) refuse(err error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.refusal == nil {
		c.refusal = err
		if c.interrupt != nil {
			c.interrupt()
		}
	}
	return err
}

func (c *Consumer) refused() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.refusal
}

func (c *Consumer) Assigned(topic string) []int32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Sorted(maps.Keys(c.assigned[topic]))
}
