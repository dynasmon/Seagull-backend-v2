package broker

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
)

// A compacted topic read whole rather than shared out. No consumer group and no
// committed position: this kind of topic carries state rather than work, so
// every process reads all of it rather than a share of it, and two engines hold
// the same records instead of half each.
type StateLog struct {
	client     *kgo.Client
	ends       func(ctx context.Context) (kadm.ListedOffsets, error)
	poll       func(ctx context.Context) ([]Record, error)
	topic      string
	maxRecords int
	denials    *Denials

	mu        sync.Mutex
	delivered map[int32]int64
	newest    time.Time
}

func NewStateLog(config Config, maxRecords int) (*StateLog, error) {
	if len(config.Brokers) == 0 {
		return nil, errors.New("the backbone needs at least one broker address")
	}
	if config.Topic == "" {
		return nil, errors.New("the backbone needs a topic")
	}
	if maxRecords <= 0 {
		return nil, errors.New("a state reader needs a positive record ceiling")
	}

	secured, err := config.Security.options()
	if err != nil {
		return nil, err
	}

	client, err := kgo.NewClient(append([]kgo.Opt{
		kgo.SeedBrokers(config.Brokers...),
		kgo.ClientID(config.ClientID),
		kgo.ConsumeTopics(config.Topic),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
	}, secured...)...)
	if err != nil {
		return nil, fmt.Errorf("create backbone client: %w", err)
	}
	log := &StateLog{client: client, topic: config.Topic, maxRecords: maxRecords, denials: config.Security.denials, delivered: map[int32]int64{}}
	admin := kadm.NewClient(client)
	log.ends = func(ctx context.Context) (kadm.ListedOffsets, error) { return admin.ListEndOffsets(ctx, log.topic) }
	log.poll = log.fetch
	return log, nil
}

// Everything written before this call, and then nothing. A process reads the
// whole log before it serves, so it never answers from a state it has only seen
// part of.
func (l *StateLog) Replay(ctx context.Context, deliver Deliver) error {
	ends, err := listAgain(ctx, l.ends, unansweredBudget, unansweredPause)
	if err != nil {
		l.denials.observe(err)
		return fmt.Errorf("read the end of %s: %w", l.topic, named(err))
	}

	remaining := make(map[int32]int64)
	ends.Each(func(offset kadm.ListedOffset) {
		if offset.Offset > 0 {
			remaining[offset.Partition] = offset.Offset
		}
	})

	for len(remaining) > 0 {
		records, err := l.poll(ctx)
		if err != nil {
			return fmt.Errorf("read %s to its end: %w", l.topic, err)
		}
		if err := deliver(ctx, records); err != nil {
			return err
		}
		l.advance(records)
		for _, record := range records {
			if end, waiting := remaining[record.Partition]; waiting && record.Offset >= end-1 {
				delete(remaining, record.Partition)
			}
		}
	}
	return nil
}

// Everything written from here on, until the context ends.
func (l *StateLog) Follow(ctx context.Context, deliver Deliver) error {
	for {
		records, err := l.poll(ctx)
		if err != nil {
			return err
		}
		if len(records) == 0 {
			continue
		}
		if err := deliver(ctx, records); err != nil {
			return err
		}
		l.advance(records)
	}
}

// Behind says how many records the log held when it was asked that this reader
// has not delivered yet, and when the newest record it delivered was written. A
// reader is current as of the moment it asked when nothing is behind.
func (l *StateLog) Behind(ctx context.Context) (int64, time.Time, error) {
	ends, err := l.ends(ctx)
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("read the end of %s: %w", l.topic, err)
	}
	if err := ends.Error(); err != nil {
		return 0, time.Time{}, fmt.Errorf("read the end of %s: %w", l.topic, err)
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	var behind int64
	ends.Each(func(end kadm.ListedOffset) {
		if gap := end.Offset - l.delivered[end.Partition]; gap > 0 {
			behind += gap
		}
	})
	return behind, l.newest, nil
}

func (l *StateLog) advance(records []Record) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, record := range records {
		l.delivered[record.Partition] = max(l.delivered[record.Partition], record.Offset+1)
		if record.Timestamp.After(l.newest) {
			l.newest = record.Timestamp
		}
	}
}

func (l *StateLog) fetch(ctx context.Context) ([]Record, error) {
	fetches := l.client.PollRecords(ctx, l.maxRecords)
	if fetches.IsClientClosed() {
		return nil, errors.New("the state reader was closed")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := fetches.Err(); err != nil {
		l.denials.observe(err)
		return nil, fmt.Errorf("read %s: %w", l.topic, named(err))
	}
	return collect(fetches), nil
}

func (l *StateLog) Ping(ctx context.Context) error {
	if err := reach(ctx, l.client); err != nil {
		return fmt.Errorf("reach the backbone: %w", named(err))
	}
	return nil
}

func (l *StateLog) Close() { l.client.Close() }

func (l *StateLog) VerifyTopics(ctx context.Context, topics ...Topic) ([]string, error) {
	return verifyTopics(ctx, l.client, topics)
}
