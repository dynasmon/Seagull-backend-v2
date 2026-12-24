package broker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
)

const (
	lagRefreshInterval    = 5 * time.Second
	lagRefreshTimeout     = 2 * time.Second
	commitOnStopBudget    = 5 * time.Second
	unreachedCommitBudget = 30 * time.Second
	unreachedCommitPause  = 500 * time.Millisecond
	leaveBudget           = 5 * time.Second

	FetchCeiling = 50 << 20
)

type endOffsetReader interface {
	ListStartOffsets(ctx context.Context, topic string, partitions []int32) (kadm.ListedOffsets, error)
	ListEndOffsets(ctx context.Context, topics ...string) (kadm.ListedOffsets, error)
	ListOffsetsAfter(ctx context.Context, topic string, milliseconds map[int32]int64) (kadm.ListedOffsets, error)
}

type offsetLister struct {
	*kadm.Client
	client *kgo.Client
}

func (l offsetLister) ListOffsetsAfter(ctx context.Context, topic string, milliseconds map[int32]int64) (kadm.ListedOffsets, error) {
	asked := kmsg.NewListOffsetsRequestTopic()
	asked.Topic = topic
	for partition, millisecond := range milliseconds {
		one := kmsg.NewListOffsetsRequestTopicPartition()
		one.Partition = partition
		one.Timestamp = millisecond
		asked.Partitions = append(asked.Partitions, one)
	}
	request := kmsg.NewPtrListOffsetsRequest()
	request.Topics = append(request.Topics, asked)

	listed := kadm.ListedOffsets{topic: make(map[int32]kadm.ListedOffset, len(milliseconds))}
	for _, shard := range l.client.RequestSharded(ctx, request) {
		if shard.Err != nil {
			return nil, shard.Err
		}
		answer, ok := shard.Resp.(*kmsg.ListOffsetsResponse)
		if !ok {
			return nil, fmt.Errorf("the backbone answered a listing of %s with %T", topic, shard.Resp)
		}
		for _, answered := range answer.Topics {
			for _, partition := range answered.Partitions {
				listed[topic][partition.Partition] = kadm.ListedOffset{
					Topic:       answered.Topic,
					Partition:   partition.Partition,
					Timestamp:   partition.Timestamp,
					Offset:      partition.Offset,
					LeaderEpoch: partition.LeaderEpoch,
					Err:         kerr.ErrorForCode(partition.ErrorCode),
				}
			}
		}
	}
	return listed, nil
}

type Record struct {
	Topic     string
	Partition int32
	Offset    int64
	Key       []byte
	Value     []byte
	Timestamp time.Time
}

type Deliver func(ctx context.Context, records []Record) error

type ConsumerConfig struct {
	Brokers       []string
	Topic         string
	Topics        []string
	Group         string
	ClientID      string
	MaxRecords    int
	FetchMaxWait  time.Duration
	FetchMinBytes int
	Metrics       *ConsumerMetrics
	Security      Security
	Logger        *slog.Logger

	Recovery  Recovery
	Ownership Ownership
}

type Consumer struct {
	client          *kgo.Client
	topics          []string
	group           string
	maxRecords      int
	metrics         *ConsumerMetrics
	endOffsets      endOffsetReader
	recovery        Recovery
	ownership       Ownership
	lastRecordTimes func(ctx context.Context, positions map[int32]int64) (map[int32]time.Time, error)
	commitOffsets   func(ctx context.Context) error
	leave           func(ctx context.Context) error
	logger          *slog.Logger
	denials         *Denials

	mu        sync.Mutex
	assigned  map[string]map[int32]struct{}
	groupAt   map[string]map[int32]int64
	refusal   error
	interrupt context.CancelFunc
}

// New groups start at the earliest durable telemetry.
func NewConsumer(config ConsumerConfig) (*Consumer, error) {
	if len(config.Brokers) == 0 {
		return nil, errors.New("the backbone needs at least one broker address")
	}
	topics := config.Topics
	if config.Topic != "" {
		topics = append([]string{config.Topic}, config.Topics...)
	}
	if len(topics) == 0 || slices.Contains(topics, "") {
		return nil, errors.New("the backbone needs a topic")
	}
	if len(slices.Compact(slices.Sorted(slices.Values(topics)))) != len(topics) {
		return nil, errors.New("a backbone consumer reads each topic once")
	}
	if config.Recovery != nil && (config.Topic == "" || len(config.Topics) > 0) {
		return nil, errors.New("a backbone consumer rebuilds what it remembers from the one topic it names")
	}
	if config.Group == "" {
		return nil, errors.New("a backbone consumer needs a group")
	}
	if config.MaxRecords <= 0 {
		return nil, errors.New("a backbone consumer needs a positive record ceiling")
	}
	if config.FetchMinBytes < 0 || config.FetchMinBytes > FetchCeiling {
		return nil, fmt.Errorf("a backbone consumer holds a fetch for 0 to %d bytes, not %d", FetchCeiling, config.FetchMinBytes)
	}
	floor := int32(1)
	if config.FetchMinBytes > 0 {
		floor = int32(config.FetchMinBytes)
	}
	if config.Metrics == nil {
		return nil, errors.New("a backbone consumer needs metrics")
	}
	if config.Logger == nil {
		return nil, errors.New("a backbone consumer needs a logger")
	}

	consumer := &Consumer{
		topics:     topics,
		group:      config.Group,
		maxRecords: config.MaxRecords,
		metrics:    config.Metrics,
		recovery:   config.Recovery,
		ownership:  config.Ownership,
		logger:     config.Logger,
		denials:    config.Security.denials,
		assigned:   make(map[string]map[int32]struct{}, len(topics)),
	}

	secured, err := config.Security.options()
	if err != nil {
		return nil, err
	}
	consumer.lastRecordTimes = readLastRecordTimes(config, secured)

	client, err := kgo.NewClient(append([]kgo.Opt{
		kgo.SeedBrokers(config.Brokers...),
		kgo.ClientID(config.ClientID),
		kgo.ConsumerGroup(config.Group),
		kgo.ConsumeTopics(topics...),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
		kgo.DisableAutoCommit(),
		kgo.BlockRebalanceOnPoll(),
		kgo.FetchMaxWait(config.FetchMaxWait),
		kgo.FetchMinBytes(floor),
		kgo.AdjustFetchOffsetsFn(consumer.rebuild),
		kgo.OnPartitionsAssigned(func(_ context.Context, _ *kgo.Client, assigned map[string][]int32) {
			consumer.took(assigned)
		}),
		kgo.OnPartitionsRevoked(func(_ context.Context, _ *kgo.Client, revoked map[string][]int32) {
			consumer.gave(revoked)
		}),
		kgo.OnPartitionsLost(func(_ context.Context, _ *kgo.Client, lost map[string][]int32) {
			consumer.lost(lost)
		}),
	}, secured...)...)
	if err != nil {
		return nil, fmt.Errorf("create backbone consumer: %w", err)
	}

	consumer.client = client
	consumer.commitOffsets = consumer.commitAhead
	consumer.leave = client.LeaveGroupContext
	consumer.endOffsets = offsetLister{Client: kadm.NewClient(client), client: client}
	for _, topic := range topics {
		consumer.metrics.reading(topic)
	}
	return consumer, nil
}

// Commit only after delivery so crashes replay the batch. A commit the group
// refuses because it no longer knows this member's session, or has moved past
// its generation, is a batch lost rather than a failure: the client rejoins on
// its own and never commits the batch for a partition it stopped holding, so
// whoever reads that partition next reads the batch again.
func (c *Consumer) Consume(ctx context.Context, deliver Deliver) error {
	monitorCtx, stopMonitor := context.WithCancel(ctx)
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		c.monitorLag(monitorCtx)
	}()
	defer func() {
		stopMonitor()
		<-monitorDone
	}()

	polling, interrupt := context.WithCancel(ctx)
	defer interrupt()
	c.mu.Lock()
	c.interrupt = interrupt
	c.mu.Unlock()

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := c.refused(); err != nil {
			return err
		}

		fetches := c.client.PollRecords(polling, c.maxRecords)
		if fetches.IsClientClosed() {
			return errors.New("the backbone consumer was closed")
		}
		if err := c.refused(); err != nil {
			c.client.AllowRebalance()
			return err
		}
		if err := ctx.Err(); err != nil {
			c.client.AllowRebalance()
			return err
		}

		c.report(fetches)
		records := collect(fetches)

		if len(records) > 0 {
			if err := deliver(ctx, records); err != nil {
				c.client.AllowRebalance()
				return err
			}
			committed, err := c.settle(ctx)
			if err != nil {
				c.client.AllowRebalance()
				return err
			}
			if committed {
				c.metrics.committed(fetches, time.Now())
			}
		}
		c.client.AllowRebalance()
	}
}

// The batch is durable before this runs, so a stopping process still advances
// past what it finished. Cancelling the commit with the rest of the process
// would replay work that was already decided on every deployment. franz-go
// gives a commit up when it looks for the group's coordinator twice in a row on
// a broker that is gone, as one broker of three dying makes it do, and when a
// connection is closed before anything answers, as a proxy in front of a broker
// still starting does, so a commit that reached no broker is made again within
// the budget franz-go gives it.
func (c *Consumer) commit(ctx context.Context) error {
	err := commitAgain(ctx, c.commitOffsets, unreachedCommitBudget, unreachedCommitPause)
	if err == nil || ctx.Err() == nil {
		return err
	}
	stopping, cancel := context.WithTimeout(context.WithoutCancel(ctx), commitOnStopBudget)
	defer cancel()
	return commitAgain(stopping, c.commitOffsets, commitOnStopBudget, unreachedCommitPause)
}

func (c *Consumer) settle(ctx context.Context) (bool, error) {
	err := c.commit(ctx)
	if err == nil {
		return true, nil
	}
	if reason, lost := membershipLost(err); lost {
		c.metrics.lostBatch(reason)
		c.logger.Warn("batch_lost",
			slog.String("topic", strings.Join(c.topics, ", ")),
			slog.String("reason", reason),
		)
		return false, nil
	}
	c.metrics.commitFailed()
	return false, fmt.Errorf("commit the group position on %s: %w", strings.Join(c.topics, ", "), err)
}

func membershipLost(err error) (string, bool) {
	switch {
	case errors.Is(err, kerr.UnknownMemberID):
		return lostUnknownMember, true
	case errors.Is(err, kerr.IllegalGeneration):
		return lostGeneration, true
	}
	return "", false
}

func commitAgain(ctx context.Context, commit func(context.Context) error, within, pause time.Duration) error {
	giveUp := time.Now().Add(within)
	for {
		err := commit(ctx)
		if err == nil || !unreached(err) || time.Now().Add(pause).After(giveUp) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(pause):
		}
	}
}

func unreached(err error) bool {
	var dialing *net.OpError
	var closed *kgo.ErrFirstReadEOF
	return errors.As(err, &dialing) && dialing.Op == "dial" || errors.As(err, &closed)
}

func (c *Consumer) commitAhead(ctx context.Context) error {
	ahead := c.ahead(c.client.UncommittedOffsets())
	if len(ahead) == 0 {
		return nil
	}
	var failure error
	c.client.CommitOffsetsSync(ctx, ahead, func(_ *kgo.Client, _ *kmsg.OffsetCommitRequest, answer *kmsg.OffsetCommitResponse, err error) {
		if err != nil {
			failure = err
			return
		}
		for _, topic := range answer.Topics {
			for _, partition := range topic.Partitions {
				if refused := kerr.ErrorForCode(partition.ErrorCode); refused != nil {
					failure = refused
					return
				}
			}
		}
	})
	return failure
}

func collect(fetches kgo.Fetches) []Record {
	total := fetches.NumRecords()
	if total == 0 {
		return nil
	}
	records := make([]Record, 0, total)
	fetches.EachRecord(func(record *kgo.Record) {
		records = append(records, Record{
			Topic:     record.Topic,
			Partition: record.Partition,
			Offset:    record.Offset,
			Key:       record.Key,
			Value:     record.Value,
			Timestamp: record.Timestamp,
		})
	})
	return records
}

// Fetch errors are counted while franz-go performs its own retries. The end of
// a group session reaches the poll as a fetch of no topic, and is not one: the
// group's own hook has heard why it ended, and the partitions it took are
// counted as lost when they are handed back.
func (c *Consumer) report(fetches kgo.Fetches) {
	committed := c.client.CommittedOffsets()
	fetches.EachError(func(topic string, partition int32, err error) {
		if errors.Is(err, context.Canceled) || sessionEnded(err) {
			return
		}
		c.denials.observe(err)
		c.metrics.fetchFailed(topic, partition)
	})
	fetches.EachPartition(func(partition kgo.FetchTopicPartition) {
		if sessionEnded(partition.Err) {
			return
		}
		next := int64(-1)
		if partitions := committed[partition.Topic]; partitions != nil {
			if position, exists := partitions[partition.Partition]; exists {
				next = position.Offset
			}
		}
		if position, found := c.groupPosition(partition.Topic, partition.Partition); found {
			next = max(next, position)
		}
		c.metrics.observe(partition, next)
	})
}

func sessionEnded(err error) bool {
	var ended *kgo.ErrGroupSession
	return errors.As(err, &ended)
}

func (c *Consumer) monitorLag(ctx context.Context) {
	ticker := time.NewTicker(lagRefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			c.refreshLag(ctx)
			c.metrics.aged(time.Now())
		case <-ctx.Done():
			return
		}
	}
}

func (c *Consumer) refreshLag(ctx context.Context) {
	var tracked []string
	for _, topic := range c.topics {
		if c.metrics.tracks(topic) {
			tracked = append(tracked, topic)
		}
	}
	if len(tracked) == 0 {
		return
	}
	refreshCtx, cancel := context.WithTimeout(ctx, lagRefreshTimeout)
	defer cancel()

	offsets, err := c.endOffsets.ListEndOffsets(refreshCtx, tracked...)
	failed := map[string]bool{}
	offsets.Each(func(offset kadm.ListedOffset) {
		if offset.Err != nil || offset.Offset < 0 {
			failed[offset.Topic] = true
			return
		}
		c.metrics.refresh(offset.Topic, offset.Partition, offset.Offset)
	})
	if ctx.Err() != nil {
		return
	}
	for _, topic := range tracked {
		if err != nil || failed[topic] {
			c.metrics.lagRefreshFailed(topic)
		}
	}
}

func (c *Consumer) Ping(ctx context.Context) error {
	if err := reach(ctx, c.client); err != nil {
		return fmt.Errorf("reach the backbone: %w", named(err))
	}
	return nil
}

func (c *Consumer) Close() {
	leaving, cancel := context.WithTimeout(context.Background(), leaveBudget)
	defer cancel()
	_ = c.leave(leaving)
	c.client.Close()
}
