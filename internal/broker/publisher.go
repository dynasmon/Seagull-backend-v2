package broker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"

	"github.com/dynasmon/Seagull-backend-v2/internal/event"
	eventv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/event/v1"
)

const (
	contentType = "application/x-protobuf"
	schemaName  = "seagull.event.v1.Event"
)

var schemaVersion = strconv.Itoa(event.SchemaVersion)

type Config struct {
	Brokers          []string
	Topic            string
	MaxMessageBytes  int32
	ClientID         string
	Security         Security
	MaxBufferedBytes int64
}

type Publisher struct {
	client *kgo.Client
	topic  string
}

// Records are acknowledged by every in-sync replica before a produce returns,
// and the producer is idempotent: an agent is told its batch is durable only
// once the backbone owns it. A batch is never larger than its topic carries,
// and a ceiling the client chose for itself would refuse a record the topic
// takes, or build a batch the topic refuses; a bound on the bytes it holds is
// never below one such batch, or a record the topic takes would fail outright.
func newProducerClient(config Config, extra ...kgo.Opt) (*kgo.Client, error) {
	if len(config.Brokers) == 0 {
		return nil, errors.New("the backbone needs at least one broker address")
	}
	if config.Topic == "" {
		return nil, errors.New("the backbone needs a topic")
	}
	if config.MaxMessageBytes < 1 {
		return nil, fmt.Errorf("publishing to %s needs the largest record batch it carries", config.Topic)
	}

	secured, err := config.Security.options()
	if err != nil {
		return nil, err
	}

	var held []kgo.Opt
	if config.MaxBufferedBytes > 0 {
		held = append(held, kgo.MaxBufferedBytes(int(max(config.MaxBufferedBytes, int64(config.MaxMessageBytes)))))
	}

	client, err := kgo.NewClient(slices.Concat([]kgo.Opt{
		kgo.SeedBrokers(config.Brokers...),
		kgo.ClientID(config.ClientID),
		kgo.RequiredAcks(kgo.AllISRAcks()),
		kgo.ProducerBatchMaxBytes(config.MaxMessageBytes),
		kgo.ProducerBatchCompression(kgo.ZstdCompression(), kgo.NoCompression()),
		kgo.ProducerLinger(5 * time.Millisecond),
		kgo.MaxBufferedRecords(200_000),
		kgo.RecordRetries(3),
	}, held, secured, extra)...)
	if err != nil {
		return nil, fmt.Errorf("create backbone client: %w", err)
	}
	return client, nil
}

// An agent waits on the gateway for its batch, so what an agent sends is made
// durable within the gateway's publish budget or refused (ADR 1), and a produce
// request a broker has not answered is failed at that budget, not awaited. The
// broker may still have written it, so a batch the agent sends again can land
// twice, which every stream an agent sends absorbs by its records' identities.
// A request carries many agents' batches and is cut by the context of its first,
// so that context ends at the budget alone, never at an agent hanging up.
func newAdmissionClient(config Config) (*kgo.Client, error) {
	return newProducerClient(config, kgo.AllowIdempotentProduceCancellation())
}

type producing interface {
	Produce(context.Context, *kgo.Record, func(*kgo.Record, error))
}

// A producer looks at a buffered record's context only when it next tries a
// broker, so one refusing connections would hold the caller past its context
// for as long as each attempt takes. A publish an agent waits on ends at its
// context instead, and what it gave up stays with the producer to fail or deliver.
func produceWithin(ctx context.Context, client producing, records ...*kgo.Record) error {
	answers := make(chan error, len(records))
	for _, record := range records {
		client.Produce(ctx, record, func(_ *kgo.Record, err error) { answers <- err })
	}
	var first error
	for range records {
		select {
		case err := <-answers:
			if err != nil && first == nil {
				first = err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return first
}

func NewPublisher(config Config) (*Publisher, error) {
	client, err := newAdmissionClient(config)
	if err != nil {
		return nil, err
	}
	return &Publisher{client: client, topic: config.Topic}, nil
}

func (p *Publisher) PublishEvents(ctx context.Context, events []*eventv1.Event) error {
	if len(events) == 0 {
		return nil
	}

	records, err := encode(p.topic, events)
	if err != nil {
		return err
	}

	if err := produceWithin(ctx, p.client, records...); err != nil {
		return fmt.Errorf("publish to %s: %w", p.topic, err)
	}
	return nil
}

func encode(topic string, events []*eventv1.Event) ([]*kgo.Record, error) {
	records := make([]*kgo.Record, 0, len(events))
	for _, record := range events {
		encoded, err := proto.Marshal(record)
		if err != nil {
			return nil, fmt.Errorf("encode event %s: %w", record.GetEventId(), err)
		}
		records = append(records, &kgo.Record{
			Topic: topic,
			Key:   []byte(record.GetOrigin().GetAgentId()),
			Value: encoded,
			Headers: []kgo.RecordHeader{
				{Key: "content-type", Value: []byte(contentType)},
				{Key: "schema", Value: []byte(schemaName)},
				{Key: "schema-version", Value: []byte(schemaVersion)},
			},
		})
	}
	return records, nil
}

func (p *Publisher) Ping(ctx context.Context) error {
	if err := reach(ctx, p.client); err != nil {
		return fmt.Errorf("reach the backbone: %w", named(err))
	}
	return nil
}

func (p *Publisher) Close() { p.client.Close() }
