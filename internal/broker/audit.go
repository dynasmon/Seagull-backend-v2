package broker

import (
	"context"
	"fmt"

	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
)

const auditSchema = "seagull.audit.v1.Event"

type Audit struct {
	client *kgo.Client
	topic  string
}

func NewAudit(config Config) (*Audit, error) {
	client, err := newProducerClient(config)
	if err != nil {
		return nil, err
	}
	return &Audit{client: client, topic: config.Topic}, nil
}

// Keyed by the chain, so one chain is one partition in the order its events
// were published; the platform's chain is the empty key, which is hashed like
// any other and never spread across partitions as an absent key would be.
func (a *Audit) Publish(ctx context.Context, records ...audit.Record) error {
	if len(records) == 0 {
		return nil
	}
	produced := make([]*kgo.Record, 0, len(records))
	for _, recorded := range records {
		produced = append(produced, auditRecord(a.topic, recorded))
	}
	if err := a.client.ProduceSync(ctx, produced...).FirstErr(); err != nil {
		return fmt.Errorf("publish to %s: %w", a.topic, err)
	}
	return nil
}

func auditRecord(topic string, recorded audit.Record) *kgo.Record {
	return &kgo.Record{
		Topic: topic,
		Key:   append([]byte{}, recorded.Chain...),
		Value: recorded.Event,
		Headers: []kgo.RecordHeader{
			{Key: "content-type", Value: []byte(contentType)},
			{Key: "schema", Value: []byte(auditSchema)},
		},
	}
}

func (a *Audit) Ping(ctx context.Context) error {
	if err := reach(ctx, a.client); err != nil {
		return fmt.Errorf("reach the backbone: %w", named(err))
	}
	return nil
}

func (a *Audit) Close() { a.client.Close() }

func (a *Audit) VerifyTopics(ctx context.Context, topics ...Topic) ([]string, error) {
	return verifyTopics(ctx, a.client, topics)
}
