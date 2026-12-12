package broker

import (
	"context"
	"errors"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
)

// franz-go's own Ping asks one broker at a time and gives up on the first that
// outlasts the budget, so one hung broker failed the readiness of a process
// another broker would have answered. Every broker of the cluster is asked at
// once, then every seed if none of them answered and the budget remains.
func reach(ctx context.Context, client *kgo.Client) error {
	if known := client.DiscoveredBrokers(); len(known) > 0 {
		if err := reachAny(ctx, known); err == nil || ctx.Err() != nil {
			return err
		}
	}
	return reachAny(ctx, client.SeedBrokers())
}

func reachAny(ctx context.Context, brokers []*kgo.Broker) error {
	if len(brokers) == 0 {
		return errors.New("the backbone client knows no broker to ask")
	}
	asking, stop := context.WithCancel(ctx)
	defer stop()

	answers := make(chan error, len(brokers))
	for _, broker := range brokers {
		go func() {
			request := kmsg.NewPtrMetadataRequest()
			request.Topics = []kmsg.MetadataRequestTopic{}
			_, err := broker.Request(asking, request)
			answers <- err
		}()
	}

	failures := make([]error, 0, len(brokers))
	for range brokers {
		select {
		case err := <-answers:
			if err == nil {
				return nil
			}
			failures = append(failures, err)
		case <-ctx.Done():
			return errors.Join(append(failures, ctx.Err())...)
		}
	}
	return errors.Join(failures...)
}
