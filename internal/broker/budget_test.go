package broker

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"

	platformmetrics "github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
)

func TestOnlyWhatAnAgentWaitsOnIsGivenUpWhileABrokerHoldsIt(t *testing.T) {
	config := Config{Brokers: []string{"127.0.0.1:9"}, Topic: "held", MaxMessageBytes: 1 << 20, ClientID: "held"}
	built := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("build a producer: %v", err)
		}
	}

	events, err := NewPublisher(config)
	built(err)
	inventory, err := NewInventory(config)
	built(err)
	status, err := NewStatus(config)
	built(err)
	assessments, err := NewAssessments(config)
	built(err)
	beacons, err := NewBeacons(config)
	built(err)
	refusals, err := NewRefusals(config)
	built(err)
	admissions, err := NewAgents(config)
	built(err)
	audit, err := NewAudit(config)
	built(err)
	rulesets, err := NewRulesets(config)
	built(err)
	advisories, err := NewAdvisories(config)
	built(err)
	findings, err := NewFindings(config)
	built(err)
	agentFindings, err := NewAgentFindings(config)
	built(err)
	detections, err := NewDetections(config)
	built(err)
	quarantine, err := NewQuarantine(config, "source", NewConsumerMetrics(platformmetrics.New("held")))
	built(err)

	for _, producer := range []struct {
		name    string
		client  *kgo.Client
		givesUp bool
	}{
		{"events", events.client, true},
		{"inventory", inventory.client, true},
		{"status", status.client, true},
		{"assessments", assessments.client, true},
		{"beacons", beacons.client, false},
		{"refusals", refusals.client, false},
		{"admissions", admissions.client, false},
		{"audit", audit.client, false},
		{"rulesets", rulesets.client, false},
		{"advisories", advisories.client, false},
		{"vulnerability findings", findings.client, false},
		{"agent findings", agentFindings.client, false},
		{"detections", detections.client, false},
		{"quarantine", quarantine.client, false},
	} {
		t.Cleanup(producer.client.Close)
		givesUp, _ := producer.client.OptValue(kgo.AllowIdempotentProduceCancellation).(bool)
		switch {
		case producer.givesUp && !givesUp:
			t.Errorf("the %s producer waits on a broker holding its produce request past the budget of the agent waiting on it", producer.name)
		case !producer.givesUp && givesUp:
			t.Errorf("the %s producer gives up a produce request a broker may have written, so a failure its caller reads as unpublished may still land", producer.name)
		}
	}
}

type producerFunc func(context.Context, *kgo.Record, func(*kgo.Record, error))

func (f producerFunc) Produce(ctx context.Context, record *kgo.Record, promise func(*kgo.Record, error)) {
	f(ctx, record, promise)
}

func TestAPublishAnAgentWaitsOnEndsAtItsBudgetWhileTheBackboneHoldsItsRecords(t *testing.T) {
	var mu sync.Mutex
	var held []func(*kgo.Record, error)
	holding := producerFunc(func(_ context.Context, _ *kgo.Record, promise func(*kgo.Record, error)) {
		mu.Lock()
		defer mu.Unlock()
		held = append(held, promise)
	})
	answerLate := func() {
		mu.Lock()
		promises := held
		held = nil
		mu.Unlock()
		for _, promise := range promises {
			promise(nil, errors.New("the broker answered after the budget"))
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- produceWithin(ctx, holding, &kgo.Record{}, &kgo.Record{}) }()
	select {
	case err := <-ended:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a publish whose records the backbone held ended with %v, not with its budget", err)
		}
	case <-time.After(2 * time.Second):
		answerLate()
		<-ended
		t.Fatal("a publish whose records the backbone held was still waiting 2s past its budget")
	}

	answered := make(chan struct{})
	go func() {
		defer close(answered)
		answerLate()
	}()
	select {
	case <-answered:
	case <-time.After(2 * time.Second):
		t.Fatal("the backbone answering after the publish ended was kept waiting")
	}
}

func TestAPublishIsAnsweredWithWhatTheBackboneSaidOfItsRecords(t *testing.T) {
	refused := errors.New("the broker refused the record")
	for name, said := range map[string]struct {
		answers []error
		want    error
	}{
		"every record taken": {answers: []error{nil, nil, nil}},
		"one record refused": {answers: []error{nil, refused, nil}, want: refused},
	} {
		t.Run(name, func(t *testing.T) {
			next := 0
			answering := producerFunc(func(_ context.Context, record *kgo.Record, promise func(*kgo.Record, error)) {
				answer := said.answers[next]
				next++
				go promise(record, answer)
			})
			records := make([]*kgo.Record, len(said.answers))
			for n := range records {
				records[n] = &kgo.Record{}
			}
			if err := produceWithin(context.Background(), answering, records...); !errors.Is(err, said.want) {
				t.Fatalf("a publish the backbone answered %v ended with %v", said.answers, err)
			}
		})
	}
}

func TestWhatTheProducersOfAnAgentsBatchesHoldIsBoundedInBytes(t *testing.T) {
	for name, bound := range map[string]struct {
		given, held int64
	}{
		"the bound it is given":                      {given: 64 << 20, held: 64 << 20},
		"at least one batch of what its topic takes": {given: 1 << 10, held: 1 << 20},
	} {
		t.Run(name, func(t *testing.T) {
			config := Config{Brokers: []string{"127.0.0.1:9"}, Topic: "held", MaxMessageBytes: 1 << 20, ClientID: "held", MaxBufferedBytes: bound.given}
			events, err := NewPublisher(config)
			if err != nil {
				t.Fatal(err)
			}
			inventory, err := NewInventory(config)
			if err != nil {
				t.Fatal(err)
			}
			status, err := NewStatus(config)
			if err != nil {
				t.Fatal(err)
			}
			assessments, err := NewAssessments(config)
			if err != nil {
				t.Fatal(err)
			}
			for stream, client := range map[string]*kgo.Client{
				"events": events.client, "inventory": inventory.client, "status": status.client, "assessments": assessments.client,
			} {
				t.Cleanup(client.Close)
				if held, _ := client.OptValue(kgo.MaxBufferedBytes).(int64); held != bound.held {
					t.Errorf("the %s producer holds up to %d bytes, want %d", stream, held, bound.held)
				}
			}
		})
	}
}
