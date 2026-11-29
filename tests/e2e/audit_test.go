package e2e_test

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
)

type keptOutbox struct {
	mu      sync.Mutex
	held    []audit.Record
	derived map[string]bool
}

func (k *keptOutbox) Record(_ context.Context, records ...audit.Record) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.held = append(k.held, records...)
	return nil
}

func (k *keptOutbox) Derive(ctx context.Context, records ...audit.Record) (int, error) {
	k.mu.Lock()
	if k.derived == nil {
		k.derived = map[string]bool{}
	}
	var fresh []audit.Record
	for _, record := range records {
		if !k.derived[record.EventID] {
			k.derived[record.EventID] = true
			fresh = append(fresh, record)
		}
	}
	k.mu.Unlock()
	return len(fresh), k.Record(ctx, fresh...)
}

func (k *keptOutbox) Outstanding(_ context.Context, limit int) ([]audit.Record, int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.held[:min(limit, len(k.held))]), len(k.held), nil
}

func (k *keptOutbox) Announced(_ context.Context, ids []string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.held = slices.DeleteFunc(k.held, func(held audit.Record) bool { return slices.Contains(ids, held.EventID) })
	return nil
}

type auditedTopic struct {
	mu        sync.Mutex
	published []audit.Record
}

func (a *auditedTopic) Publish(_ context.Context, records ...audit.Record) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.published = append(a.published, records...)
	return nil
}

func (a *auditedTopic) events(t *testing.T) []*auditv1.Event {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	events := make([]*auditv1.Event, 0, len(a.published))
	for _, record := range a.published {
		var held auditv1.Event
		if err := proto.Unmarshal(record.Event, &held); err != nil {
			t.Fatal(err)
		}
		if err := audit.Validate(&held); err != nil {
			t.Fatalf("published an event the audit writer would quarantine: %v", err)
		}
		if record.Chain != held.GetTenantId() {
			t.Fatalf("event %s went out on chain %q and names tenant %q", record.EventID, record.Chain, held.GetTenantId())
		}
		events = append(events, &held)
	}
	return events
}

func (a *auditedTopic) eventually(t *testing.T, wanted int) []*auditv1.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if events := a.events(t); len(events) >= wanted || time.Now().After(deadline) {
			return events
		}
		time.Sleep(20 * time.Millisecond)
	}
}
