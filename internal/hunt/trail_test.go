package hunt_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/hunt"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
)

type heard struct {
	mu      sync.Mutex
	records []audit.Record
	refused error
}

func (h *heard) Publish(_ context.Context, records ...audit.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.refused != nil {
		return h.refused
	}
	h.records = append(h.records, records...)
	return nil
}

func (h *heard) events(t *testing.T) []*auditv1.Event {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	events := make([]*auditv1.Event, 0, len(h.records))
	for _, record := range h.records {
		var held auditv1.Event
		if err := proto.Unmarshal(record.Event, &held); err != nil {
			t.Fatal(err)
		}
		if err := audit.Validate(&held); err != nil {
			t.Fatalf("published an event the audit writer would quarantine: %v", err)
		}
		if record.Chain != held.GetTenantId() {
			t.Fatalf("an event naming %q went out on chain %q", held.GetTenantId(), record.Chain)
		}
		events = append(events, &held)
	}
	return events
}

var asking = time.Date(2026, time.November, 29, 10, 0, 0, 0, time.UTC)

func recording(t *testing.T, dataset hunt.Dataset, trail *heard, options hunt.HandlerOptions) *hunt.Handler {
	t.Helper()
	options.Capacity = capacity(t, 8)
	options.Trail = trail
	options.Metrics = hunt.NewMetrics(metrics.New("recording"))
	options.MaxBodyBytes = 4 << 10
	options.Now = func() time.Time { return asking }
	built, err := hunt.NewHandler(dataset, options)
	if err != nil {
		t.Fatalf("build the %s handler: %v", dataset, err)
	}
	return built
}

func put(t *testing.T, path, caller string, body proto.Message) *http.Request {
	t.Helper()
	encoded, err := proto.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(encoded))
	request.Header.Set("Content-Type", hunt.ContentType)
	request.RemoteAddr = "192.0.2.10:51234"
	request.TLS = verified(certificate(caller, nil))
	return request
}
