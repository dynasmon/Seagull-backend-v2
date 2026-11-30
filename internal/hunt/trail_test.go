package hunt_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/hunt"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
	controlv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/control/v1"
	detectionv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/detection/v1"
	huntv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/hunt/v1"
	inventoryv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/inventory/v1"
	vulnerabilityv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/vulnerability/v1"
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

func TestAHuntIsRecordedOnTheChainOfEveryTenantItWasAskedWithin(t *testing.T) {
	trail := &heard{}
	source := &store{detections: []*detectionv1.Detection{{DetectionId: "dddd", EventTime: timestamppb.New(day)}}}
	handler := recording(t, hunt.Detections, trail, hunt.HandlerOptions{Grants: policy(t), Hunter: hunter(t, source)})

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, put(t, hunt.DetectionsPath, "auditor-01", asked(nil)))
	if recorder.Code != http.StatusOK {
		t.Fatalf("answered %d: %s", recorder.Code, recorder.Body)
	}

	events := trail.events(t)
	var chains []string
	for _, recorded := range events {
		chains = append(chains, recorded.GetTenantId())
		switch {
		case recorded.GetAction() != auditv1.Event_ACTION_QUESTION_ASKED,
			recorded.GetActor().GetSubject() != "auditor-01",
			recorded.GetActor().GetKind() != auditv1.Event_Actor_KIND_OPERATOR,
			recorded.GetOrigin().GetComponent() != hunt.Component,
			recorded.GetOrigin().GetAddress() != "192.0.2.10:51234",
			recorded.GetTarget().GetResource() != controlv1.Resource_RESOURCE_DETECTIONS,
			recorded.GetQuestion().GetDataset() != string(hunt.Detections):
			t.Fatalf("recorded the question as %v", recorded)
		}
		if !proto.Equal(recorded.GetQuestion().GetRange(), window(time.Hour)) {
			t.Fatalf("recorded the window as %v", recorded.GetQuestion().GetRange())
		}
	}
	slices.Sort(chains)
	if !slices.Equal(chains, []string{"acme", "globex"}) {
		t.Fatalf("recorded on chains %q, and the question was asked within acme and globex", chains)
	}
	if events[0].GetEventId() == events[1].GetEventId() {
		t.Fatal("one question was recorded as one event on two chains")
	}
}

func TestAQuestionTheBackboneDidNotTakeIsNotAnswered(t *testing.T) {
	trail := &heard{refused: errors.New("the backbone is away")}
	source := &store{detections: []*detectionv1.Detection{{DetectionId: "dddd", EventTime: timestamppb.New(day)}}}
	handler := recording(t, hunt.Detections, trail, hunt.HandlerOptions{Grants: policy(t), Hunter: hunter(t, source)})

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, put(t, hunt.DetectionsPath, "auditor-01", asked(nil)))

	if recorder.Code != http.StatusServiceUnavailable || recorder.Header().Get("Retry-After") == "" {
		t.Fatalf("a question nobody recorded was answered %d", recorder.Code)
	}
	if bytes.Contains(recorder.Body.Bytes(), []byte("dddd")) {
		t.Fatal("the answer to a question nobody recorded left the process")
	}
	var refusal huntv1.Refusal
	answered(t, recorder, &refusal)
	if refusal.GetCode() != hunt.CodeUnrecorded {
		t.Fatalf("refused as %q", refusal.GetCode())
	}
}

func TestAQuestionThePolicyRefusesIsRecordedAsDenied(t *testing.T) {
	trail := &heard{}
	handler := recording(t, hunt.Events, trail, hunt.HandlerOptions{Grants: policy(t), Hunter: hunter(t, &store{})})

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, put(t, hunt.EventsPath, "auditor-01", asked(nil)))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("a caller who may not read events was answered %d", recorder.Code)
	}

	events := trail.events(t)
	if len(events) != 1 {
		t.Fatalf("recorded %d events for one refusal", len(events))
	}
	denied := events[0]
	if denied.GetAction() != auditv1.Event_ACTION_PERMISSION_DENIED || denied.GetOutcome() != auditv1.Event_OUTCOME_DENIED ||
		denied.GetCode() != hunt.CodeForbidden || denied.GetTenantId() != "" || denied.GetActor().GetSubject() != "auditor-01" {
		t.Fatalf("recorded the refusal as %v", denied)
	}
}

func TestARefusalTheBackboneDidNotTakeStillRefuses(t *testing.T) {
	trail := &heard{refused: errors.New("the backbone is away")}
	handler := recording(t, hunt.Events, trail, hunt.HandlerOptions{Grants: policy(t), Hunter: hunter(t, &store{})})

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, put(t, hunt.EventsPath, "auditor-01", asked(nil)))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("a refusal nobody recorded was answered %d", recorder.Code)
	}
}

func TestAQuestionTheReadPlaneWouldNotAskIsNotRecorded(t *testing.T) {
	trail := &heard{}
	handler := recording(t, hunt.Events, trail, hunt.HandlerOptions{Grants: policy(t), Hunter: hunter(t, &store{})})

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, put(t, hunt.EventsPath, "analyst-01", &huntv1.Query{}))
	if recorder.Code != http.StatusUnprocessableEntity {
		t.Fatalf("a question with no window was answered %d", recorder.Code)
	}
	if len(trail.events(t)) != 0 {
		t.Fatal("recorded a question the store was never asked")
	}
}

func TestAListingIsRecordedAsOfTheInstantItWasAsked(t *testing.T) {
	trail := &heard{}
	handler := recording(t, hunt.Assets, trail, hunt.HandlerOptions{Grants: keepers(t), Lister: lister(t, &shelf{})})

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, put(t, hunt.AssetsPath, "keeper-02", &inventoryv1.AssetQuery{}))
	if recorder.Code != http.StatusOK {
		t.Fatalf("answered %d: %s", recorder.Code, recorder.Body)
	}
	events := trail.events(t)
	if len(events) != 1 || events[0].GetTenantId() != "acme" {
		t.Fatalf("recorded %v", events)
	}
	question := events[0].GetQuestion()
	if question.GetDataset() != string(hunt.Assets) || !question.GetRange().GetStart().AsTime().Equal(asking) ||
		!question.GetRange().GetEnd().AsTime().Equal(asking) || events[0].GetTarget().GetResource() != controlv1.Resource_RESOURCE_INVENTORY {
		t.Fatalf("recorded the listing as %v", events[0])
	}
}

func TestAnAdvisoryQuestionIsRecordedOnThePlatformsChain(t *testing.T) {
	trail := &heard{}
	handler := recording(t, hunt.Advisories, trail, hunt.HandlerOptions{Grants: keepers(t), Lister: lister(t, &shelf{})})

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, put(t, hunt.AdvisoriesPath, "keeper-01", &vulnerabilityv1.AdvisoryQuery{
		Question: &vulnerabilityv1.AdvisoryQuery_Advisory{Advisory: &vulnerabilityv1.AdvisoryName{Source: "osv", Id: "DSA-5532-1"}},
	}))
	if recorder.Code != http.StatusOK {
		t.Fatalf("answered %d: %s", recorder.Code, recorder.Body)
	}
	events := trail.events(t)
	if len(events) != 1 || events[0].GetTenantId() != "" {
		t.Fatalf("recorded an advisory question as %v", events)
	}
}
