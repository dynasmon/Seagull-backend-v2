package ingest_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/agentidentity"
	"github.com/dynasmon/Seagull-backend-v2/internal/ingest"
)

func TestAnAgentHangingUpLeavesThePublishOfItsBatchToTheBudget(t *testing.T) {
	opened := gated(t, bindingRoster(map[string]agentidentity.Held{"web-01": {}}), 16)
	publishing, release := make(chan context.Context, 1), make(chan struct{})
	opened.events.during = func(ctx context.Context) {
		publishing <- ctx
		<-release
	}

	sent, hangUp := context.WithCancel(context.Background())
	defer hangUp()
	request := httptest.NewRequestWithContext(sent, http.MethodPost, ingest.EventsPath, bytes.NewReader(freshEvents(t)))
	request.Header.Set("Content-Type", ingest.ContentType)
	request.TLS = inForceLeaf.presentedBy("web-01")
	recorder := httptest.NewRecorder()
	served := make(chan struct{})
	go func() {
		defer close(served)
		opened.routes.ServeHTTP(recorder, request)
	}()

	publish := <-publishing
	hangUp()
	cut := false
	select {
	case <-publish.Done():
		cut = true
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-served

	if cut {
		t.Fatalf("the agent hanging up cut the publish of its batch: %v", context.Cause(publish))
	}
	if _, bounded := publish.Deadline(); !bounded {
		t.Fatal("the publish of a batch is not bounded by the gateway's budget")
	}
	if published := opened.events.last(); recorder.Code != http.StatusOK || len(published) != 1 {
		t.Fatalf("a batch whose agent hung up was answered %d with %d events published", recorder.Code, len(published))
	}
}
