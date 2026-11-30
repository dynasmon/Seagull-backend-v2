package control_test

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/authz"
	"github.com/dynasmon/Seagull-backend-v2/internal/control"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/ratelimit"
	agentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/agent/v1"
	alertv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/alert/v1"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
	controlv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/control/v1"
)

func onlyEvent(t *testing.T, h *harness) *auditv1.Event {
	t.Helper()
	events := h.outbox.events(t)
	if len(events) != 1 {
		t.Fatalf("the outbox holds %d records, wanted one: %v", len(events), events)
	}
	return events[0]
}

func TestARequestThePolicyRefusesIsRecordedWithWhatItAskedFor(t *testing.T) {
	h := newHarness(t, nil)
	handler := alerts(t, h, newStubAlerts())
	analyst := session(t, handler, "dev-analyst")
	h.outbox.held = nil

	recorder := call(t, handler, http.MethodPost, "/v1/alerts/"+raised+"/transition", "dev-analyst", analyst,
		&alertv1.TransitionRequest{To: alertv1.State_STATE_ACKNOWLEDGED})
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("an analyst moving an alert was answered %d", recorder.Code)
	}

	denied := onlyEvent(t, h)
	switch {
	case denied.GetAction() != auditv1.Event_ACTION_PERMISSION_DENIED,
		denied.GetOutcome() != auditv1.Event_OUTCOME_DENIED,
		denied.GetCode() != control.CodeForbidden,
		denied.GetActor().GetSubject() != "dev-analyst",
		denied.GetActor().GetSessionId() == "",
		denied.GetTarget().GetResource() != controlv1.Resource_RESOURCE_ALERTS,
		denied.GetTarget().GetId() != raised,
		denied.GetTenantId() != "",
		denied.GetOrigin().GetComponent() != control.Component:
		t.Fatalf("the refusal was recorded as %v", denied)
	}
}

func TestACallerThePolicyBindsNothingIsRecordedAsRefusedASession(t *testing.T) {
	h := newHarness(t, nil)
	handler := routes(t, h)

	recorder := call(t, handler, http.MethodPost, control.SessionPath, "dev-stranger", "", &controlv1.SessionRequest{})
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("an unbound caller was answered %d", recorder.Code)
	}
	refused := onlyEvent(t, h)
	if refused.GetAction() != auditv1.Event_ACTION_SESSION_REFUSED || refused.GetCode() != control.CodeNoGrant ||
		refused.GetActor().GetSubject() != "dev-stranger" || refused.GetTarget().GetResource() != controlv1.Resource_RESOURCE_SESSIONS {
		t.Fatalf("the refusal was recorded as %v", refused)
	}
}

func TestATokenThatExpiredIsRecordedWithTheSessionItCarried(t *testing.T) {
	h := newHarness(t, nil)
	handler := routes(t, h)
	expired, token, err := h.sessions.Open("dev-analyst", authz.Fingerprint(certificate("dev-analyst")), now.Add(-time.Hour), 0)
	if err != nil {
		t.Fatal(err)
	}

	if recorder := call(t, handler, http.MethodGet, control.SessionPath, "dev-analyst", token, nil); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("an expired session was answered %d", recorder.Code)
	}
	refused := onlyEvent(t, h)
	if refused.GetAction() != auditv1.Event_ACTION_SESSION_REFUSED || refused.GetCode() != control.CodeSessionExpired ||
		refused.GetTarget().GetId() != expired.ID() {
		t.Fatalf("the expired token was recorded as %v", refused)
	}
}

func TestWhatTheRateLimiterRefusesIsCountedAndNotRecorded(t *testing.T) {
	h := newHarness(t, ratelimit.NewLimiter(1.0/3600, 1, 16))
	handler := routes(t, h)

	call(t, handler, http.MethodGet, control.SessionPath, "dev-analyst", "", nil)
	h.outbox.held = nil
	if recorder := call(t, handler, http.MethodGet, control.SessionPath, "dev-analyst", "", nil); recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("a caller over its share was answered %d", recorder.Code)
	}
	if events := h.outbox.events(t); len(events) != 0 {
		t.Fatalf("a flood the limiter bounds was written to the outbox: %v", events)
	}
}

func TestARefusalThatCannotBeRecordedStillRefuses(t *testing.T) {
	h := newHarness(t, nil)
	handler := alerts(t, h, newStubAlerts())
	analyst := session(t, handler, "dev-analyst")
	h.outbox.unwritten = errors.New("the store went away")

	recorder := call(t, handler, http.MethodPost, "/v1/alerts/"+raised+"/transition", "dev-analyst", analyst,
		&alertv1.TransitionRequest{To: alertv1.State_STATE_ACKNOWLEDGED})
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("a refusal the outbox could not take was answered %d", recorder.Code)
	}
}

func TestASessionIsRecordedBeforeItsTokenIsHandedOut(t *testing.T) {
	h := newHarness(t, nil)
	handler := routes(t, h)

	recorder := call(t, handler, http.MethodPost, control.SessionPath, "dev-analyst", "", &controlv1.SessionRequest{})
	if recorder.Code != http.StatusCreated {
		t.Fatalf("opening a session answered %d", recorder.Code)
	}
	var opened controlv1.SessionResponse
	decode(t, recorder, &opened)
	recorded := onlyEvent(t, h)
	if recorded.GetAction() != auditv1.Event_ACTION_SESSION_OPENED || recorded.GetTarget().GetId() != opened.GetSession().GetId() ||
		recorded.GetActor().GetSubject() != "dev-analyst" || recorded.GetOutcome() != auditv1.Event_OUTCOME_SUCCEEDED {
		t.Fatalf("the session was recorded as %v", recorded)
	}

	h.outbox.unwritten = errors.New("the store went away")
	refused := call(t, handler, http.MethodPost, control.SessionPath, "dev-responder", "", &controlv1.SessionRequest{})
	if refused.Code != http.StatusServiceUnavailable {
		t.Fatalf("a session nobody could record was answered %d", refused.Code)
	}
	if held := h.sessions.Held("dev-responder"); len(held) != 0 {
		t.Fatalf("a session nobody recorded is still live: %v", held)
	}
}

func TestARevocationIsCarriedOutWhetherOrNotItCanBeRecorded(t *testing.T) {
	h := newHarness(t, nil)
	handler := routes(t, h)
	token := session(t, handler, "dev-analyst")
	held := h.sessions.Held("dev-analyst")[0]
	h.outbox.held = nil

	if recorder := call(t, handler, http.MethodDelete, control.SessionPath, "dev-analyst", token, &controlv1.RevocationRequest{}); recorder.Code != http.StatusOK {
		t.Fatalf("ending a session answered %d", recorder.Code)
	}
	revoked := onlyEvent(t, h)
	if revoked.GetAction() != auditv1.Event_ACTION_SESSION_REVOKED || revoked.GetTarget().GetId() != held.ID {
		t.Fatalf("the revocation was recorded as %v", revoked)
	}

	again := session(t, handler, "dev-analyst")
	h.outbox.unwritten = errors.New("the store went away")
	if recorder := call(t, handler, http.MethodDelete, control.SessionPath, "dev-analyst", again, &controlv1.RevocationRequest{}); recorder.Code != http.StatusOK {
		t.Fatalf("a revocation the outbox could not take was answered %d", recorder.Code)
	}
	if live := h.sessions.Held("dev-analyst"); len(live) != 0 {
		t.Fatal("a revocation was held back by the audit store")
	}
}

func TestARefusalAboutATenantTheCallerHoldsIsOnThatTenantsChain(t *testing.T) {
	h := newHarness(t, nil)
	store := newStubAlerts()
	store.held[raised].Assignee = "dev-admin"
	handler := alerts(t, h, store)
	responder := session(t, handler, "dev-responder")
	h.outbox.held = nil

	recorder := call(t, handler, http.MethodPost, "/v1/alerts/"+raised+"/transition", "dev-responder", responder,
		&alertv1.TransitionRequest{To: alertv1.State_STATE_ACKNOWLEDGED})
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("moving an alert another holds answered %d", recorder.Code)
	}
	denied := onlyEvent(t, h)
	if denied.GetTenantId() != "default" || denied.GetCode() != control.CodeHeldByAnother || denied.GetTarget().GetId() != raised {
		t.Fatalf("the refusal was recorded as %v", denied)
	}
}

func TestARefusalAboutATenantTheCallerDoesNotHoldIsOnThePlatformsChain(t *testing.T) {
	h := newHarness(t, nil)
	handler := routes(t, h)
	admin := session(t, handler, "globex-admin")
	h.outbox.held = nil

	recorder := call(t, handler, http.MethodPost, control.AgentsPath, "globex-admin", admin,
		&agentv1.Registration{AgentId: "web-09", TenantId: "invented-by-the-caller"})
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("registering into a tenant the caller does not hold answered %d", recorder.Code)
	}
	denied := onlyEvent(t, h)
	if denied.GetTenantId() != "" || denied.GetAction() != auditv1.Event_ACTION_PERMISSION_DENIED || denied.GetTarget().GetId() != "web-09" {
		t.Fatalf("a caller named a chain into the trail: %v", denied)
	}
}

func TestAMoveCarriesWhoAskedWhereAndWhyToTheStoreThatRecordsIt(t *testing.T) {
	h := newHarness(t, nil)
	store := newStubAlerts()
	handler := alerts(t, h, store)
	responder := session(t, handler, "dev-responder")

	recorder := call(t, handler, http.MethodPost, "/v1/alerts/"+raised+"/transition", "dev-responder", responder,
		&alertv1.TransitionRequest{To: alertv1.State_STATE_ACKNOWLEDGED, Note: "looking"})
	if recorder.Code != http.StatusOK {
		t.Fatalf("a responder moving an alert answered %d: %s", recorder.Code, recorder.Body)
	}
	if len(store.drafts) != 1 {
		t.Fatalf("the store was handed %d drafts", len(store.drafts))
	}
	draft := store.drafts[0]
	switch {
	case draft.Action != auditv1.Event_ACTION_ALERT_MOVED,
		draft.Resource != controlv1.Resource_RESOURCE_ALERTS,
		draft.Target != raised,
		draft.Reason != "looking",
		draft.Actor.Subject != "dev-responder",
		draft.Actor.Session == "",
		draft.Origin.Component != control.Component,
		draft.At.IsZero():
		t.Fatalf("the store was handed %+v", draft)
	}
	if _, err := draft.Succeeded(); err != nil {
		t.Fatalf("the store could not record what it was handed: %v", err)
	}
}

func TestARenewalIsRecordedAsTheAgentsOwnAct(t *testing.T) {
	held := newStubAgents()
	active(t, held, "web-01")
	handler := renewals(t, held, nil)

	recorder := call(t, handler, http.MethodPost, control.RenewalPath, "web-01", "",
		&agentv1.RenewalRequest{CsrPem: signingRequest(t, "web-01")})
	if recorder.Code != http.StatusCreated {
		t.Fatalf("renewing answered %d: %s", recorder.Code, recorder.Body)
	}
	if len(held.drafts) != 1 {
		t.Fatalf("the registry was handed %d drafts", len(held.drafts))
	}
	draft := held.drafts[0]
	if draft.Action != auditv1.Event_ACTION_AGENT_RENEWED || draft.Actor.Kind != auditv1.Event_Actor_KIND_AGENT ||
		draft.Actor.Subject != "web-01" || draft.Target != "web-01" {
		t.Fatalf("the renewal was handed to the registry as %+v", draft)
	}
}
