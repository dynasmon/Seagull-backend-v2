package control_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/control"
	"github.com/dynasmon/Seagull-backend-v2/internal/enrollment"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/httpx"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/ratelimit"
	agentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/agent/v1"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
)

// The tokens and what they enrolled, decided by the domain as the store
// decides it, so the listener is tested against the same rules.
type memoryTokens struct {
	mu       sync.Mutex
	held     map[enrollment.Digest]*agentv1.EnrollmentToken
	answered map[string]enrollment.Enrolled
	enrolled []enrollment.Enrolling
	outbox   *memoryOutbox
}

func (m *memoryTokens) written(draft audit.Draft) error {
	if m.outbox == nil {
		return nil
	}
	recorded, err := draft.Succeeded()
	if err != nil {
		return err
	}
	return m.outbox.Record(context.Background(), recorded)
}

func newMemoryTokens() *memoryTokens {
	return &memoryTokens{held: map[enrollment.Digest]*agentv1.EnrollmentToken{}, answered: map[string]enrollment.Enrolled{}}
}

func (m *memoryTokens) Mint(_ context.Context, minted enrollment.Minted, draft audit.Draft) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.held[minted.Digest] = proto.Clone(minted.Token).(*agentv1.EnrollmentToken)
	draft.Target = minted.Token.GetTokenId()
	return m.written(draft)
}

func (m *memoryTokens) Revoke(_ context.Context, id string, tenants []string, revocation enrollment.Revocation, draft audit.Draft) (*agentv1.EnrollmentToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for digest, token := range m.held {
		if token.GetTokenId() == id && slicesContain(tenants, token.GetTenantId()) {
			revoked, err := enrollment.Revoke(token, revocation)
			if err == nil {
				m.held[digest] = revoked
				err = m.written(draft)
			}
			return revoked, err
		}
	}
	return nil, enrollment.ErrUnknown
}

func (m *memoryTokens) Page(context.Context, *agentv1.EnrollmentTokenQuery, []string, time.Time) (*agentv1.EnrollmentTokenPage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	page := &agentv1.EnrollmentTokenPage{}
	for _, token := range m.held {
		page.Tokens = append(page.Tokens, token)
	}
	return page, nil
}

func (m *memoryTokens) Find(_ context.Context, secret enrollment.Digest) (*agentv1.EnrollmentToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if token, held := m.held[secret]; held {
		return proto.Clone(token).(*agentv1.EnrollmentToken), nil
	}
	return nil, enrollment.ErrUnknown
}

func (m *memoryTokens) Enroll(_ context.Context, asked enrollment.Enrolling) (enrollment.Enrolled, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	token, held := m.held[asked.Secret]
	if !held {
		return enrollment.Enrolled{}, enrollment.ErrUnknown
	}
	if err := enrollment.Usable(token, asked.At); err != nil {
		return enrollment.Enrolled{}, err
	}
	key := sha256.Sum256(asked.PublicKey)
	if again, answered := m.answered[token.GetTokenId()+string(key[:])]; answered {
		again.Again = true
		return again, nil
	}
	if enrollment.UsedUp(token) {
		return enrollment.Enrolled{}, enrollment.ErrUsedUp
	}
	token.Used++
	enrolled := enrollment.Enrolled{
		Token: token, CertificatePEM: asked.CertificatePEM,
		Agent: &agentv1.Agent{AgentId: asked.AgentID, TenantId: token.GetTenantId(), Identity: asked.Identity, State: agentv1.State_STATE_ACTIVE},
	}
	m.answered[token.GetTokenId()+string(key[:])] = enrolled
	m.enrolled = append(m.enrolled, asked)
	return enrolled, m.written(asked.Draft)
}

func slicesContain(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

// The authority is valid on the wall clock, so the platform's instant is read off
// it rather than the harness's.
func enrollmentOptions(t *testing.T, h *harness, tokens *memoryTokens, logged *bytes.Buffer, limiter *ratelimit.Limiter) control.ServerOptions {
	t.Helper()
	tokens.outbox = h.outbox
	signing, bundle := testAuthority(t)
	return control.ServerOptions{
		Trail: h.trail,
		Guard: h.guard, Sessions: h.sessions, Registry: h.registry,
		Rulesets: newStubRulesets(), Alerts: newStubAlerts(), Incidents: newStubIncidents(),
		Agents: newStubAgents(), Admissions: &stubAdmissions{}, Policies: newStubPolicies(nil),
		Dispositions: newStubDispositions(), EnrollmentTokens: tokens, EnrollmentLimiter: limiter,
		Authority: signing, TrustBundle: bundle, CertificateLife: time.Hour,
		Metrics: h.metrics, Logger: slog.New(slog.NewTextHandler(logged, nil)),
		Instrumentation: httpx.NewInstrumentation(metrics.New("control-api-enrollment")),
		Now:             func() time.Time { return wallClock },
	}
}

var wallClock = time.Now().UTC().Truncate(time.Second)

func keyedRequest(t *testing.T, key *ecdsa.PrivateKey, commonName string) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: commonName}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func drawnKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func enrollAs(t *testing.T, handler http.Handler, from string, asked *agentv1.EnrollmentRequest) *httptest.ResponseRecorder {
	t.Helper()
	encoded, err := proto.Marshal(asked)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, control.EnrollmentPath, bytes.NewReader(encoded))
	r.RemoteAddr = from
	if !strings.Contains(from, ":") {
		r.RemoteAddr = from + ":40000"
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, r)
	return recorder
}

func mintedThrough(t *testing.T, handler http.Handler, h *harness, subject string, asked *agentv1.EnrollmentTokenRequest) *agentv1.MintedEnrollmentToken {
	t.Helper()
	recorder := call(t, handler, http.MethodPost, control.EnrollmentTokensPath, subject, open(t, h, subject), asked)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("minting answered %d: %s", recorder.Code, recorder.Body)
	}
	var minted agentv1.MintedEnrollmentToken
	decode(t, recorder, &minted)
	return &minted
}

func fleetToken(uses uint32) *agentv1.EnrollmentTokenRequest {
	return &agentv1.EnrollmentTokenRequest{
		TenantId: "default", Scope: &agentv1.EnrollmentTokenRequest_NamePrefix{NamePrefix: "web"},
		ExpiresAt: timestamppb.New(wallClock.Add(time.Hour)), Uses: uses,
	}
}

func TestAnAdministratorMintsATokenShownOnceAndNeverWrittenDown(t *testing.T) {
	h, tokens, logged := newHarness(t, nil), newMemoryTokens(), &bytes.Buffer{}
	handler, err := control.NewHandler(enrollmentOptions(t, h, tokens, logged, ratelimit.NewLimiter(1, 1, 8)))
	if err != nil {
		t.Fatal(err)
	}

	recorder := call(t, handler, http.MethodPost, control.EnrollmentTokensPath, "dev-admin", open(t, h, "dev-admin"), fleetToken(3))
	if recorder.Code != http.StatusCreated || recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("minting answered %d with %q: %s", recorder.Code, recorder.Header().Get("Cache-Control"), recorder.Body)
	}
	var minted agentv1.MintedEnrollmentToken
	decode(t, recorder, &minted)
	digest, readable := enrollment.DigestOf(minted.GetSecret())
	if !readable || tokens.held[digest] == nil || tokens.held[digest].GetMintedBy() != "dev-admin" || minted.GetToken().GetUses() != 3 {
		t.Fatalf("minted %v, kept %v", &minted, tokens.held)
	}

	events := h.outbox.events(t)
	if len(events) == 0 || events[len(events)-1].GetAction() != auditv1.Event_ACTION_ENROLLMENT_TOKEN_MINTED {
		t.Fatalf("the trail holds %v", events)
	}
	for _, event := range events {
		if encoded, _ := proto.Marshal(event); bytes.Contains(encoded, []byte(minted.GetSecret())) {
			t.Fatal("the secret was written to the audit trail")
		}
	}
	if strings.Contains(logged.String(), minted.GetSecret()) {
		t.Fatal("the secret was logged")
	}
}

func TestATokenIsMintedOnlyByWhoMayWriteAgentsInItsTenant(t *testing.T) {
	h, tokens := newHarness(t, nil), newMemoryTokens()
	handler, err := control.NewHandler(enrollmentOptions(t, h, tokens, &bytes.Buffer{}, ratelimit.NewLimiter(1, 1, 8)))
	if err != nil {
		t.Fatal(err)
	}
	refusedWith(t, call(t, handler, http.MethodPost, control.EnrollmentTokensPath, "globex-admin", open(t, h, "globex-admin"), fleetToken(1)),
		http.StatusForbidden, control.CodeForbidden)
	refusedWith(t, call(t, handler, http.MethodPost, control.EnrollmentTokensPath, "dev-analyst", open(t, h, "dev-analyst"), fleetToken(1)),
		http.StatusForbidden, control.CodeForbidden)
	reused := fleetToken(2)
	reused.Scope = &agentv1.EnrollmentTokenRequest_AgentId{AgentId: "web-01"}
	refusedWith(t, call(t, handler, http.MethodPost, control.EnrollmentTokensPath, "dev-admin", open(t, h, "dev-admin"), reused),
		http.StatusUnprocessableEntity, control.CodeMalformedEnrollmentToken)
	if len(tokens.held) != 0 {
		t.Fatalf("the store kept %v", tokens.held)
	}
}

// An installation enrolls with the token and a request naming nobody, becomes
// the agent the token names it, is answered again with the same certificate
// when it asks again with its key, and another installation is refused once
// the token is used up.
func TestAnInstallationEnrollsAsTheTokenNamesItAndOnlyOnce(t *testing.T) {
	h, tokens, logged := newHarness(t, nil), newMemoryTokens(), &bytes.Buffer{}
	options := enrollmentOptions(t, h, tokens, logged, ratelimit.NewLimiter(100, 100, 8))
	operator, err := control.NewHandler(options)
	if err != nil {
		t.Fatal(err)
	}
	enrolling, err := control.NewEnrollmentHandler(options)
	if err != nil {
		t.Fatal(err)
	}
	minted := mintedThrough(t, operator, h, "dev-admin", fleetToken(1))

	key := drawnKey(t)
	asked := &agentv1.EnrollmentRequest{Token: minted.GetSecret(), CsrPem: keyedRequest(t, key, ""),
		Platform: &agentv1.Platform{Os: "linux", Architecture: "amd64", Hostname: "web-host"}}
	first := enrollAs(t, enrolling, "192.0.2.10", asked)
	if first.Code != http.StatusCreated {
		t.Fatalf("enrolling answered %d: %s", first.Code, first.Body)
	}
	var issued agentv1.IssuedCertificate
	decode(t, first, &issued)
	block, _ := pem.Decode(issued.GetCertificatePem())
	signed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if want := enrollment.Name(minted.GetToken(), spki); signed.Subject.CommonName != want || issued.GetIdentity().GetSubject() != want {
		t.Fatalf("enrolled as %q, want %q", signed.Subject.CommonName, want)
	}
	if len(issued.GetTrustBundlePem()) == 0 || len(issued.GetChainPem()) == 0 {
		t.Fatal("the answer carries no authorities")
	}

	asked.CsrPem = keyedRequest(t, key, signed.Subject.CommonName)
	again := enrollAs(t, enrolling, "192.0.2.10", asked)
	var reissued agentv1.IssuedCertificate
	decode(t, again, &reissued)
	if again.Code != http.StatusOK || !bytes.Equal(reissued.GetCertificatePem(), issued.GetCertificatePem()) {
		t.Fatalf("asking again answered %d with another certificate", again.Code)
	}

	h.outbox.held = nil
	asked.CsrPem = keyedRequest(t, drawnKey(t), "")
	refusedWith(t, enrollAs(t, enrolling, "192.0.2.11", asked), http.StatusForbidden, control.CodeEnrollmentUsedUp)
	events := h.outbox.events(t)
	if len(events) != 1 || events[0].GetOutcome() != auditv1.Event_OUTCOME_DENIED || events[0].GetCode() != control.CodeEnrollmentUsedUp {
		t.Fatalf("the refusal was recorded as %v", events)
	}
	if strings.Contains(logged.String(), minted.GetSecret()) {
		t.Fatal("the secret was logged")
	}
}

func TestAnEnrollmentIsRefusedWhatTheTokenDoesNotGrant(t *testing.T) {
	h, tokens := newHarness(t, nil), newMemoryTokens()
	options := enrollmentOptions(t, h, tokens, &bytes.Buffer{}, ratelimit.NewLimiter(100, 100, 8))
	operator, err := control.NewHandler(options)
	if err != nil {
		t.Fatal(err)
	}
	enrolling, err := control.NewEnrollmentHandler(options)
	if err != nil {
		t.Fatal(err)
	}
	minted := mintedThrough(t, operator, h, "dev-admin", fleetToken(5))

	forged := minted.GetSecret()[:len(minted.GetSecret())-1] + "A"
	if forged == minted.GetSecret() {
		forged = minted.GetSecret()[:len(minted.GetSecret())-1] + "B"
	}
	for name, token := range map[string]string{"never minted": forged, "not a token": "an operator's password"} {
		t.Run(name, func(t *testing.T) {
			refusedWith(t, enrollAs(t, enrolling, "192.0.2.20", &agentv1.EnrollmentRequest{Token: token, CsrPem: keyedRequest(t, drawnKey(t), "")}),
				http.StatusUnauthorized, control.CodeEnrollmentRefused)
		})
	}
	h.outbox.held = nil
	refusedWith(t, enrollAs(t, enrolling, "192.0.2.20", &agentv1.EnrollmentRequest{Token: minted.GetSecret(), CsrPem: keyedRequest(t, drawnKey(t), "web-chosen")}),
		http.StatusUnprocessableEntity, control.CodeMalformedRequest)
	if events := h.outbox.events(t); len(events) != 1 || events[0].GetOutcome() != auditv1.Event_OUTCOME_DENIED {
		t.Fatalf("an installation asking to be another agent was recorded as %v", events)
	}

	revoked := call(t, operator, http.MethodPost, strings.Replace(control.EnrollmentTokenRevocation, "{id}", minted.GetToken().GetTokenId(), 1),
		"dev-admin", open(t, h, "dev-admin"), &agentv1.EnrollmentTokenRevocation{Note: "leaked"})
	if revoked.Code != http.StatusOK {
		t.Fatalf("revoking answered %d: %s", revoked.Code, revoked.Body)
	}
	refusedWith(t, enrollAs(t, enrolling, "192.0.2.20", &agentv1.EnrollmentRequest{Token: minted.GetSecret(), CsrPem: keyedRequest(t, drawnKey(t), "")}),
		http.StatusForbidden, control.CodeEnrollmentRevoked)
	refusedWith(t, enrollAs(t, enrolling, "192.0.2.20", &agentv1.EnrollmentRequest{Token: minted.GetSecret(), CsrPem: keyedRequest(t, drawnKey(t), "web-chosen")}),
		http.StatusForbidden, control.CodeEnrollmentRevoked)
	if len(tokens.enrolled) != 0 {
		t.Fatalf("enrolled %v", tokens.enrolled)
	}
}

func TestAnEnrollingSourceIsHeldToItsShare(t *testing.T) {
	h, tokens := newHarness(t, nil), newMemoryTokens()
	enrolling, err := control.NewEnrollmentHandler(enrollmentOptions(t, h, tokens, &bytes.Buffer{}, ratelimit.NewLimiter(0.001, 1, 8)))
	if err != nil {
		t.Fatal(err)
	}
	refusedWith(t, enrollAs(t, enrolling, "192.0.2.30", &agentv1.EnrollmentRequest{Token: "x"}), http.StatusUnauthorized, control.CodeEnrollmentRefused)
	refusedWith(t, enrollAs(t, enrolling, "192.0.2.30:40001", &agentv1.EnrollmentRequest{Token: "x"}), http.StatusTooManyRequests, control.CodeRateLimited)
	refusedWith(t, enrollAs(t, enrolling, "192.0.2.31", &agentv1.EnrollmentRequest{Token: "x"}), http.StatusUnauthorized, control.CodeEnrollmentRefused)
}

func TestTheEnrollmentListenerAsksForNoCertificateAndAlwaysForALimit(t *testing.T) {
	h := newHarness(t, nil)
	options := enrollmentOptions(t, h, newMemoryTokens(), &bytes.Buffer{}, ratelimit.NewLimiter(1, 1, 8))
	options.EnrollmentTLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	if _, err := control.NewEnrollmentServer(options); err == nil {
		t.Fatal("an enrollment listener asking for a client certificate was built")
	}
	options.EnrollmentLimiter = nil
	if _, err := control.NewEnrollmentHandler(options); err == nil {
		t.Fatal("an enrollment listener with no limit per source was built")
	}
}
