package e2e_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/dynasmon/Seagull-backend-v2/internal/agentstatus"
	"github.com/dynasmon/Seagull-backend-v2/internal/agentupdate"
	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/authz"
	"github.com/dynasmon/Seagull-backend-v2/internal/control"
	"github.com/dynasmon/Seagull-backend-v2/internal/devpki"
	"github.com/dynasmon/Seagull-backend-v2/internal/pki"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/ratelimit"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/service"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/tlsx"
	"github.com/dynasmon/Seagull-backend-v2/internal/policyfile"
	controlv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/control/v1"
	rulesetv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/ruleset/v1"
)

const controlPolicy = `
schema_version: 1

roles:
  - name: analyst
    description: reads what the platform stored
    permissions:
      - events:read
      - detections:read
      - alerts:read
      - incidents:read
      - agents:read
      - vulnerabilities:read

  - name: responder
    description: works alerts and incidents through their lifecycle
    permissions:
      - detections:read
      - alerts:read
      - alerts:write
      - incidents:read
      - incidents:write
      - vulnerabilities:read
      - vulnerabilities:write

  - name: engineer
    description: writes and publishes the rules the engine runs
    permissions:
      - detections:read
      - rulesets:read
      - rulesets:write

  - name: administrator
    description: administers the platform
    permissions:
      - events:read
      - rulesets:write
      - alerts:read
      - alerts:write
      - alerts:delete
      - incidents:read
      - incidents:write
      - incidents:delete
      - sessions:read
      - sessions:delete
      - agents:read
      - agents:write
      - releases:write
      - vulnerabilities:read
      - vulnerabilities:write

  - name: tenant-administrator
    description: administers the tenants it is bound to
    permissions:
      - events:read
      - rulesets:read
      - alerts:read
      - alerts:write
      - alerts:delete
      - incidents:read
      - incidents:write
      - incidents:delete
      - agents:read
      - agents:write
      - vulnerabilities:read
      - vulnerabilities:write

bindings:
  - subject: e2e-analyst
    roles: [analyst]
    scope: tenant
    tenants: [default]

  - subject: e2e-engineer
    roles: [engineer]
    scope: platform
    tenants: [default]

  - subject: e2e-responder
    roles: [responder]
    scope: tenant
    tenants: [default]

  - subject: e2e-colleague
    roles: [responder]
    scope: tenant
    tenants: [default]

  - subject: e2e-admin
    roles: [administrator]
    scope: platform
    tenants: [default]

  - subject: e2e-outsider
    roles: [responder]
    scope: tenant
    tenants: [another-tenant]

  - subject: e2e-tenant-admin
    roles: [tenant-administrator]
    scope: tenant
    tenants: [another-tenant]
`

type controlPlane struct {
	address        string
	renewalAddress string
	enrollAddress  string
	tokens         *enrollingTokens
	authority      *devpki.Authority
	agentAuthority *devpki.Authority
	bundleFile     string
	sessions       *control.Sessions
	agents         *registeredAgents
	told           *announcedAdmissions
	policyKey      *ecdsa.PrivateKey
	updateKey      *ecdsa.PrivateKey
	updateRoot     []byte
	updates        *publishedUpdates
	rollouts       *startedRollouts
	reported       *reportedStatus
	audited        *auditedTopic
	stopped        chan error
}

func startControlAPI(t *testing.T, limiter *ratelimit.Limiter) *controlPlane {
	t.Helper()
	return startControlPlane(t, limiter, 0)
}

func startControlPlane(t *testing.T, limiter *ratelimit.Limiter, tolerance time.Duration) *controlPlane {
	t.Helper()

	authority, err := devpki.NewAuthority("Seagull Control Test CA", time.Hour)
	if err != nil {
		t.Fatalf("create authority: %v", err)
	}
	server, err := authority.IssueServer("control-api", []string{"localhost", "127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatalf("issue server certificate: %v", err)
	}

	directory := t.TempDir()
	certificateFile := filepath.Join(directory, "control.pem")
	keyFile := filepath.Join(directory, "control-key.pem")
	authorityFile := filepath.Join(directory, "caller-ca.pem")
	write(t, certificateFile, server.CertificatePEM)
	write(t, keyFile, server.PrivateKeyPEM)
	write(t, authorityFile, authority.Material().CertificatePEM)

	material, err := tlsx.NewMaterial(certificateFile, keyFile, authorityFile)
	if err != nil {
		t.Fatalf("load tls material: %v", err)
	}
	mutual, err := material.MutualServerConfig()
	if err != nil {
		t.Fatalf("build mutual tls: %v", err)
	}

	platform, err := service.New(service.Config{
		Name:             "control-api",
		LogLevel:         "error",
		LogFormat:        "json",
		OpsAddress:       "127.0.0.1:0",
		ShutdownTimeout:  5 * time.Second,
		ReadinessTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("build service: %v", err)
	}

	policy, err := policyfile.Read("policy.yml", []byte(controlPolicy))
	if err != nil {
		t.Fatalf("read the policy: %v", err)
	}

	instruments := control.NewMetrics(platform.Metrics())
	registry, err := control.NewRegistry(control.RegistryOptions{
		Source:  control.SourceFunc(func() (*authz.Policy, error) { return policy, nil }),
		Metrics: instruments,
		Logger:  platform.Logger(),
	})
	if err != nil {
		t.Fatalf("build the registry: %v", err)
	}

	issuer, err := authz.NewIssuer(bytes.Repeat([]byte("s"), 32), 15*time.Minute)
	if err != nil {
		t.Fatalf("build an issuer: %v", err)
	}
	sessions, err := control.NewSessions(control.SessionOptions{Issuer: issuer})
	if err != nil {
		t.Fatalf("build a session store: %v", err)
	}

	audited := &auditedTopic{}
	trail, err := control.NewTrail(control.TrailOptions{
		Outbox: &keptOutbox{}, Topic: audited, Metrics: instruments, Logger: platform.Logger(),
		Every: 50 * time.Millisecond, Batch: 100,
	})
	if err != nil {
		t.Fatalf("build the audit trail: %v", err)
	}
	guard, err := control.NewGuard(control.GuardOptions{
		Sessions: sessions,
		Registry: registry,
		Limiter:  limiter,
		Trail:    trail,
		Metrics:  instruments,
		Logger:   platform.Logger(),
	})
	if err != nil {
		t.Fatalf("build a guard: %v", err)
	}

	registered, told := newRegisteredAgents(), &announcedAdmissions{}
	agentAuthority, signing, renewalMutual, enrolling, bundleFile := agentDomain(t, directory)
	policyKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate the policy signing key: %v", err)
	}
	updateKey, updateRoot := firstUpdateRoot(t)
	updates := newPublishedUpdates(registered)
	rollouts := newStartedRollouts(registered, updates)
	updates.rollouts = rollouts
	reported := &reportedStatus{newest: map[string]agentstatus.Report{}}
	tokens := newEnrollingTokens(registered)
	anchor := func() (*agentupdate.Root, error) { return agentupdate.Anchor(updateRoot, time.Now()) }

	options := control.ServerOptions{
		Address:           "127.0.0.1:0",
		TLS:               mutual,
		Guard:             guard,
		Sessions:          sessions,
		Registry:          registry,
		Rulesets:          &recordingRulesets{},
		Alerts:            newRaisedAlerts(),
		Incidents:         newOpenedIncidents(),
		Agents:            registered,
		Admissions:        told,
		Authority:         signing,
		TrustBundle:       func() ([]byte, error) { return os.ReadFile(bundleFile) },
		CertificateLife:   time.Hour,
		RenewalAddress:    "127.0.0.1:0",
		RenewalTLS:        renewalMutual,
		ReplacedTolerance: tolerance,
		Policies:          newPublishedPolicies(registered),
		PolicySigners:     signersOf(t, policyKey),
		Updates:           updates,
		UpdateRoot:        anchor,
		Rollouts:          rollouts,
		Dispositions:      newKeptDispositions(),
		EnrollmentTokens:  tokens,
		EnrollmentAddress: "127.0.0.1:0",
		EnrollmentTLS:     enrolling,
		EnrollmentLimiter: ratelimit.NewLimiter(100, 100, 64),
		Trail:             trail,
		Metrics:           instruments,
		Instrumentation:   platform.HTTP(),
		Logger:            platform.Logger(),
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		ShutdownTimeout:   platform.ShutdownTimeout(),
	}

	listener, err := control.NewServer(options)
	if err != nil {
		t.Fatalf("build listener: %v", err)
	}
	renewals, err := control.NewRenewalServer(options)
	if err != nil {
		t.Fatalf("build the renewal listener: %v", err)
	}
	enrollments, err := control.NewEnrollmentServer(options)
	if err != nil {
		t.Fatalf("build the enrollment listener: %v", err)
	}
	evaluator, err := control.NewRolloutEvaluator(control.RolloutEvaluatorOptions{
		Rollouts: rollouts, Updates: updates, UpdateRoot: anchor, Reports: reported, Trail: trail,
		Metrics: instruments, Logger: platform.Logger(), Every: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("build the rollout evaluator: %v", err)
	}
	platform.Add(listener)
	platform.Add(renewals)
	platform.Add(enrollments)
	platform.Add(evaluator)
	platform.Add(trail)

	ctx, cancel := context.WithCancel(context.Background())
	running := &controlPlane{
		address:        listener.Address(),
		renewalAddress: renewals.Address(),
		enrollAddress:  enrollments.Address(),
		tokens:         tokens,
		authority:      authority,
		agentAuthority: agentAuthority,
		bundleFile:     bundleFile,
		sessions:       sessions,
		agents:         registered,
		told:           told,
		policyKey:      policyKey,
		updateKey:      updateKey,
		updateRoot:     updateRoot,
		updates:        updates,
		rollouts:       rollouts,
		reported:       reported,
		audited:        audited,
		stopped:        make(chan error, 1),
	}
	go func() { running.stopped <- platform.Run(ctx) }()

	t.Cleanup(func() {
		cancel()
		select {
		case err := <-running.stopped:
			if err != nil {
				t.Errorf("the control plane stopped with an error: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("the control plane did not stop")
		}
	})
	return running
}

func (c *controlPlane) caller(t *testing.T, name string) *http.Client {
	t.Helper()

	material, err := c.authority.IssueCaller(name, []string{"default"}, time.Hour)
	if err != nil {
		t.Fatalf("issue caller certificate: %v", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(c.authority.Material().CertificatePEM) {
		t.Fatal("the test authority certificate is unusable")
	}
	keypair, err := tls.X509KeyPair(material.CertificatePEM, material.PrivateKeyPEM)
	if err != nil {
		t.Fatalf("load the caller keypair: %v", err)
	}

	transport := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs:      pool,
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{keypair},
	}}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func (c *controlPlane) send(t *testing.T, client *http.Client, method, path, token string, body proto.Message) (*http.Response, []byte) {
	t.Helper()

	var payload []byte
	if body != nil {
		encoded, err := proto.Marshal(body)
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		payload = encoded
	}

	request, err := http.NewRequest(method, "https://"+c.address+path, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("build the request: %v", err)
	}
	request.Header.Set("Content-Type", control.ContentType)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}

	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("call the control plane: %v", err)
	}
	t.Cleanup(func() { _ = response.Body.Close() })

	answer, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read the answer: %v", err)
	}
	return response, answer
}

func (c *controlPlane) open(t *testing.T, client *http.Client) *controlv1.SessionResponse {
	t.Helper()

	response, body := c.send(t, client, http.MethodPost, control.SessionPath, "", &controlv1.SessionRequest{})
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("opening a session answered %d: %s", response.StatusCode, body)
	}

	var opened controlv1.SessionResponse
	if err := proto.Unmarshal(body, &opened); err != nil {
		t.Fatalf("decode the session: %v", err)
	}
	return &opened
}

func refusalCode(t *testing.T, body []byte) string {
	t.Helper()
	var refusal controlv1.Refusal
	if err := proto.Unmarshal(body, &refusal); err != nil {
		return ""
	}
	return refusal.GetCode()
}

func TestACallerSignsInOverMutualTLSAndIsToldWhatTheyHold(t *testing.T) {
	plane := startControlAPI(t, nil)
	analyst := plane.caller(t, "e2e-analyst")

	opened := plane.open(t, analyst)
	if opened.GetToken() == "" {
		t.Fatal("no token was issued")
	}
	if opened.GetSession().GetGrant().GetSubject() != "e2e-analyst" {
		t.Errorf("the grant names %q", opened.GetSession().GetGrant().GetSubject())
	}

	response, body := plane.send(t, analyst, http.MethodGet, control.SessionPath, opened.GetToken(), nil)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("describing the session answered %d: %s", response.StatusCode, body)
	}

	var described controlv1.Session
	if err := proto.Unmarshal(body, &described); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if described.GetId() != opened.GetSession().GetId() {
		t.Errorf("the session came back as %q", described.GetId())
	}
}

func TestAnUnknownCallerReachesNothingOverRealTLS(t *testing.T) {
	plane := startControlAPI(t, nil)
	stranger := plane.caller(t, "e2e-stranger")

	response, body := plane.send(t, stranger, http.MethodPost, control.SessionPath, "", &controlv1.SessionRequest{})
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("an unbound caller answered %d: %s", response.StatusCode, body)
	}
	if code := refusalCode(t, body); code != control.CodeNoGrant {
		t.Errorf("an unbound caller was refused with %q", code)
	}
}

func TestATokenIsNotSpendableOnAnotherCallersConnection(t *testing.T) {
	plane := startControlAPI(t, nil)

	admin := plane.caller(t, "e2e-admin")
	analyst := plane.caller(t, "e2e-analyst")
	stolen := plane.open(t, admin).GetToken()

	response, body := plane.send(t, analyst, http.MethodGet, control.SessionPath, stolen, nil)
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a borrowed token answered %d: %s", response.StatusCode, body)
	}
	if code := refusalCode(t, body); code != control.CodeWrongCertificate {
		t.Errorf("a borrowed token was refused with %q", code)
	}
}

func TestAnAdministratorEndsAnAnalystsSessionOverRealTLS(t *testing.T) {
	plane := startControlAPI(t, nil)

	analyst := plane.caller(t, "e2e-analyst")
	admin := plane.caller(t, "e2e-admin")

	analystSession := plane.open(t, analyst)
	adminSession := plane.open(t, admin)

	refused, body := plane.send(t, analyst, http.MethodDelete, control.SessionPath, analystSession.GetToken(),
		&controlv1.RevocationRequest{SessionId: adminSession.GetSession().GetId()})
	if refused.StatusCode != http.StatusForbidden {
		t.Fatalf("the analyst ended an administrator's session: %d %s", refused.StatusCode, body)
	}

	ended, body := plane.send(t, admin, http.MethodDelete, control.SessionPath, adminSession.GetToken(),
		&controlv1.RevocationRequest{SessionId: analystSession.GetSession().GetId()})
	if ended.StatusCode != http.StatusOK {
		t.Fatalf("the administrator was refused: %d %s", ended.StatusCode, body)
	}

	gone, body := plane.send(t, analyst, http.MethodGet, control.SessionPath, analystSession.GetToken(), nil)
	if gone.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the ended session still answered %d", gone.StatusCode)
	}
	if code := refusalCode(t, body); code != control.CodeSessionRevoked {
		t.Errorf("the ended session was refused with %q", code)
	}
}

func TestACallerSpendingMoreThanItsShareIsRefusedOverRealTLS(t *testing.T) {
	plane := startControlAPI(t, ratelimit.NewLimiter(1, 3, 16))
	analyst := plane.caller(t, "e2e-analyst")

	opened := plane.open(t, analyst)
	for range 2 {
		plane.send(t, analyst, http.MethodGet, control.SessionPath, opened.GetToken(), nil)
	}

	response, body := plane.send(t, analyst, http.MethodGet, control.SessionPath, opened.GetToken(), nil)
	if response.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("a caller past its burst answered %d", response.StatusCode)
	}
	if code := refusalCode(t, body); code != control.CodeRateLimited {
		t.Errorf("a throttled caller was refused with %q", code)
	}
}

// A ruleset store that keeps what it is given, so that what this suite proves
// about the ruleset routes is the part it can prove over a real connection:
// which identity reaches them and which is refused.
type recordingRulesets struct {
	published []string
	active    string
}

func (r *recordingRulesets) Validate([]*rulesetv1.Document) *rulesetv1.ValidationResponse {
	return &rulesetv1.ValidationResponse{Valid: true, RulesetId: "e2e01", Rules: 1, Running: 1}
}

func (r *recordingRulesets) Check([]*rulesetv1.Document) (*rulesetv1.ValidationResponse, *rulesetv1.CheckResponse) {
	return r.Validate(nil), &rulesetv1.CheckResponse{Held: true, Rules: 1, Cases: 1}
}

func (r *recordingRulesets) Publish(_ context.Context, _ *rulesetv1.PublishRequest, by string, _ time.Time, _ audit.Draft) (*rulesetv1.PublishResponse, error) {
	r.published = append(r.published, by)
	return &rulesetv1.PublishResponse{RulesetId: "e2e01", Published: true, Validation: r.Validate(nil)}, nil
}

func (r *recordingRulesets) List() *rulesetv1.VersionList {
	return &rulesetv1.VersionList{Versions: []*rulesetv1.Summary{{Id: "e2e01", Active: r.active == "e2e01"}}}
}

func (r *recordingRulesets) Version(id string) (*rulesetv1.Version, bool) {
	if id != "e2e01" {
		return nil, false
	}
	return &rulesetv1.Version{Id: id}, true
}

func (r *recordingRulesets) Activate(_ context.Context, id, _, by string, _ time.Time, _ audit.Draft) (*rulesetv1.ActivationResponse, error) {
	if id != "e2e01" {
		return nil, control.ErrUnknownRuleset
	}
	replaced := r.active
	r.active = id
	return &rulesetv1.ActivationResponse{Active: &rulesetv1.Active{RulesetId: id, ActivatedBy: by}, Replaced: replaced}, nil
}

func TestOnlyAnEngineerPublishesARulesetOverRealMutualTLS(t *testing.T) {
	plane := startControlAPI(t, nil)

	analyst := plane.caller(t, "e2e-analyst")
	opened := plane.open(t, analyst)
	request := &rulesetv1.PublishRequest{Documents: []*rulesetv1.Document{{Name: "rules.yml", Content: []byte("schema_version: 1")}}}

	response, body := plane.send(t, analyst, http.MethodPost, control.RulesetsPath, opened.GetToken(), request)
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("an analyst publishing answered %d: %s", response.StatusCode, body)
	}
	if code := refusalCode(t, body); code != control.CodeForbidden {
		t.Errorf("an analyst was refused with %q", code)
	}

	engineer := plane.caller(t, "e2e-engineer")
	held := plane.open(t, engineer)

	response, body = plane.send(t, engineer, http.MethodPost, control.RulesetsPath, held.GetToken(), request)
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("an engineer publishing answered %d: %s", response.StatusCode, body)
	}

	response, body = plane.send(t, engineer, http.MethodPost, "/v1/rulesets/e2e01/activate", held.GetToken(), &rulesetv1.ActivationRequest{Note: "rolling out"})
	if response.StatusCode != http.StatusOK {
		t.Fatalf("an engineer activating answered %d: %s", response.StatusCode, body)
	}

	var activated rulesetv1.ActivationResponse
	if err := proto.Unmarshal(body, &activated); err != nil {
		t.Fatalf("decode the activation: %v", err)
	}
	if activated.GetActive().GetActivatedBy() != "e2e-engineer" {
		t.Errorf("the activation was attributed to %q", activated.GetActive().GetActivatedBy())
	}
}

// The renewal listener terminates the agent trust domain: the authority that
// signs an agent's certificate is the same one its client certificate is
// verified against, which is what makes a renewed certificate usable.
func agentDomain(t *testing.T, directory string) (*devpki.Authority, *pki.Authority, *tls.Config, *tls.Config, string) {
	t.Helper()

	authority, err := devpki.NewAuthority("Seagull Agent Test CA", time.Hour)
	if err != nil {
		t.Fatalf("create the agent authority: %v", err)
	}
	server, err := authority.IssueServer("control-api", []string{"localhost", "127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatalf("issue the renewal server certificate: %v", err)
	}

	certificateFile := filepath.Join(directory, "renewal.pem")
	keyFile := filepath.Join(directory, "renewal-key.pem")
	bundleFile := filepath.Join(directory, "agent-ca.pem")
	write(t, certificateFile, server.CertificatePEM)
	write(t, keyFile, server.PrivateKeyPEM)
	write(t, bundleFile, authority.Material().CertificatePEM)

	material, err := tlsx.NewMaterial(certificateFile, keyFile, bundleFile)
	if err != nil {
		t.Fatalf("load the renewal tls material: %v", err)
	}
	mutual, err := material.MutualServerConfig()
	if err != nil {
		t.Fatalf("build the renewal mutual tls: %v", err)
	}

	signing, err := pki.NewAuthority(authority.Material().CertificatePEM, authority.Material().PrivateKeyPEM)
	if err != nil {
		t.Fatalf("read the signing authority: %v", err)
	}
	return authority, signing, mutual, material.ServerConfig(), bundleFile
}
