package e2e_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/agent"
	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/control"
	"github.com/dynasmon/Seagull-backend-v2/internal/enrollment"
	agentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/agent/v1"
)

// Kept in memory with the domain's own rules and spent into the registry this
// suite runs on, so an agent that enrolled renews on the listener beside it;
// how PostgreSQL keeps a token and races two installations is proved against
// PostgreSQL.
type enrollingTokens struct {
	mutex      sync.Mutex
	held       map[enrollment.Digest]*agentv1.EnrollmentToken
	answered   map[string]enrollment.Enrolled
	registered *registeredAgents
}

func newEnrollingTokens(registered *registeredAgents) *enrollingTokens {
	return &enrollingTokens{
		held:       map[enrollment.Digest]*agentv1.EnrollmentToken{},
		answered:   map[string]enrollment.Enrolled{},
		registered: registered,
	}
}

func (e *enrollingTokens) Mint(_ context.Context, minted enrollment.Minted, _ audit.Draft) error {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	if agentID := minted.Token.GetAgentId(); agentID != "" {
		if _, err := e.registered.Agent(context.Background(), agentID, []string{minted.Token.GetTenantId()}); err != nil {
			return enrollment.ErrUnregistered
		}
	}
	e.held[minted.Digest] = proto.Clone(minted.Token).(*agentv1.EnrollmentToken)
	return nil
}

func (e *enrollingTokens) Revoke(_ context.Context, id string, tenants []string, revocation enrollment.Revocation, _ audit.Draft) (*agentv1.EnrollmentToken, error) {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	for digest, token := range e.held {
		if token.GetTokenId() != id {
			continue
		}
		for _, tenant := range tenants {
			if tenant == token.GetTenantId() {
				revoked, err := enrollment.Revoke(token, revocation)
				if err == nil {
					e.held[digest] = revoked
				}
				return revoked, err
			}
		}
	}
	return nil, enrollment.ErrUnknown
}

func (e *enrollingTokens) Page(context.Context, *agentv1.EnrollmentTokenQuery, []string, time.Time) (*agentv1.EnrollmentTokenPage, error) {
	return &agentv1.EnrollmentTokenPage{}, nil
}

func (e *enrollingTokens) Find(_ context.Context, secret enrollment.Digest) (*agentv1.EnrollmentToken, error) {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	if token, held := e.held[secret]; held {
		return proto.Clone(token).(*agentv1.EnrollmentToken), nil
	}
	return nil, enrollment.ErrUnknown
}

func (e *enrollingTokens) Enroll(ctx context.Context, asked enrollment.Enrolling) (enrollment.Enrolled, error) {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	token, held := e.held[asked.Secret]
	if !held {
		return enrollment.Enrolled{}, enrollment.ErrUnknown
	}
	if err := enrollment.Usable(token, asked.At); err != nil {
		return enrollment.Enrolled{}, err
	}
	key := sha256.Sum256(asked.PublicKey)
	if again, answered := e.answered[token.GetTokenId()+string(key[:])]; answered {
		again.Again = true
		return again, nil
	}
	if enrollment.UsedUp(token) {
		return enrollment.Enrolled{}, enrollment.ErrUsedUp
	}

	if token.GetNamePrefix() != "" {
		registration := enrollment.Registration(token, asked.AgentID, asked.Asked)
		if _, err := e.registered.Register(ctx, registration, token.GetMintedBy(), asked.At, asked.Draft); err != nil {
			return enrollment.Enrolled{}, err
		}
	}
	e.registered.mutex.Lock()
	defer e.registered.mutex.Unlock()
	current, known := e.registered.held[asked.AgentID]
	if !known || current.GetTenantId() != token.GetTenantId() {
		return enrollment.Enrolled{}, enrollment.ErrUnregistered
	}
	if state, _ := agent.FromWire(current.GetState()); state.Final() {
		return enrollment.Enrolled{}, enrollment.ErrUnregistered
	}
	moved, err := e.registered.apply(current, agent.Move{
		Identity: asked.Identity, Actor: token.GetMintedBy(), At: asked.At, Authority: asked.Authority,
		Note: "enrolled with token " + token.GetTokenId(),
	})
	if err != nil {
		return enrollment.Enrolled{}, err
	}
	token.Used++
	enrolled := enrollment.Enrolled{Token: token, Agent: moved, CertificatePEM: asked.CertificatePEM}
	e.answered[token.GetTokenId()+string(key[:])] = enrolled
	return enrolled, nil
}

func (c *controlPlane) mint(t *testing.T, client *http.Client, token string, asked *agentv1.EnrollmentTokenRequest) *agentv1.MintedEnrollmentToken {
	t.Helper()
	response, body := c.send(t, client, http.MethodPost, control.EnrollmentTokensPath, token, asked)
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("minting was refused: %d %s", response.StatusCode, body)
	}
	var minted agentv1.MintedEnrollmentToken
	decode(t, body, &minted)
	return &minted
}

// An installation holds the platform's trust bundle and a token, and nothing
// of its own.
func (c *controlPlane) installation(t *testing.T) *http.Client {
	t.Helper()
	bundle, err := os.ReadFile(c.bundleFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(bundle) {
		t.Fatal("the bundle holds no authority")
	}
	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}},
		Timeout:   10 * time.Second,
	}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func (c *controlPlane) enroll(t *testing.T, client *http.Client, path string, asked *agentv1.EnrollmentRequest) (*http.Response, []byte) {
	t.Helper()
	payload, err := proto.Marshal(asked)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPost, "https://"+c.enrollAddress+path, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", control.ContentType)
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("call the enrollment listener: %v", err)
	}
	t.Cleanup(func() { _ = response.Body.Close() })
	answer, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response, answer
}

func unnamedRequest(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func drawn(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func enrolledAs(t *testing.T, issued *agentv1.IssuedCertificate) string {
	t.Helper()
	block, _ := pem.Decode(issued.GetCertificatePem())
	if block == nil {
		t.Fatal("the answer carries no certificate")
	}
	signed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return signed.Subject.CommonName
}

// Over real TLS that asks the installation for nothing: an operator mints a
// token for a prefix, an installation enrolls with it and a request naming
// nobody, becomes an agent of the token's tenant under the name the platform
// gave it, and renews on the agent listener with the certificate it was issued.
func TestAnInstallationEnrollsWithATokenAndThenRenewsItself(t *testing.T) {
	plane := startControlAPI(t, nil)
	operator := plane.caller(t, "e2e-admin")
	session := plane.open(t, operator).GetToken()
	minted := plane.mint(t, operator, session, &agentv1.EnrollmentTokenRequest{
		TenantId: "default", Scope: &agentv1.EnrollmentTokenRequest_NamePrefix{NamePrefix: "e2e-fleet"},
		ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)), Uses: 2,
	})

	key := drawn(t)
	installation := plane.installation(t)
	response, body := plane.enroll(t, installation, control.EnrollmentPath, &agentv1.EnrollmentRequest{
		Token: minted.GetSecret(), CsrPem: unnamedRequest(t, key),
		Platform: &agentv1.Platform{Os: "linux", Architecture: "amd64", Hostname: "e2e-host"}, AgentVersion: "2.0.0",
	})
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("enrolling was refused: %d %s", response.StatusCode, body)
	}
	var issued agentv1.IssuedCertificate
	decode(t, body, &issued)
	name := enrolledAs(t, &issued)

	held, err := plane.agents.Agent(t.Context(), name, []string{"default"})
	if err != nil {
		t.Fatalf("the agent %q it became is not in the registry: %v", name, err)
	}
	if state, _ := agent.FromWire(held.GetState()); state != agent.Active ||
		held.GetIdentity().GetFingerprintSha256() != issued.GetIdentity().GetFingerprintSha256() {
		t.Fatalf("the enrolled agent is %s holding %s", state, held.GetIdentity().GetFingerprintSha256())
	}

	_, renewal := keyAndRequest(t, name)
	if response, body := plane.renew(t, plane.agentClient(t, key, &issued), renewal); response.StatusCode != http.StatusCreated {
		t.Fatalf("the enrolled agent could not renew: %d %s", response.StatusCode, body)
	}
	if response, _ := plane.enroll(t, installation, control.RenewalPath, &agentv1.EnrollmentRequest{}); response.StatusCode != http.StatusNotFound &&
		response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("the enrollment listener answered a renewal with %d", response.StatusCode)
	}
}

// An agent whose certificate expired is re-enrolled by an operator: a token
// naming it, a new key, the same agent and tenant. The expired certificate is
// never presented.
func TestAnAgentIsEnrolledAgainUnderItsOwnNameWithANewKey(t *testing.T) {
	plane := startControlAPI(t, nil)
	operator := plane.caller(t, "e2e-admin")
	session := plane.open(t, operator).GetToken()
	plane.register(t, operator, session, "e2e-agent-90")
	_, requestPEM := keyAndRequest(t, "e2e-agent-90")
	first := plane.issue(t, operator, session, "e2e-agent-90", requestPEM)

	minted := plane.mint(t, operator, session, &agentv1.EnrollmentTokenRequest{
		TenantId: "default", Scope: &agentv1.EnrollmentTokenRequest_AgentId{AgentId: "e2e-agent-90"},
		ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
	})
	key := drawn(t)
	response, body := plane.enroll(t, plane.installation(t), control.EnrollmentPath,
		&agentv1.EnrollmentRequest{Token: minted.GetSecret(), CsrPem: unnamedRequest(t, key)})
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("enrolling again was refused: %d %s", response.StatusCode, body)
	}
	var issued agentv1.IssuedCertificate
	decode(t, body, &issued)
	if name := enrolledAs(t, &issued); name != "e2e-agent-90" ||
		issued.GetIdentity().GetFingerprintSha256() == first.GetIdentity().GetFingerprintSha256() {
		t.Fatalf("enrolled as %q holding %s", name, issued.GetIdentity().GetFingerprintSha256())
	}
	_, renewal := keyAndRequest(t, "e2e-agent-90")
	if response, body := plane.renew(t, plane.agentClient(t, key, &issued), renewal); response.StatusCode != http.StatusCreated {
		t.Fatalf("the agent enrolled again could not renew: %d %s", response.StatusCode, body)
	}

	refused, body := plane.enroll(t, plane.installation(t), control.EnrollmentPath,
		&agentv1.EnrollmentRequest{Token: minted.GetSecret(), CsrPem: unnamedRequest(t, drawn(t))})
	if refused.StatusCode != http.StatusForbidden || !bytes.Contains(body, []byte(control.CodeEnrollmentUsedUp)) {
		t.Fatalf("a token naming one agent enrolled a second key: %d %s", refused.StatusCode, body)
	}
}
