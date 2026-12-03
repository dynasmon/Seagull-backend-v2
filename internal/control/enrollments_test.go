package control_test

import (
	"context"
	"crypto/sha256"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/enrollment"
	agentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/agent/v1"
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
