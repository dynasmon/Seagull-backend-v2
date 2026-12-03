package e2e_test

import (
	"context"
	"crypto/sha256"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/dynasmon/Seagull-backend-v2/internal/agent"
	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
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
