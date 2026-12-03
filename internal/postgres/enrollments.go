package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/agent"
	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/enrollment"
	agentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/agent/v1"
)

const (
	enrollmentTokensTable = "enrollment_tokens"
	agentEnrollmentsTable = "agent_enrollments"
)

const mintedColumns = `token_id, schema_version, tenant_id, agent_id, name_prefix, uses, used, note,
	minted_by, minted_at, expires_at, revoked_by, revoked_at`

// A token naming an agent is kept only while that agent is registered in the
// token's tenant and may still be given an identity, decided by the statement
// that keeps it.
const insertToken = `INSERT INTO enrollment_tokens (secret_sha256, ` + mintedColumns + `)
SELECT $1::bytea, $2::text, $3::integer, $4::text, $5::text, $6::text, $7::integer, 0, $8::text,
	$9::text, $10::timestamptz, $11::timestamptz, '', NULL
WHERE $5::text = '' OR EXISTS (SELECT 1 FROM agents WHERE agents.agent_id = $5::text AND agents.tenant_id = $4::text
	AND agents.state IN ('pending', 'active', 'disabled'))`

type EnrollmentTokens struct {
	store *Store
}

func (s *Store) EnrollmentTokens() *EnrollmentTokens { return &EnrollmentTokens{store: s} }

func (e *EnrollmentTokens) Mint(ctx context.Context, minted enrollment.Minted, draft audit.Draft) error {
	token := minted.Token
	transaction, err := e.store.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin minting enrollment token %s: %w", token.GetTokenId(), err)
	}
	defer func() { _ = transaction.Rollback(ctx) }()

	tag, err := transaction.Exec(ctx, insertToken,
		minted.Digest[:], token.GetTokenId(), int32(token.GetSchemaVersion()), token.GetTenantId(),
		token.GetAgentId(), token.GetNamePrefix(), int32(token.GetUses()), token.GetNote(),
		token.GetMintedBy(), token.GetMintedAt().AsTime().UTC(), token.GetExpiresAt().AsTime().UTC())
	if err != nil {
		return fmt.Errorf("mint enrollment token %s: %w", token.GetTokenId(), err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: %s in %s", enrollment.ErrUnregistered, token.GetAgentId(), token.GetTenantId())
	}
	draft.Target, draft.Tenant = token.GetTokenId(), token.GetTenantId()
	if err := recordAudit(ctx, transaction, draft); err != nil {
		return err
	}
	if err := transaction.Commit(ctx); err != nil {
		return fmt.Errorf("commit enrollment token %s: %w", token.GetTokenId(), err)
	}
	return nil
}

func (e *EnrollmentTokens) Revoke(ctx context.Context, id string, tenants []string, revocation enrollment.Revocation, draft audit.Draft) (*agentv1.EnrollmentToken, error) {
	if !enrollment.ValidID(id) {
		return nil, enrollment.ErrUnknown
	}
	transaction, err := e.store.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin revoking enrollment token %s: %w", id, err)
	}
	defer func() { _ = transaction.Rollback(ctx) }()

	held, err := heldToken(ctx, transaction, "token_id = $1 AND tenant_id = ANY($2)", id, tenants)
	if err != nil {
		return nil, err
	}
	revoked, err := enrollment.Revoke(held, revocation)
	if err != nil {
		return nil, err
	}
	if _, err := transaction.Exec(ctx, `UPDATE enrollment_tokens SET revoked_by = $2, revoked_at = $3 WHERE token_id = $1`,
		id, revoked.GetRevokedBy(), revoked.GetRevokedAt().AsTime().UTC()); err != nil {
		return nil, fmt.Errorf("revoke enrollment token %s: %w", id, err)
	}
	draft.Target, draft.Tenant = id, revoked.GetTenantId()
	if err := recordAudit(ctx, transaction, draft); err != nil {
		return nil, err
	}
	if err := transaction.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit the revocation of enrollment token %s: %w", id, err)
	}
	return revoked, nil
}

// The token a secret was minted as, read without its lock: what an enrollment
// is checked against before anything is signed for it, and decided again under
// the lock once it is.
func (e *EnrollmentTokens) Find(ctx context.Context, secret enrollment.Digest) (*agentv1.EnrollmentToken, error) {
	rows, err := e.store.pool.Query(ctx, "SELECT "+mintedColumns+" FROM enrollment_tokens WHERE secret_sha256 = $1", secret[:])
	if err != nil {
		return nil, fmt.Errorf("read an enrollment token: %w", err)
	}
	found, err := pgx.CollectRows(rows, restoreToken)
	if err != nil {
		return nil, fmt.Errorf("read an enrollment token: %w", err)
	}
	if len(found) == 0 {
		return nil, enrollment.ErrUnknown
	}
	return found[0], nil
}

func (e *EnrollmentTokens) Page(ctx context.Context, asked *agentv1.EnrollmentTokenQuery, tenants []string, at time.Time) (*agentv1.EnrollmentTokenPage, error) {
	limit := int(asked.GetLimit())
	if limit <= 0 {
		limit = DefaultPageSize
	}
	limit = min(limit, MaxPageSize)

	where := []string{"tenant_id = ANY($1)"}
	arguments := []any{tenants}
	place := func(value any) string {
		arguments = append(arguments, value)
		return "$" + strconv.Itoa(len(arguments))
	}
	if named := asked.GetTenantIds(); len(named) > 0 {
		where = append(where, "tenant_id = ANY("+place(named)+")")
	}
	if !asked.GetLapsed() {
		where = append(where, "revoked_at IS NULL AND used < uses AND expires_at > "+place(at.UTC()))
	}
	if asked.GetCursor() != "" {
		minted, id, err := decodeTokenCursor(asked.GetCursor())
		if err != nil {
			return nil, err
		}
		where = append(where, "(minted_at, token_id) < ("+place(minted)+", "+place(id)+")")
	}

	rows, err := e.store.pool.Query(ctx, "SELECT "+mintedColumns+" FROM enrollment_tokens WHERE "+strings.Join(where, " AND ")+
		" ORDER BY minted_at DESC, token_id DESC LIMIT "+place(limit+1), arguments...)
	if err != nil {
		return nil, fmt.Errorf("list enrollment tokens: %w", err)
	}
	found, err := pgx.CollectRows(rows, restoreToken)
	if err != nil {
		return nil, fmt.Errorf("list enrollment tokens: %w", err)
	}
	page := &agentv1.EnrollmentTokenPage{Tokens: found}
	if len(found) > limit {
		page.Tokens = found[:limit]
		last := page.Tokens[limit-1]
		page.NextCursor = encodeTokenCursor(last.GetMintedAt().AsTime(), last.GetTokenId())
	}
	return page, nil
}

// One transaction under the token's lock: the token is decided again as it is
// now, a key it enrolled is answered with what it was issued, and otherwise the
// token is spent once, the agent registered when the token names a prefix,
// bound to the certificate signed for it, and the enrollment recorded with it.
func (e *EnrollmentTokens) Enroll(ctx context.Context, asked enrollment.Enrolling) (enrollment.Enrolled, error) {
	transaction, err := e.store.pool.Begin(ctx)
	if err != nil {
		return enrollment.Enrolled{}, fmt.Errorf("begin an enrollment: %w", err)
	}
	defer func() { _ = transaction.Rollback(ctx) }()

	token, err := heldToken(ctx, transaction, "secret_sha256 = $1", asked.Secret[:])
	if err != nil {
		return enrollment.Enrolled{}, err
	}
	if err := enrollment.Usable(token, asked.At); err != nil {
		return enrollment.Enrolled{}, err
	}
	if named := enrollment.Name(token, asked.PublicKey); named != asked.AgentID {
		return enrollment.Enrolled{}, fmt.Errorf("an enrollment signed as %s was asked with a key the token names %s", asked.AgentID, named)
	}
	key := sha256.Sum256(asked.PublicKey)
	if again, err := answeredBefore(ctx, transaction, token, key); err != nil || again.Again {
		return again, err
	}
	if enrollment.UsedUp(token) {
		return enrollment.Enrolled{}, enrollment.ErrUsedUp
	}

	move := agent.Move{
		Identity:  asked.Identity,
		Actor:     token.GetMintedBy(),
		At:        asked.At,
		Authority: asked.Authority,
		Note:      "enrolled with token " + token.GetTokenId(),
	}
	if token.GetNamePrefix() != "" {
		registered, line, err := agent.Register(enrollment.Registration(token, asked.AgentID, asked.Asked), token.GetMintedBy(), asked.At)
		if err != nil {
			return enrollment.Enrolled{}, err
		}
		if err := registerWithin(ctx, transaction, registered, line); err != nil {
			return enrollment.Enrolled{}, err
		}
	}
	var state string
	err = transaction.QueryRow(ctx, "SELECT state FROM agents WHERE agent_id = $1 AND tenant_id = $2 FOR UPDATE",
		asked.AgentID, token.GetTenantId()).Scan(&state)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return enrollment.Enrolled{}, fmt.Errorf("%w: %s in %s", enrollment.ErrUnregistered, asked.AgentID, token.GetTenantId())
	case err != nil:
		return enrollment.Enrolled{}, fmt.Errorf("read agent %s: %w", asked.AgentID, err)
	case agent.State(state).Final():
		return enrollment.Enrolled{}, fmt.Errorf("%w: %s is %s", enrollment.ErrUnregistered, asked.AgentID, state)
	}
	held, moved, err := moveWithin(ctx, transaction, asked.AgentID, move,
		"SELECT "+agentColumns+" FROM agents WHERE agent_id = $1 FOR UPDATE", []any{asked.AgentID})
	if err != nil {
		return enrollment.Enrolled{}, err
	}

	if _, err := transaction.Exec(ctx, `INSERT INTO agent_enrollments
		(token_id, key_sha256, agent_id, fingerprint, certificate_pem, enrolled_at) VALUES ($1, $2, $3, $4, $5, $6)`,
		token.GetTokenId(), key[:], asked.AgentID, moved.GetIdentity().GetFingerprintSha256(), asked.CertificatePEM, asked.At.UTC()); err != nil {
		return enrollment.Enrolled{}, fmt.Errorf("record the enrollment of %s: %w", asked.AgentID, err)
	}
	if _, err := transaction.Exec(ctx, `UPDATE enrollment_tokens SET used = used + 1 WHERE token_id = $1`, token.GetTokenId()); err != nil {
		return enrollment.Enrolled{}, fmt.Errorf("spend enrollment token %s: %w", token.GetTokenId(), err)
	}
	token.Used++

	draft := asked.Draft
	draft.Target, draft.Tenant = asked.AgentID, token.GetTenantId()
	draft.Change = audit.Change{Before: held.GetIdentity().GetFingerprintSha256(), After: token.GetTokenId()}
	if err := recordAudit(ctx, transaction, draft); err != nil {
		return enrollment.Enrolled{}, err
	}
	if err := transaction.Commit(ctx); err != nil {
		return enrollment.Enrolled{}, fmt.Errorf("commit the enrollment of %s: %w", asked.AgentID, err)
	}
	return enrollment.Enrolled{Token: token, Agent: moved, CertificatePEM: asked.CertificatePEM}, nil
}

// A key the token enrolled is answered again with the certificate it was
// issued, for as long as that certificate is the one the agent holds: once a
// renewal or another enrollment replaced it, what was lost is gone.
func answeredBefore(ctx context.Context, transaction pgx.Tx, token *agentv1.EnrollmentToken, key [sha256.Size]byte) (enrollment.Enrolled, error) {
	var (
		agentID, fingerprint string
		certificate          []byte
	)
	err := transaction.QueryRow(ctx, `SELECT agent_id, fingerprint, certificate_pem FROM agent_enrollments
		WHERE token_id = $1 AND key_sha256 = $2`, token.GetTokenId(), key[:]).Scan(&agentID, &fingerprint, &certificate)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return enrollment.Enrolled{}, nil
	case err != nil:
		return enrollment.Enrolled{}, fmt.Errorf("read what enrollment token %s answered: %w", token.GetTokenId(), err)
	}
	rows, err := transaction.Query(ctx, "SELECT "+agentColumns+" FROM agents WHERE agent_id = $1", agentID)
	if err != nil {
		return enrollment.Enrolled{}, fmt.Errorf("read agent %s: %w", agentID, err)
	}
	held, err := pgx.CollectRows(rows, restoreAgent)
	switch {
	case err != nil:
		return enrollment.Enrolled{}, fmt.Errorf("read agent %s: %w", agentID, err)
	case len(held) == 0 || held[0].GetIdentity().GetFingerprintSha256() != fingerprint:
		return enrollment.Enrolled{}, enrollment.ErrSuperseded
	}
	return enrollment.Enrolled{Token: token, Agent: held[0], CertificatePEM: bytes.Clone(certificate), Again: true}, nil
}

func heldToken(ctx context.Context, transaction pgx.Tx, condition string, arguments ...any) (*agentv1.EnrollmentToken, error) {
	rows, err := transaction.Query(ctx, "SELECT "+mintedColumns+" FROM enrollment_tokens WHERE "+condition+" FOR UPDATE", arguments...)
	if err != nil {
		return nil, fmt.Errorf("read an enrollment token: %w", err)
	}
	found, err := pgx.CollectRows(rows, restoreToken)
	if err != nil {
		return nil, fmt.Errorf("read an enrollment token: %w", err)
	}
	if len(found) == 0 {
		return nil, enrollment.ErrUnknown
	}
	return found[0], nil
}

func restoreToken(row pgx.CollectableRow) (*agentv1.EnrollmentToken, error) {
	var (
		one                 agentv1.EnrollmentToken
		schemaVersion       int32
		agentID, prefix     string
		uses, used          int32
		mintedAt, expiresAt time.Time
		revokedAt           *time.Time
	)
	if err := row.Scan(&one.TokenId, &schemaVersion, &one.TenantId, &agentID, &prefix, &uses, &used, &one.Note,
		&one.MintedBy, &mintedAt, &expiresAt, &one.RevokedBy, &revokedAt); err != nil {
		return nil, err
	}
	one.SchemaVersion, one.Uses, one.Used = uint32(schemaVersion), uint32(uses), uint32(used)
	if agentID != "" {
		one.Scope = &agentv1.EnrollmentToken_AgentId{AgentId: agentID}
	} else {
		one.Scope = &agentv1.EnrollmentToken_NamePrefix{NamePrefix: prefix}
	}
	one.MintedAt, one.ExpiresAt = timestamppb.New(mintedAt.UTC()), timestamppb.New(expiresAt.UTC())
	if revokedAt != nil {
		one.RevokedAt = timestamppb.New(revokedAt.UTC())
	}
	return &one, nil
}

func encodeTokenCursor(minted time.Time, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(minted.UnixMicro(), 10) + "/" + id))
}

func decodeTokenCursor(token string) (time.Time, string, error) {
	payload, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return time.Time{}, "", enrollment.ErrCursor
	}
	written, id, found := strings.Cut(string(payload), "/")
	if !found || !enrollment.ValidID(id) {
		return time.Time{}, "", enrollment.ErrCursor
	}
	micros, err := strconv.ParseInt(written, 10, 64)
	if err != nil {
		return time.Time{}, "", enrollment.ErrCursor
	}
	return time.UnixMicro(micros).UTC(), id, nil
}
