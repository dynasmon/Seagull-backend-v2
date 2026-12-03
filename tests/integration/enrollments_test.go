//go:build integration

package integration_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/agent"
	"github.com/dynasmon/Seagull-backend-v2/internal/enrollment"
	"github.com/dynasmon/Seagull-backend-v2/internal/postgres"
	agentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/agent/v1"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
)

func mintedFor(t *testing.T, ctx context.Context, store *postgres.Store, asked *agentv1.EnrollmentTokenRequest, at time.Time) enrollment.Minted {
	t.Helper()
	if asked.ExpiresAt == nil {
		asked.ExpiresAt = timestamppb.New(at.Add(time.Hour))
	}
	minted, err := enrollment.Mint(asked, "it-admin", at)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	if err := store.EnrollmentTokens().Mint(ctx, minted, drafted(auditv1.Event_ACTION_ENROLLMENT_TOKEN_MINTED)); err != nil {
		t.Fatalf("keep the token: %v", err)
	}
	return minted
}

func publicKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 44)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

// What the platform signed for an installation, as the listener hands it to
// the store: the name the token gives the key, and a certificate for it.
func enrolling(t *testing.T, token enrollment.Minted, key []byte, at time.Time) enrollment.Enrolling {
	t.Helper()
	name := enrollment.Name(token.Token, key)
	identity := certificateFor(t, name, at)
	return enrollment.Enrolling{
		Secret: token.Digest, PublicKey: key, AgentID: name, Identity: identity,
		Asked:          &agentv1.EnrollmentRequest{Platform: &agentv1.Platform{Os: "linux", Architecture: "amd64", Hostname: "host"}, AgentVersion: "0.1.0"},
		CertificatePEM: []byte("certificate of " + identity.GetFingerprintSha256()),
		Authority:      "Integration Agent CA", At: at,
		Draft: drafted(auditv1.Event_ACTION_AGENT_ENROLLED),
	}
}

func TestAPendingAgentEnrollsOnceWithItsTokenAndALostAnswerIsAnsweredAgainOnPostgresql(t *testing.T) {
	store := migratedAlertStore(t, alertStoreAddress(t))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	tenant, at := isolated(t), time.Now().UTC().Truncate(time.Millisecond)
	agentID := registeredIn(t, ctx, store, tenant)
	token := mintedFor(t, ctx, store, &agentv1.EnrollmentTokenRequest{
		TenantId: tenant, Scope: &agentv1.EnrollmentTokenRequest_AgentId{AgentId: agentID},
	}, at)
	tokens := store.EnrollmentTokens()

	key := publicKey(t)
	first := enrolling(t, token, key, at.Add(time.Second))
	enrolled, err := tokens.Enroll(ctx, first)
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if enrolled.Again || enrolled.Agent.GetState() != agentv1.State_STATE_ACTIVE ||
		enrolled.Agent.GetIdentity().GetFingerprintSha256() != first.Identity.GetFingerprintSha256() ||
		enrolled.Token.GetUsed() != 1 {
		t.Fatalf("enrolled as %v", enrolled)
	}

	again := enrolling(t, token, key, at.Add(2*time.Second))
	answered, err := tokens.Enroll(ctx, again)
	if err != nil || !answered.Again || !bytes.Equal(answered.CertificatePEM, first.CertificatePEM) ||
		answered.Agent.GetIdentity().GetFingerprintSha256() != first.Identity.GetFingerprintSha256() {
		t.Fatalf("a lost answer was answered with %q (%v), want the certificate issued first", answered.CertificatePEM, err)
	}
	if _, err := tokens.Enroll(ctx, enrolling(t, token, publicKey(t), at.Add(3*time.Second))); !errors.Is(err, enrollment.ErrUsedUp) {
		t.Fatalf("another key was answered %v", err)
	}

	renewed := certificateFor(t, agentID, at.Add(10*time.Minute))
	if _, err := store.Agents().Renew(ctx, agentID, agent.Move{
		Identity: renewed, Actor: agentID, At: at.Add(10 * time.Minute), Authority: "Integration Agent CA",
		PresentedFingerprint: first.Identity.GetFingerprintSha256(),
	}, drafted(auditv1.Event_ACTION_AGENT_RENEWED)); err != nil {
		t.Fatalf("renew: %v", err)
	}
	if _, err := tokens.Enroll(ctx, enrolling(t, token, key, at.Add(20*time.Minute))); !errors.Is(err, enrollment.ErrSuperseded) {
		t.Fatalf("an answer a renewal replaced was answered again: %v", err)
	}
}

func TestATokenNamingAPrefixRegistersEachKeyItEnrollsInItsTenantOnPostgresql(t *testing.T) {
	store := migratedAlertStore(t, alertStoreAddress(t))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	tenant, at := isolated(t), time.Now().UTC().Truncate(time.Millisecond)
	token := mintedFor(t, ctx, store, &agentv1.EnrollmentTokenRequest{
		TenantId: tenant, Scope: &agentv1.EnrollmentTokenRequest_NamePrefix{NamePrefix: "it-fleet"}, Uses: 2,
	}, at)
	tokens := store.EnrollmentTokens()

	keys := [][]byte{publicKey(t), publicKey(t)}
	var names []string
	for index, key := range keys {
		enrolled, err := tokens.Enroll(ctx, enrolling(t, token, key, at.Add(time.Duration(index+1)*time.Second)))
		if err != nil {
			t.Fatalf("enroll the installation %d: %v", index, err)
		}
		held, err := store.Agents().Agent(ctx, enrolled.Agent.GetAgentId(), []string{tenant})
		if err != nil || held.GetState() != agentv1.State_STATE_ACTIVE || held.GetPlatform().GetHostname() != "host" ||
			held.GetAgentVersion() != "0.1.0" {
			t.Fatalf("installation %d is registered as %v (%v)", index, held, err)
		}
		names = append(names, held.GetAgentId())
	}
	if names[0] == names[1] || names[0] != enrollment.Name(token.Token, keys[0]) {
		t.Fatalf("named %v", names)
	}

	answered, err := tokens.Enroll(ctx, enrolling(t, token, keys[0], at.Add(time.Minute)))
	if err != nil || !answered.Again || answered.Token.GetUsed() != 2 {
		t.Fatalf("a key the token enrolled asking again was answered %v (%v)", answered, err)
	}
	if _, err := tokens.Enroll(ctx, enrolling(t, token, publicKey(t), at.Add(time.Minute))); !errors.Is(err, enrollment.ErrUsedUp) {
		t.Fatalf("a third installation was answered %v", err)
	}
}

func TestTwoInstallationsRacingOnOneTokenEnrollExactlyOneOnPostgresql(t *testing.T) {
	store := migratedAlertStore(t, alertStoreAddress(t))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	tenant, at := isolated(t), time.Now().UTC().Truncate(time.Millisecond)
	agentID := registeredIn(t, ctx, store, tenant)
	token := mintedFor(t, ctx, store, &agentv1.EnrollmentTokenRequest{
		TenantId: tenant, Scope: &agentv1.EnrollmentTokenRequest_AgentId{AgentId: agentID},
	}, at)

	const racers = 8
	answers := make([]error, racers)
	var group sync.WaitGroup
	for index := range racers {
		group.Go(func() {
			_, answers[index] = store.EnrollmentTokens().Enroll(ctx, enrolling(t, token, publicKey(t), at.Add(time.Second)))
		})
	}
	group.Wait()
	enrolled := 0
	for _, err := range answers {
		switch {
		case err == nil:
			enrolled++
		case !errors.Is(err, enrollment.ErrUsedUp):
			t.Fatalf("a racer was answered %v", err)
		}
	}
	if enrolled != 1 {
		t.Fatalf("%d installations enrolled with one token", enrolled)
	}
}

func TestATokenIsRefusedOnceItLapsedOrForWhatItCannotEnrollOnPostgresql(t *testing.T) {
	store := migratedAlertStore(t, alertStoreAddress(t))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	tenant, at := isolated(t), time.Now().UTC().Truncate(time.Millisecond)
	tokens := store.EnrollmentTokens()
	fleet := func() enrollment.Minted {
		return mintedFor(t, ctx, store, &agentv1.EnrollmentTokenRequest{
			TenantId: tenant, Scope: &agentv1.EnrollmentTokenRequest_NamePrefix{NamePrefix: "it-fleet"}, Uses: 5,
		}, at)
	}

	expired := fleet()
	if _, err := tokens.Enroll(ctx, enrolling(t, expired, publicKey(t), at.Add(time.Hour))); !errors.Is(err, enrollment.ErrExpired) {
		t.Fatalf("an expired token was answered %v", err)
	}

	revoked := fleet()
	if _, err := tokens.Revoke(ctx, revoked.Token.GetTokenId(), []string{"elsewhere"}, enrollment.Revocation{Actor: "it-admin", At: at},
		drafted(auditv1.Event_ACTION_ENROLLMENT_TOKEN_REVOKED)); !errors.Is(err, enrollment.ErrUnknown) {
		t.Fatalf("a token was revoked outside its tenant: %v", err)
	}
	if _, err := tokens.Revoke(ctx, revoked.Token.GetTokenId(), []string{tenant}, enrollment.Revocation{Actor: "it-admin", At: at},
		drafted(auditv1.Event_ACTION_ENROLLMENT_TOKEN_REVOKED)); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := tokens.Enroll(ctx, enrolling(t, revoked, publicKey(t), at.Add(time.Second))); !errors.Is(err, enrollment.ErrRevoked) {
		t.Fatalf("a revoked token was answered %v", err)
	}

	var unknown enrollment.Digest
	if _, err := tokens.Find(ctx, unknown); !errors.Is(err, enrollment.ErrUnknown) {
		t.Fatalf("a secret never minted was found: %v", err)
	}

	stranger := registeredIn(t, ctx, store, isolated(t))
	notHers, err := enrollment.Mint(&agentv1.EnrollmentTokenRequest{
		TenantId: tenant, Scope: &agentv1.EnrollmentTokenRequest_AgentId{AgentId: stranger},
		ExpiresAt: timestamppb.New(at.Add(time.Hour)),
	}, "it-admin", at)
	if err != nil {
		t.Fatal(err)
	}
	if err := tokens.Mint(ctx, notHers, drafted(auditv1.Event_ACTION_ENROLLMENT_TOKEN_MINTED)); !errors.Is(err, enrollment.ErrUnregistered) {
		t.Fatalf("a token was minted for another tenant's agent: %v", err)
	}

	gone := registeredIn(t, ctx, store, tenant)
	token := mintedFor(t, ctx, store, &agentv1.EnrollmentTokenRequest{
		TenantId: tenant, Scope: &agentv1.EnrollmentTokenRequest_AgentId{AgentId: gone},
	}, at)
	if _, err := store.Agents().Move(ctx, gone, []string{tenant}, agent.Move{
		To: agent.Decommissioned, Note: "the machine is gone", Actor: "it-admin", At: at,
	}, drafted(auditv1.Event_ACTION_AGENT_MOVED)); err != nil {
		t.Fatalf("decommission: %v", err)
	}
	if _, err := tokens.Enroll(ctx, enrolling(t, token, publicKey(t), at.Add(time.Second))); !errors.Is(err, enrollment.ErrUnregistered) {
		t.Fatalf("a decommissioned agent enrolled: %v", err)
	}
	again, err := enrollment.Mint(&agentv1.EnrollmentTokenRequest{
		TenantId: tenant, Scope: &agentv1.EnrollmentTokenRequest_AgentId{AgentId: gone},
		ExpiresAt: timestamppb.New(at.Add(time.Hour)),
	}, "it-admin", at)
	if err != nil {
		t.Fatal(err)
	}
	if err := tokens.Mint(ctx, again, drafted(auditv1.Event_ACTION_ENROLLMENT_TOKEN_MINTED)); !errors.Is(err, enrollment.ErrUnregistered) {
		t.Fatalf("a token was minted for a decommissioned agent: %v", err)
	}
}

// An agent back after its certificate expired enrolls again with a token
// naming it: a new key, the same identity and tenant, and the certificate it
// held replaced.
func TestAnAgentWhoseCertificateExpiredEnrollsAgainWithATokenNamingItOnPostgresql(t *testing.T) {
	store := migratedAlertStore(t, alertStoreAddress(t))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	tenant, at := isolated(t), time.Now().UTC().Truncate(time.Millisecond)
	agentID := registeredIn(t, ctx, store, tenant)
	expired := certificateFor(t, agentID, at.Add(-30*24*time.Hour))
	if _, err := store.Agents().Move(ctx, agentID, []string{tenant}, agent.Move{
		Identity: expired, Actor: "it-admin", At: at.Add(-30 * 24 * time.Hour), Authority: "Integration Agent CA",
	}, drafted(auditv1.Event_ACTION_AGENT_BOUND)); err != nil {
		t.Fatalf("bind: %v", err)
	}
	token := mintedFor(t, ctx, store, &agentv1.EnrollmentTokenRequest{
		TenantId: tenant, Scope: &agentv1.EnrollmentTokenRequest_AgentId{AgentId: agentID},
	}, at)

	again := enrolling(t, token, publicKey(t), at.Add(time.Second))
	enrolled, err := store.EnrollmentTokens().Enroll(ctx, again)
	if err != nil {
		t.Fatalf("enroll again: %v", err)
	}
	if enrolled.Agent.GetTenantId() != tenant || enrolled.Agent.GetIdentity().GetFingerprintSha256() != again.Identity.GetFingerprintSha256() {
		t.Fatalf("enrolled again as %v", enrolled.Agent)
	}
	admission, err := store.Agents().Admission(ctx, agentID)
	if err != nil || admission.GetReplacedFingerprintSha256() != expired.GetFingerprintSha256() {
		t.Fatalf("the admission says %v (%v), want the expired certificate replaced", admission, err)
	}
}

func TestTokensAreListedWithinTheCallersTenantsNewestFirstOnPostgresql(t *testing.T) {
	store := migratedAlertStore(t, alertStoreAddress(t))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	tenant, elsewhere, at := isolated(t), isolated(t), time.Now().UTC().Truncate(time.Millisecond)
	fleet := func(within string, offset time.Duration) enrollment.Minted {
		return mintedFor(t, ctx, store, &agentv1.EnrollmentTokenRequest{
			TenantId: within, Scope: &agentv1.EnrollmentTokenRequest_NamePrefix{NamePrefix: "it-fleet"}, Uses: 3,
		}, at.Add(offset))
	}
	oldest, revoked, newest := fleet(tenant, 0), fleet(tenant, time.Second), fleet(tenant, 2*time.Second)
	fleet(elsewhere, 3*time.Second)
	spent := mintedFor(t, ctx, store, &agentv1.EnrollmentTokenRequest{
		TenantId: tenant, Scope: &agentv1.EnrollmentTokenRequest_NamePrefix{NamePrefix: "it-once"},
	}, at.Add(500*time.Millisecond))
	if _, err := store.EnrollmentTokens().Enroll(ctx, enrolling(t, spent, publicKey(t), at.Add(time.Second))); err != nil {
		t.Fatalf("spend: %v", err)
	}
	if _, err := store.EnrollmentTokens().Revoke(ctx, revoked.Token.GetTokenId(), []string{tenant},
		enrollment.Revocation{Actor: "it-admin", At: at.Add(5 * time.Second)}, drafted(auditv1.Event_ACTION_ENROLLMENT_TOKEN_REVOKED)); err != nil {
		t.Fatal(err)
	}

	listed := func(asked *agentv1.EnrollmentTokenQuery) []string {
		var named []string
		for range 10 {
			page, err := store.EnrollmentTokens().Page(ctx, asked, []string{tenant}, at.Add(time.Minute))
			if err != nil {
				t.Fatalf("list: %v", err)
			}
			for _, token := range page.GetTokens() {
				named = append(named, token.GetTokenId())
			}
			if asked.Cursor = page.GetNextCursor(); asked.Cursor == "" {
				return named
			}
		}
		t.Fatal("the listing never ended")
		return nil
	}
	if got := listed(&agentv1.EnrollmentTokenQuery{Limit: 1}); !slices.Equal(got, []string{newest.Token.GetTokenId(), oldest.Token.GetTokenId()}) {
		t.Fatalf("listed %v, want the two in force newest first", got)
	}
	if got := listed(&agentv1.EnrollmentTokenQuery{Lapsed: true}); len(got) != 4 || got[1] != revoked.Token.GetTokenId() ||
		got[2] != spent.Token.GetTokenId() {
		t.Fatalf("listed %v with the lapsed, want all four of the tenant's", got)
	}
}
