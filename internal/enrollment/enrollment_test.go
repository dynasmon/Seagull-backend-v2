package enrollment_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/agentidentity"
	"github.com/dynasmon/Seagull-backend-v2/internal/enrollment"
	agentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/agent/v1"
)

var minted = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

func forAgent(agentID string) *agentv1.EnrollmentTokenRequest {
	return &agentv1.EnrollmentTokenRequest{
		TenantId:  "acme",
		Scope:     &agentv1.EnrollmentTokenRequest_AgentId{AgentId: agentID},
		ExpiresAt: timestamppb.New(minted.Add(time.Hour)),
	}
}

func forPrefix(prefix string, uses uint32) *agentv1.EnrollmentTokenRequest {
	return &agentv1.EnrollmentTokenRequest{
		TenantId:  "acme",
		Scope:     &agentv1.EnrollmentTokenRequest_NamePrefix{NamePrefix: prefix},
		ExpiresAt: timestamppb.New(minted.Add(24 * time.Hour)),
		Uses:      uses,
	}
}

func TestATokenIsMintedAsItWasAskedAndKeptOnlyAsADigest(t *testing.T) {
	token, err := enrollment.Mint(forAgent("web-01"), "operator", minted)
	if err != nil {
		t.Fatal(err)
	}
	held := token.Token
	if held.GetTenantId() != "acme" || held.GetAgentId() != "web-01" || held.GetUses() != 1 || held.GetUsed() != 0 ||
		held.GetMintedBy() != "operator" || !held.GetMintedAt().AsTime().Equal(minted) ||
		!held.GetExpiresAt().AsTime().Equal(minted.Add(time.Hour)) || held.GetSchemaVersion() != enrollment.SchemaVersion {
		t.Fatalf("minted as %v", held)
	}
	if !enrollment.ValidID(held.GetTokenId()) {
		t.Fatalf("the token is named %q", held.GetTokenId())
	}
	if !strings.HasPrefix(token.Secret, "sgt1_") || len(token.Secret) != 48 {
		t.Fatalf("the secret is %q", token.Secret)
	}
	digest, readable := enrollment.DigestOf(token.Secret)
	if !readable || digest != token.Digest || digest != sha256.Sum256([]byte(token.Secret)) {
		t.Fatal("the secret is not kept as the digest of what was shown")
	}

	again, err := enrollment.Mint(forAgent("web-01"), "operator", minted)
	if err != nil {
		t.Fatal(err)
	}
	if again.Secret == token.Secret || again.Token.GetTokenId() == held.GetTokenId() {
		t.Fatal("two tokens were drawn alike")
	}
}

func TestATokenIsRefusedWhatItCannotPromise(t *testing.T) {
	tooLong := forAgent("web-01")
	tooLong.ExpiresAt = timestamppb.New(minted.Add(enrollment.Longest + time.Second))
	past := forAgent("web-01")
	past.ExpiresAt = timestamppb.New(minted)
	never := forAgent("web-01")
	never.ExpiresAt = nil
	reused := forAgent("web-01")
	reused.Uses = 2
	noScope := forAgent("web-01")
	noScope.Scope = nil
	noTenant := forAgent("web-01")
	noTenant.TenantId = ""
	noted := forAgent("web-01")
	noted.Note = strings.Repeat("n", 513)

	for name, asked := range map[string]*agentv1.EnrollmentTokenRequest{
		"no expiry":                  never,
		"an expiry already passed":   past,
		"an expiry beyond 30 days":   tooLong,
		"an agent's token reused":    reused,
		"no scope":                   noScope,
		"no tenant":                  noTenant,
		"a note too long":            noted,
		"an unusable agent":          forAgent("-web"),
		"a prefix too long":          forPrefix(strings.Repeat("p", enrollment.MaxPrefixLength+1), 1),
		"a prefix an agent can't be": forPrefix("web/fleet", 1),
		"more uses than offered":     forPrefix("web", enrollment.MaxUses+1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := enrollment.Mint(asked, "operator", minted); !errors.Is(err, enrollment.ErrMalformed) {
				t.Fatalf("minted: %v", err)
			}
		})
	}
	if _, err := enrollment.Mint(forAgent("web-01"), "", minted); !errors.Is(err, enrollment.ErrNoActor) {
		t.Fatalf("a token nobody minted was minted: %v", err)
	}
	longest := forPrefix(strings.Repeat("p", enrollment.MaxPrefixLength), enrollment.MaxUses)
	longest.ExpiresAt = timestamppb.New(minted.Add(enrollment.Longest))
	if _, err := enrollment.Mint(longest, "operator", minted); err != nil {
		t.Fatalf("the widest token offered was refused: %v", err)
	}
}

func TestOnlyASecretInTheShapeMintedIsRead(t *testing.T) {
	token, err := enrollment.Mint(forAgent("web-01"), "operator", minted)
	if err != nil {
		t.Fatal(err)
	}
	for name, secret := range map[string]string{
		"empty":          "",
		"another prefix": "sgt2_" + token.Secret[5:],
		"short":          token.Secret[:47],
		"long":           token.Secret + "A",
		"padded":         token.Secret[:47] + "=",
		"not base64url":  token.Secret[:47] + "+",
	} {
		if _, readable := enrollment.DigestOf(secret); readable {
			t.Errorf("a secret %s was read", name)
		}
	}
}

// A prefix names an installation by its key, so the same key is always the
// same agent and asking again is answered as that agent.
func TestATokenNamesTheInstallationItEnrolls(t *testing.T) {
	key := []byte("the DER of a public key")
	digest := sha256.Sum256(key)

	byPrefix, err := enrollment.Mint(forPrefix("web", 3), "operator", minted)
	if err != nil {
		t.Fatal(err)
	}
	named := enrollment.Name(byPrefix.Token, key)
	if named != "web-"+hex.EncodeToString(digest[:12]) || !agentidentity.Valid(named) {
		t.Fatalf("named %q", named)
	}
	if enrollment.Name(byPrefix.Token, []byte("another key")) == named {
		t.Fatal("two keys were given one name")
	}
	widest, err := enrollment.Mint(forPrefix(strings.Repeat("p", enrollment.MaxPrefixLength), 1), "operator", minted)
	if err != nil {
		t.Fatal(err)
	}
	if !agentidentity.Valid(enrollment.Name(widest.Token, key)) {
		t.Fatal("the longest prefix names an agent the gateway cannot read")
	}

	byAgent, err := enrollment.Mint(forAgent("web-01"), "operator", minted)
	if err != nil {
		t.Fatal(err)
	}
	if enrollment.Name(byAgent.Token, key) != "web-01" {
		t.Fatal("a token naming an agent named another")
	}
}

func TestATokenEnrollsUntilItExpiresIsRevokedOrIsUsedUp(t *testing.T) {
	token, err := enrollment.Mint(forPrefix("web", 2), "operator", minted)
	if err != nil {
		t.Fatal(err)
	}
	held := token.Token
	if err := enrollment.Usable(held, minted.Add(time.Hour)); err != nil {
		t.Fatalf("a fresh token was refused: %v", err)
	}
	if err := enrollment.Usable(held, minted.Add(24*time.Hour)); !errors.Is(err, enrollment.ErrExpired) {
		t.Fatalf("an expired token answered %v", err)
	}
	held.Used = 2
	if !enrollment.UsedUp(held) || enrollment.InForce(held, minted) {
		t.Fatal("a token used up is in force")
	}

	fresh, err := enrollment.Mint(forPrefix("web", 2), "operator", minted)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := enrollment.Revoke(fresh.Token, enrollment.Revocation{Actor: "operator", At: minted.Add(time.Minute), Note: "leaked"})
	if err != nil {
		t.Fatal(err)
	}
	if err := enrollment.Usable(revoked, minted.Add(2*time.Minute)); !errors.Is(err, enrollment.ErrRevoked) {
		t.Fatalf("a revoked token answered %v", err)
	}
	if revoked.GetRevokedBy() != "operator" || !revoked.GetRevokedAt().AsTime().Equal(minted.Add(time.Minute)) {
		t.Fatalf("revoked as %v", revoked)
	}
	if _, err := enrollment.Revoke(revoked, enrollment.Revocation{Actor: "operator", At: minted.Add(2 * time.Minute)}); !errors.Is(err, enrollment.ErrLapsed) {
		t.Fatalf("a token was revoked twice: %v", err)
	}
	if _, err := enrollment.Revoke(fresh.Token, enrollment.Revocation{At: minted}); !errors.Is(err, enrollment.ErrNoActor) {
		t.Fatalf("a revocation by nobody was taken: %v", err)
	}
}

// What an installation that enrolls with a prefix token becomes is registered
// with what it says it is and in the token's tenant, which it never names.
func TestAnInstallationIsRegisteredInTheTokensTenant(t *testing.T) {
	token, err := enrollment.Mint(forPrefix("web", 2), "operator", minted)
	if err != nil {
		t.Fatal(err)
	}
	asked := &agentv1.EnrollmentRequest{
		Platform:     &agentv1.Platform{Os: "linux", Architecture: "amd64", Hostname: "web-host"},
		AgentVersion: "0.1.0",
	}
	registration := enrollment.Registration(token.Token, "web-abc", asked)
	if registration.GetAgentId() != "web-abc" || registration.GetTenantId() != "acme" ||
		registration.GetPlatform().GetHostname() != "web-host" || registration.GetAgentVersion() != "0.1.0" ||
		!strings.Contains(registration.GetNote(), token.Token.GetTokenId()) {
		t.Fatalf("registered as %v", registration)
	}
}
