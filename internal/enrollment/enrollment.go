// Package enrollment states the tokens an installation enrolls itself with: what
// a token lets an installation become, for how long and how many times, and
// the name it gives one. A token is a credential, so the platform keeps only the
// digest of its secret, reads a secret only in the shape it was minted in, and
// names a token everywhere else by an identifier of its own. A token stops
// enrolling anything once it expired or was revoked, and stops enrolling one
// more installation once used up; a key it enrolled asking again is not one
// more, and is answered with what it was issued.
package enrollment

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/agentidentity"
	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/event"
	agentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/agent/v1"
)

const SchemaVersion = 1

const (
	Longest         = 30 * 24 * time.Hour
	MaxUses         = 10000
	MaxPrefixLength = 32
	MaxNoteLength   = 512

	secretPrefix = "sgt1_"
	secretBytes  = 32
	nameBytes    = 12
)

var (
	ErrMalformed = errors.New("the request does not describe an enrollment token the platform mints")
	ErrNoActor   = errors.New("a token is attributable or it is not minted")
	ErrUnknown   = errors.New("no enrollment token is held under that identifier, or it is outside this caller's tenants")
	ErrLapsed    = errors.New("the enrollment token has lapsed: it expired, was revoked or was used up")
	ErrExpired   = errors.New("the enrollment token expired")
	ErrRevoked   = errors.New("the enrollment token was revoked")
	ErrUsedUp    = errors.New("the enrollment token enrolled every installation it may")
	ErrCursor    = errors.New("the cursor was not issued for this listing")

	ErrUnregistered = errors.New("the token names an agent its tenant has not registered, or one revoked or decommissioned")
	ErrSuperseded   = errors.New("the certificate this enrollment was answered with is no longer the agent's")
)

type Digest [sha256.Size]byte

type Minted struct {
	Token  *agentv1.EnrollmentToken
	Secret string
	Digest Digest
}

// The actor is whoever proved who they are on the connection and the instant
// is the platform's. What the token lets an installation become is decided
// here, once: an installation enrolling with it names nothing.
func Mint(asked *agentv1.EnrollmentTokenRequest, actor string, at time.Time) (Minted, error) {
	if actor == "" {
		return Minted{}, ErrNoActor
	}
	if !event.ValidIdentifier(asked.GetTenantId()) || len(asked.GetTenantId()) > event.MaxTenantIDLength {
		return Minted{}, fmt.Errorf("%w: %s is not a usable tenant identifier", ErrMalformed, quoted(asked.GetTenantId()))
	}
	uses := max(asked.GetUses(), 1)
	token := &agentv1.EnrollmentToken{SchemaVersion: SchemaVersion, TenantId: asked.GetTenantId(), Uses: uses}
	switch scope := asked.GetScope().(type) {
	case *agentv1.EnrollmentTokenRequest_AgentId:
		if !agentidentity.Valid(scope.AgentId) {
			return Minted{}, fmt.Errorf("%w: %s is not a usable agent identifier", ErrMalformed, quoted(scope.AgentId))
		}
		if uses > 1 {
			return Minted{}, fmt.Errorf("%w: a token naming one agent enrolls it once", ErrMalformed)
		}
		token.Scope = &agentv1.EnrollmentToken_AgentId{AgentId: scope.AgentId}
	case *agentv1.EnrollmentTokenRequest_NamePrefix:
		if len(scope.NamePrefix) > MaxPrefixLength || !agentidentity.Valid(scope.NamePrefix) {
			return Minted{}, fmt.Errorf("%w: %s is not a prefix of at most %d bytes an agent identifier may start with",
				ErrMalformed, quoted(scope.NamePrefix), MaxPrefixLength)
		}
		if uses > MaxUses {
			return Minted{}, fmt.Errorf("%w: a token enrolls at most %d installations", ErrMalformed, MaxUses)
		}
		token.Scope = &agentv1.EnrollmentToken_NamePrefix{NamePrefix: scope.NamePrefix}
	default:
		return Minted{}, fmt.Errorf("%w: a token names an agent or a prefix", ErrMalformed)
	}
	if err := noted(asked.GetNote()); err != nil {
		return Minted{}, err
	}
	at = kept(at)
	expires, err := expiry(asked.GetExpiresAt(), at)
	if err != nil {
		return Minted{}, err
	}

	if token.TokenId, err = newID(); err != nil {
		return Minted{}, err
	}
	var drawn [secretBytes]byte
	if _, err := rand.Read(drawn[:]); err != nil {
		return Minted{}, fmt.Errorf("draw an enrollment token: %w", err)
	}
	secret := secretPrefix + base64.RawURLEncoding.EncodeToString(drawn[:])
	token.Note, token.MintedBy = asked.GetNote(), actor
	token.MintedAt, token.ExpiresAt = timestamppb.New(at), timestamppb.New(expires)
	return Minted{Token: token, Secret: secret, Digest: sha256.Sum256([]byte(secret))}, nil
}

func DigestOf(secret string) (Digest, bool) {
	encoded, prefixed := strings.CutPrefix(secret, secretPrefix)
	if !prefixed || len(encoded) != base64.RawURLEncoding.EncodedLen(secretBytes) {
		return Digest{}, false
	}
	if _, err := base64.RawURLEncoding.Strict().DecodeString(encoded); err != nil {
		return Digest{}, false
	}
	return sha256.Sum256([]byte(secret)), true
}

// The agent an installation becomes: the one the token names, or the token's
// prefix and the first bytes of the SHA-256 of the public key it asked with,
// so one key is always one name.
func Name(token *agentv1.EnrollmentToken, publicKey []byte) string {
	if agentID := token.GetAgentId(); agentID != "" {
		return agentID
	}
	digest := sha256.Sum256(publicKey)
	return token.GetNamePrefix() + "-" + hex.EncodeToString(digest[:nameBytes])
}

func Usable(token *agentv1.EnrollmentToken, at time.Time) error {
	switch {
	case token.GetRevokedAt() != nil:
		return ErrRevoked
	case !at.Before(token.GetExpiresAt().AsTime()):
		return ErrExpired
	}
	return nil
}

func UsedUp(token *agentv1.EnrollmentToken) bool { return token.GetUsed() >= token.GetUses() }

func InForce(token *agentv1.EnrollmentToken, at time.Time) bool {
	return Usable(token, at) == nil && !UsedUp(token)
}

type Enrolling struct {
	Secret         Digest
	PublicKey      []byte
	Asked          *agentv1.EnrollmentRequest
	AgentID        string
	Identity       *agentv1.Identity
	CertificatePEM []byte
	Authority      string
	At             time.Time
	Draft          audit.Draft
}

// What it became. Again is an installation asking with a key the token already
// enrolled, answered with the certificate it was issued then.
type Enrolled struct {
	Token          *agentv1.EnrollmentToken
	Agent          *agentv1.Agent
	CertificatePEM []byte
	Again          bool
}

type Revocation struct {
	Note  string
	Actor string
	At    time.Time
}

func Revoke(held *agentv1.EnrollmentToken, revocation Revocation) (*agentv1.EnrollmentToken, error) {
	if revocation.Actor == "" {
		return nil, ErrNoActor
	}
	if err := noted(revocation.Note); err != nil {
		return nil, err
	}
	at := kept(revocation.At)
	if !InForce(held, at) {
		return nil, fmt.Errorf("%w: %s", ErrLapsed, held.GetTokenId())
	}
	revoked, _ := proto.Clone(held).(*agentv1.EnrollmentToken)
	revoked.RevokedBy, revoked.RevokedAt = revocation.Actor, timestamppb.New(at)
	return revoked, nil
}

func Registration(token *agentv1.EnrollmentToken, agentID string, asked *agentv1.EnrollmentRequest) *agentv1.Registration {
	return &agentv1.Registration{
		AgentId:      agentID,
		TenantId:     token.GetTenantId(),
		Platform:     asked.GetPlatform(),
		AgentVersion: asked.GetAgentVersion(),
		Note:         "enrolled with token " + token.GetTokenId(),
	}
}

func expiry(asked *timestamppb.Timestamp, at time.Time) (time.Time, error) {
	if asked == nil {
		return time.Time{}, fmt.Errorf("%w: the expiry is required: a token that never lapses is a standing credential", ErrMalformed)
	}
	if !asked.IsValid() {
		return time.Time{}, fmt.Errorf("%w: the expiry is not an instant", ErrMalformed)
	}
	expires := kept(asked.AsTime())
	switch {
	case !expires.After(at):
		return time.Time{}, fmt.Errorf("%w: the expiry is not after the moment the token is minted", ErrMalformed)
	case expires.Sub(at) > Longest:
		return time.Time{}, fmt.Errorf("%w: a token lasts %d days at most", ErrMalformed, Longest/(24*time.Hour))
	}
	return expires, nil
}

func noted(note string) error {
	switch {
	case len(note) > MaxNoteLength:
		return fmt.Errorf("%w: the note is longer than %d bytes", ErrMalformed, MaxNoteLength)
	case !utf8.ValidString(note) || strings.IndexFunc(note, unicode.IsControl) >= 0:
		return fmt.Errorf("%w: the note carries a control character", ErrMalformed)
	}
	return nil
}

func kept(at time.Time) time.Time { return at.UTC().Truncate(time.Microsecond) }

func quoted(value string) string { return strconv.Quote(value[:min(len(value), 64)]) }
