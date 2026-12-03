package control

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/authz"
	"github.com/dynasmon/Seagull-backend-v2/internal/enrollment"
	"github.com/dynasmon/Seagull-backend-v2/internal/pki"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/httpx"
	agentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/agent/v1"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
	controlv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/control/v1"
)

const (
	EnrollmentTokensPath      = "/v1/enrollment-tokens"
	EnrollmentTokenSearch     = "/v1/enrollment-tokens/search"
	EnrollmentTokenRevocation = "/v1/enrollment-tokens/{id}/revocation"
	EnrollmentPath            = "/v1/enrollment"
)

const (
	CodeMalformedEnrollmentToken    = "malformed_enrollment_token"
	CodeEnrollmentTokenUnregistered = "enrollment_token_names_unregistered_agent"
	CodeUnknownEnrollmentToken      = "unknown_enrollment_token"
	CodeEnrollmentTokenLapsed       = "enrollment_token_lapsed"
	CodeEnrollmentTokensUnavailable = "enrollment_tokens_unavailable"

	CodeEnrollmentRefused      = "enrollment_token_refused"
	CodeEnrollmentExpired      = "enrollment_token_expired"
	CodeEnrollmentRevoked      = "enrollment_token_revoked"
	CodeEnrollmentUsedUp       = "enrollment_token_used_up"
	CodeEnrollmentSuperseded   = "enrollment_superseded"
	CodeEnrollmentUnenrollable = "enrollment_agent_unenrollable"
)

// Where enrollment tokens are kept and spent. It owns no store and no driver,
// and every operator call carries the tenants the policy granted the caller.
type EnrollmentTokens interface {
	Mint(ctx context.Context, minted enrollment.Minted, draft audit.Draft) error
	Revoke(ctx context.Context, id string, tenants []string, revocation enrollment.Revocation, draft audit.Draft) (*agentv1.EnrollmentToken, error)
	Page(ctx context.Context, asked *agentv1.EnrollmentTokenQuery, tenants []string, at time.Time) (*agentv1.EnrollmentTokenPage, error)
	Find(ctx context.Context, secret enrollment.Digest) (*agentv1.EnrollmentToken, error)
	Enroll(ctx context.Context, asked enrollment.Enrolling) (enrollment.Enrolled, error)
}

func (s *Server) mintEnrollmentToken() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caller, known := CallerFrom(r.Context())
		if !known {
			Refuse(w, http.StatusUnauthorized, CodeNoSession, "the request did not come through the guard")
			return
		}
		var asked agentv1.EnrollmentTokenRequest
		if !readWithin(w, r, &asked, MaxBodyBytes) {
			return
		}

		at := s.now()
		draft := s.drafted(r, caller, at, auditv1.Event_ACTION_ENROLLMENT_TOKEN_MINTED, controlv1.Resource_RESOURCE_AGENTS, "", asked.GetNote())
		decision := caller.Grant.DecideWithin(authz.Permission{Resource: authz.Agents, Action: authz.Write}, asked.GetTenantId())
		s.metrics.decided(decision)
		if !decision.Allowed() {
			s.deny(w, r, caller, draft, asked.GetTenantId(), http.StatusForbidden, CodeForbidden,
				"minting an enrollment token for "+asked.GetTenantId()+" needs "+decision.Permission.String()+" there")
			return
		}

		minted, err := enrollment.Mint(&asked, caller.Subject, at)
		if err == nil {
			err = s.tokens.Mint(r.Context(), minted, draft)
		}
		if err != nil {
			s.metrics.enrollmentToken("refused")
			s.refuseEnrollmentToken(w, err)
			return
		}
		s.trail.Recorded(draft.Action, 1)
		s.metrics.enrollmentToken("minted")
		s.logger.Info("enrollment_token_minted",
			slog.String("token_id", minted.Token.GetTokenId()),
			slog.String("tenant_id", minted.Token.GetTenantId()),
			slog.String("agent_id", minted.Token.GetAgentId()),
			slog.String("name_prefix", minted.Token.GetNamePrefix()),
			slog.Uint64("uses", uint64(minted.Token.GetUses())),
			slog.Time("expires_at", minted.Token.GetExpiresAt().AsTime()),
			slog.String("actor", caller.Subject),
		)
		respond(w, http.StatusCreated, &agentv1.MintedEnrollmentToken{Token: minted.Token, Secret: minted.Secret})
	})
}

func (s *Server) revokeEnrollmentToken() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caller, known := CallerFrom(r.Context())
		if !known {
			Refuse(w, http.StatusUnauthorized, CodeNoSession, "the request did not come through the guard")
			return
		}
		var asked agentv1.EnrollmentTokenRevocation
		if !readWithin(w, r, &asked, MaxBodyBytes) {
			return
		}

		at, id := s.now(), r.PathValue("id")
		revoked, err := s.tokens.Revoke(r.Context(), id, caller.Grant.Tenants(),
			enrollment.Revocation{Note: asked.GetNote(), Actor: caller.Subject, At: at},
			s.drafted(r, caller, at, auditv1.Event_ACTION_ENROLLMENT_TOKEN_REVOKED, controlv1.Resource_RESOURCE_AGENTS, id, asked.GetNote()))
		if err != nil {
			s.metrics.enrollmentToken("refused")
			s.refuseEnrollmentToken(w, err)
			return
		}
		s.trail.Recorded(auditv1.Event_ACTION_ENROLLMENT_TOKEN_REVOKED, 1)
		s.metrics.enrollmentToken("revoked")
		s.logger.Info("enrollment_token_revoked",
			slog.String("token_id", id),
			slog.String("tenant_id", revoked.GetTenantId()),
			slog.String("actor", caller.Subject),
		)
		respond(w, http.StatusOK, revoked)
	})
}

func (s *Server) searchEnrollmentTokens() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caller, known := CallerFrom(r.Context())
		if !known {
			Refuse(w, http.StatusUnauthorized, CodeNoSession, "the request did not come through the guard")
			return
		}
		var asked agentv1.EnrollmentTokenQuery
		if !readWithin(w, r, &asked, MaxBodyBytes) {
			return
		}
		page, err := s.tokens.Page(r.Context(), &asked, caller.Grant.Tenants(), s.now())
		if err != nil {
			s.refuseEnrollmentToken(w, err)
			return
		}
		respond(w, http.StatusOK, page)
	})
}

func (s *Server) refuseEnrollmentToken(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, enrollment.ErrUnknown):
		Refuse(w, http.StatusNotFound, CodeUnknownEnrollmentToken, err.Error())
	case errors.Is(err, enrollment.ErrLapsed):
		Refuse(w, http.StatusConflict, CodeEnrollmentTokenLapsed, err.Error())
	case errors.Is(err, enrollment.ErrUnregistered):
		Refuse(w, http.StatusUnprocessableEntity, CodeEnrollmentTokenUnregistered, err.Error())
	case errors.Is(err, enrollment.ErrCursor):
		Refuse(w, http.StatusBadRequest, CodeBadCursor, err.Error())
	case errors.Is(err, enrollment.ErrMalformed), errors.Is(err, enrollment.ErrNoActor):
		Refuse(w, http.StatusUnprocessableEntity, CodeMalformedEnrollmentToken, err.Error())
	default:
		s.unavailable(w, CodeEnrollmentTokensUnavailable, err)
	}
}

func enrollmentTokenRoutes(s *Server) []route {
	return []route{
		{http.MethodPost, EnrollmentTokensPath, "enrollment_token_mint", Permits(authz.Agents, authz.Write), s.mintEnrollmentToken()},
		{http.MethodPost, EnrollmentTokenSearch, "enrollment_token_search", Permits(authz.Agents, authz.Read), s.searchEnrollmentTokens()},
		{http.MethodPost, EnrollmentTokenRevocation, "enrollment_token_revoke", Permits(authz.Agents, authz.Write), s.revokeEnrollmentToken()},
	}
}

// The listener an installation with no certificate enrolls on. It
// authenticates the platform to the installation and asks for no certificate,
// so it serves the one route that reads no identity off the connection: the
// token is the whole credential, and the name the installation becomes is the
// token's.
func NewEnrollmentServer(options ServerOptions) (*httpx.Server, error) {
	switch {
	case options.EnrollmentTLS == nil:
		return nil, errors.New("the enrollment listener authenticates the platform to an installation and cannot serve without TLS")
	case options.EnrollmentTLS.ClientAuth != tls.NoClientCert:
		return nil, errors.New("the enrollment listener asks for no certificate: an installation enrolling has none")
	}
	handler, err := NewEnrollmentHandler(options)
	if err != nil {
		return nil, err
	}
	return httpx.NewServer(httpx.ServerOptions{
		Name:              "control-api-enrollment",
		Address:           options.EnrollmentAddress,
		Handler:           handler,
		TLS:               options.EnrollmentTLS,
		Logger:            options.Logger,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       options.ReadTimeout,
		WriteTimeout:      options.WriteTimeout,
		IdleTimeout:       options.IdleTimeout,
		ShutdownTimeout:   options.ShutdownTimeout,
		MaxHeaderBytes:    8 << 10,
	})
}

func NewEnrollmentHandler(options ServerOptions) (http.Handler, error) {
	if options.EnrollmentLimiter == nil {
		return nil, errors.New("the enrollment listener is reached by anybody and needs a limit per source")
	}
	server, err := newServer(options)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle(http.MethodPost+" "+EnrollmentPath, options.Instrumentation.Handle("agent_enroll", server.enroll()))
	return mux, nil
}

func (s *Server) enroll() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.enrollments.Allow(source(r)) {
			s.metrics.enrolled("rate_limited")
			Refuse(w, http.StatusTooManyRequests, CodeRateLimited, "this address is enrolling too often")
			return
		}
		var asked agentv1.EnrollmentRequest
		if !readWithin(w, r, &asked, MaxCertificateBodyBytes) {
			return
		}
		secret, readable := enrollment.DigestOf(asked.GetToken())
		if !readable {
			s.metrics.enrolled("unknown")
			Refuse(w, http.StatusUnauthorized, CodeEnrollmentRefused, "the token is not one this platform minted")
			return
		}
		token, err := s.tokens.Find(r.Context(), secret)
		switch {
		case errors.Is(err, enrollment.ErrUnknown):
			s.metrics.enrolled("unknown")
			Refuse(w, http.StatusUnauthorized, CodeEnrollmentRefused, "the token is not one this platform minted")
			return
		case err != nil:
			s.metrics.enrolled("failed")
			s.unavailable(w, CodeEnrollmentTokensUnavailable, err)
			return
		}
		key, err := pki.Enrolling(asked.GetCsrPem())
		if err != nil {
			s.metrics.enrolled("refused")
			s.refuseSigning(w, err)
			return
		}

		at, name := s.now(), enrollment.Name(token, key.PublicKey)
		draft := audit.Draft{
			Actor: audit.Agent(name), Origin: Origin(r), At: at, Action: auditv1.Event_ACTION_AGENT_ENROLLED,
			Resource: controlv1.Resource_RESOURCE_AGENTS, Target: name, Tenant: token.GetTenantId(),
			Change: audit.Change{After: token.GetTokenId()},
		}
		if err := enrollment.Usable(token, at); err != nil {
			s.refuseEnrollment(w, r, draft, err)
			return
		}
		signed, err := s.authority.Enroll(name, asked.GetCsrPem(), s.certificateLife, at)
		switch {
		case errors.Is(err, pki.ErrMalformedRequest):
			s.metrics.enrolled("refused")
			_ = s.trail.Refused(r.Context(), draft, CodeMalformedRequest)
			Refuse(w, http.StatusUnprocessableEntity, CodeMalformedRequest, err.Error())
			return
		case err != nil:
			s.metrics.enrolled("failed")
			s.unavailable(w, CodeSigningRefused, err)
			return
		}
		issued, err := s.issued(signed)
		if err != nil {
			s.metrics.enrolled("failed")
			s.unavailable(w, CodeSigningRefused, err)
			return
		}

		enrolled, err := s.tokens.Enroll(r.Context(), enrollment.Enrolling{
			Secret: secret, PublicKey: key.PublicKey, Asked: &asked, AgentID: name,
			Identity: signed.Identity, CertificatePEM: signed.CertificatePEM,
			Authority: s.authority.Subject(), At: at, Draft: draft,
		})
		if err != nil {
			s.refuseEnrollment(w, r, draft, err)
			return
		}
		status := http.StatusCreated
		if enrolled.Again {
			issued.CertificatePem, issued.Identity, status = enrolled.CertificatePEM, enrolled.Agent.GetIdentity(), http.StatusOK
			s.metrics.enrolled("answered_again")
		} else {
			s.trail.Recorded(auditv1.Event_ACTION_AGENT_ENROLLED, 1)
			s.metrics.enrolled("enrolled")
			s.announce(r.Context(), name)
		}
		s.logger.Info("agent_enrolled",
			slog.String("agent_id", name),
			slog.String("tenant_id", token.GetTenantId()),
			slog.String("token_id", token.GetTokenId()),
			slog.String("serial", issued.GetIdentity().GetSerial()),
			slog.Bool("again", enrolled.Again),
		)
		respond(w, status, issued)
	})
}

// A refusal of a token the platform holds, for a key it could read, is
// recorded on the token's tenant as the agent the installation would have
// become; one that never got that far is only counted.
func (s *Server) refuseEnrollment(w http.ResponseWriter, r *http.Request, draft audit.Draft, err error) {
	status, code, outcome := http.StatusForbidden, "", "refused"
	switch {
	case errors.Is(err, enrollment.ErrExpired):
		code, outcome = CodeEnrollmentExpired, "expired"
	case errors.Is(err, enrollment.ErrRevoked):
		code, outcome = CodeEnrollmentRevoked, "revoked"
	case errors.Is(err, enrollment.ErrUsedUp):
		code, outcome = CodeEnrollmentUsedUp, "used_up"
	case errors.Is(err, enrollment.ErrSuperseded):
		status, code, outcome = http.StatusConflict, CodeEnrollmentSuperseded, "superseded"
	case errors.Is(err, enrollment.ErrUnregistered):
		code = CodeEnrollmentUnenrollable
	case errors.Is(err, enrollment.ErrUnknown):
		s.metrics.enrolled("unknown")
		Refuse(w, http.StatusUnauthorized, CodeEnrollmentRefused, "the token is not one this platform minted")
		return
	default:
		s.metrics.enrolled("failed")
		s.refuseAgent(w, err)
		return
	}
	s.metrics.enrolled(outcome)
	_ = s.trail.Refused(r.Context(), draft, code)
	Refuse(w, status, code, err.Error())
}

func source(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
