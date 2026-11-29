package control

import (
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/agent"
	"github.com/dynasmon/Seagull-backend-v2/internal/agentidentity"
	"github.com/dynasmon/Seagull-backend-v2/internal/audit"
	"github.com/dynasmon/Seagull-backend-v2/internal/authz"
	"github.com/dynasmon/Seagull-backend-v2/internal/pki"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/httpx"
	agentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/agent/v1"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
	controlv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/control/v1"
)

const RenewalPath = "/v1/agents/certificate"

// The agent-facing half of the control plane: renewing a certificate, asking
// for the policy that names the agent, and asking whether to update and for the
// package of the release it is to run. It terminates the agent trust domain
// rather than the operator one, so a certificate that may renew cannot reach
// /v1/agents and an operator certificate cannot renew an agent's.
func NewRenewalServer(options ServerOptions) (*httpx.Server, error) {
	if options.RenewalTLS == nil {
		return nil, errors.New("the renewal listener authenticates an agent by certificate and cannot serve without one")
	}
	handler, err := NewRenewalHandler(options)
	if err != nil {
		return nil, err
	}

	return httpx.NewServer(httpx.ServerOptions{
		Name:              "control-api-renewal",
		Address:           options.RenewalAddress,
		Handler:           handler,
		TLS:               options.RenewalTLS,
		Logger:            options.Logger,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       options.ReadTimeout,
		WriteTimeout:      options.WriteTimeout,
		IdleTimeout:       options.IdleTimeout,
		ShutdownTimeout:   options.ShutdownTimeout,
		MaxHeaderBytes:    16 << 10,
	})
}

func NewRenewalHandler(options ServerOptions) (http.Handler, error) {
	server, err := newServer(options)
	if err != nil {
		return nil, err
	}

	described, tag, err := server.agentDescriptor()
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.Handle(http.MethodGet+" "+DescriptorPath,
		options.Instrumentation.Handle("agent_descriptor", server.describeToAgents(described, tag)))
	mux.Handle(http.MethodPost+" "+RenewalPath,
		options.Instrumentation.Handle("agent_certificate_renew", server.renewCertificate()))
	mux.Handle(http.MethodGet+" "+PolicyPath,
		options.Instrumentation.Handle("agent_policy_serve", server.servePolicy()))
	mux.Handle(http.MethodGet+" "+UpdatePath,
		options.Instrumentation.Handle("agent_update_offer", server.serveUpdate()))
	mux.Handle(http.MethodGet+" "+UpdatePackagePath,
		options.Instrumentation.Handle("agent_package_serve", server.servePackage()))
	return mux, nil
}

// The subject is read off the verified chain and never from the body: an agent
// that could name itself could renew somebody else's identity, which is ADR 2
// applied to a control-plane surface.
func (s *Server) renewCertificate() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		presented, err := agentidentity.FromConnection(r.TLS)
		if err != nil {
			s.metrics.certificateRenewed("unidentified")
			Refuse(w, http.StatusUnauthorized, CodeNoCertificate, err.Error())
			return
		}
		if s.renewals != nil && !s.renewals.Allow(presented.AgentID) {
			s.metrics.certificateRenewed("rate_limited")
			Refuse(w, http.StatusTooManyRequests, CodeRateLimited, "this agent is renewing too often")
			return
		}
		fingerprint := authz.Fingerprint(r.TLS.VerifiedChains[0][0])

		var asked agentv1.RenewalRequest
		if !readWithin(w, r, &asked, MaxCertificateBodyBytes) {
			return
		}
		request, err := pki.Requested(asked.GetCsrPem(), presented.AgentID)
		if err != nil {
			s.metrics.certificateRenewed("refused")
			s.refuseSigning(w, err)
			return
		}

		move := agent.Move{
			Actor:                presented.AgentID,
			At:                   s.now(),
			Authority:            s.authority.Subject(),
			PresentedFingerprint: hex.EncodeToString(fingerprint[:]),
			Request:              request,
		}
		if err := s.agents.Renewable(r.Context(), presented.AgentID, move); err != nil {
			s.refuseRenewal(w, presented.AgentID, err)
			return
		}

		signed, err := s.authority.Sign(presented.AgentID, asked.GetCsrPem(), s.certificateLife, move.At)
		if err != nil {
			s.metrics.certificateRenewed("refused")
			s.refuseSigning(w, err)
			return
		}
		issued, err := s.issued(signed)
		if err != nil {
			s.metrics.certificateRenewed("refused")
			s.unavailable(w, CodeSigningRefused, err)
			return
		}

		move.Identity = signed.Identity
		if _, err := s.agents.Renew(r.Context(), presented.AgentID, move, audit.Draft{
			Actor:    audit.Agent(presented.AgentID),
			Origin:   Origin(r),
			At:       move.At,
			Action:   auditv1.Event_ACTION_AGENT_RENEWED,
			Resource: controlv1.Resource_RESOURCE_AGENTS,
			Target:   presented.AgentID,
		}); err != nil {
			s.refuseRenewal(w, presented.AgentID, err)
			return
		}
		s.trail.Recorded(auditv1.Event_ACTION_AGENT_RENEWED, 1)
		s.metrics.certificateRenewed("renewed")
		s.logger.Info("agent_certificate_renewed",
			slog.String("agent_id", presented.AgentID),
			slog.String("serial", signed.Identity.GetSerial()),
			slog.String("authority", s.authority.Subject()))
		s.announce(r.Context(), presented.AgentID)

		respond(w, http.StatusCreated, issued)
	})
}

// A certificate a renewal had replaced is a finding about the agent the registry
// recorded with the refusal, and is logged by the agent alone: the certificate
// it presented is never written down here.
func (s *Server) refuseRenewal(w http.ResponseWriter, agentID string, err error) {
	if errors.Is(err, agent.ErrCertificateReplaced) {
		s.metrics.certificateRenewed("replaced")
		s.logger.Warn("agent_certificate_renewal_refused", slog.String("agent_id", agentID), slog.String("reason", "replaced"))
	} else {
		s.metrics.certificateRenewed("refused")
	}
	s.refuseAgent(w, err)
}
