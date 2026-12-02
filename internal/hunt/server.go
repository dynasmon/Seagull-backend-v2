package hunt

import (
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/dynasmon/Seagull-backend-v2/internal/platform/httpx"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/ratelimit"
)

type ServerOptions struct {
	Address         string
	TLS             *tls.Config
	Grants          Grants
	Hunter          *Hunter
	Lister          *Lister
	Auditor         *Auditor
	Capacity        *Capacity
	Limiter         *ratelimit.Limiter
	Trail           Trail
	Metrics         *Metrics
	Instrumentation *httpx.Instrumentation
	Logger          *slog.Logger
	MaxBodyBytes    int64
	ReadTimeout     time.Duration
	WriteTimeout    time.Duration
	IdleTimeout     time.Duration
	ShutdownTimeout time.Duration
}

// A dataset gets a route rather than a field of the query, so a page of events
// and a page of detections are different messages and a caller cannot be handed
// one where it expected the other.
func NewServer(options ServerOptions) (*httpx.Server, error) {
	if options.Hunter == nil {
		return nil, errors.New("the hunt listener needs a hunter")
	}
	if options.Lister == nil {
		return nil, errors.New("the query listener needs a lister for what the platform holds now")
	}
	if options.Auditor == nil {
		return nil, errors.New("the query listener needs an auditor for the audit trail")
	}
	if options.Instrumentation == nil {
		return nil, errors.New("the hunt listener shares the process http instrumentation")
	}
	if options.TLS == nil {
		return nil, errors.New("the hunt listener authorises a caller by certificate and cannot serve without one")
	}

	mux := http.NewServeMux()
	routes := []struct {
		route Dataset
		path  string
		name  string
	}{
		{Events, EventsRoute, "hunt_events"},
		{Detections, DetectionsRoute, "hunt_detections"},
		{Assets, http.MethodPost + " " + AssetsPath, "inventory_assets"},
		{Items, http.MethodPost + " " + ItemsPath, "inventory_items"},
		{Findings, http.MethodPost + " " + FindingsPath, "vulnerability_findings"},
		{FindingHistory, http.MethodPost + " " + FindingHistoryPath, "vulnerability_finding_history"},
		{Assessments, http.MethodPost + " " + AssessmentsPath, "vulnerability_assessments"},
		{Advisories, http.MethodPost + " " + AdvisoriesPath, "vulnerability_advisories"},
		{AuditEntries, http.MethodPost + " " + AuditEntriesPath, "audit_entries"},
		{AuditCheckpoints, http.MethodPost + " " + AuditCheckpointsPath, "audit_checkpoints"},
		{AuditVerification, http.MethodPost + " " + AuditVerificationPath, "audit_verification"},
	}
	for _, entry := range routes {
		handler, err := NewHandler(entry.route, HandlerOptions{
			Grants:       options.Grants,
			Hunter:       options.Hunter,
			Lister:       options.Lister,
			Auditor:      options.Auditor,
			Capacity:     options.Capacity,
			Limiter:      options.Limiter,
			Trail:        options.Trail,
			Metrics:      options.Metrics,
			MaxBodyBytes: options.MaxBodyBytes,
		})
		if err != nil {
			return nil, err
		}
		mux.Handle(entry.path, options.Instrumentation.Handle(entry.name, handler))
	}

	return httpx.NewServer(httpx.ServerOptions{
		Name:              "query",
		Address:           options.Address,
		Handler:           mux,
		TLS:               options.TLS,
		Logger:            options.Logger,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       options.ReadTimeout,
		WriteTimeout:      options.WriteTimeout,
		IdleTimeout:       options.IdleTimeout,
		ShutdownTimeout:   options.ShutdownTimeout,
		MaxHeaderBytes:    16 << 10,
	})
}
