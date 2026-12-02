package hunt

import (
	"crypto/tls"
	"errors"
	"fmt"
	"slices"

	"github.com/dynasmon/Seagull-backend-v2/internal/authz"
	"github.com/dynasmon/Seagull-backend-v2/internal/event"
)

var (
	ErrNoClientCertificate = errors.New("the connection carries no verified client certificate")
	ErrNotGranted          = errors.New("the policy grants this caller nothing")
	ErrNotPermitted        = errors.New("the policy does not let this caller read this dataset")
	ErrNoScope             = errors.New("the policy names no tenant this caller may read")
)

// Who may ask the query plane what: the policy the control plane decides by,
// which a pinned *authz.Policy answers.
type Grants interface {
	Grant(subject string) (authz.Grant, error)
}

// The tenants a caller may read. It is not a filter the caller supplies and not
// a predicate a query may relax: a query cannot be compiled without one, and the
// tenant a record belongs to is the first thing the store is asked about. An
// empty scope reads nothing rather than everything, so a caller who lost their
// authorisation loses their answers with it. Of the audit trail it reads its
// tenants' chains, and the platform's own, named by the empty string, only for a
// binding that reaches the platform.
type Scope struct {
	tenants  []string
	platform bool
}

func NewScope(tenants []string) (Scope, error) {
	kept := make([]string, 0, len(tenants))
	for _, tenant := range tenants {
		if !event.ValidIdentifier(tenant) {
			return Scope{}, fmt.Errorf("%q is not a tenant identifier", tenant)
		}
		if !slices.Contains(kept, tenant) {
			kept = append(kept, tenant)
		}
	}
	if len(kept) == 0 {
		return Scope{}, ErrNoScope
	}
	slices.Sort(kept)
	return Scope{tenants: kept}, nil
}

func (s Scope) Tenants() []string { return slices.Clone(s.tenants) }

func (s Scope) Empty() bool { return len(s.tenants) == 0 && !s.platform }

func (s Scope) Chains() []string {
	if s.platform {
		return append([]string{""}, s.tenants...)
	}
	return slices.Clone(s.tenants)
}

// The caller is the common name of its verified certificate, and everything
// else is the policy's: whether it may read the dataset, and in which tenants.
// What a certificate's organisation names authorises nothing, so removing a
// subject from the policy removes its answers whatever certificate it holds.
func Authorize(state *tls.ConnectionState, grants Grants, dataset Dataset) (Scope, error) {
	caller := CallerFromConnection(state)
	if caller == "" {
		return Scope{}, ErrNoClientCertificate
	}
	grant, err := grants.Grant(caller)
	if err != nil {
		return Scope{}, fmt.Errorf("%w: %q", ErrNotGranted, caller)
	}
	permission, declared := reads[dataset]
	if !declared {
		return Scope{}, fmt.Errorf("%w: nothing reads %q", ErrNotPermitted, dataset)
	}
	if !grant.Allows(permission) {
		return Scope{}, fmt.Errorf("%w: it needs %s", ErrNotPermitted, permission)
	}
	scope, err := NewScope(grant.Tenants())
	if chained(dataset) && grant.Scope() == authz.Platform {
		scope.platform = true
		if errors.Is(err, ErrNoScope) {
			err = nil
		}
	}
	return scope, err
}

// The permission each dataset is read under. An advisory is intelligence, not a
// tenant's, and is read under the permission that reads what it is cited by.
var reads = map[Dataset]authz.Permission{
	Events:         {Resource: authz.Events, Action: authz.Read},
	Detections:     {Resource: authz.Detections, Action: authz.Read},
	Assets:         {Resource: authz.Inventory, Action: authz.Read},
	Items:          {Resource: authz.Inventory, Action: authz.Read},
	Findings:       {Resource: authz.Vulnerabilities, Action: authz.Read},
	FindingHistory: {Resource: authz.Vulnerabilities, Action: authz.Read},
	Assessments:    {Resource: authz.Vulnerabilities, Action: authz.Read},
	Advisories:     {Resource: authz.Vulnerabilities, Action: authz.Read},

	AuditEntries:      {Resource: authz.Audit, Action: authz.Read},
	AuditCheckpoints:  {Resource: authz.Audit, Action: authz.Read},
	AuditVerification: {Resource: authz.Audit, Action: authz.Read},
}

func CallerFromConnection(state *tls.ConnectionState) string {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return ""
	}
	return state.VerifiedChains[0][0].Subject.CommonName
}
