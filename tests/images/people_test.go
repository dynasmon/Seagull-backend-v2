//go:build images

package images_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/control"
	"github.com/dynasmon/Seagull-backend-v2/internal/devpki"
	"github.com/dynasmon/Seagull-backend-v2/internal/hunt"
	agentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/agent/v1"
	controlv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/control/v1"
	huntv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/hunt/v1"
	inventoryv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/inventory/v1"
	vulnerabilityv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/vulnerability/v1"
)

const (
	controlPlane = "https://control-api:8445"
	queryPlane   = "https://query-api:8444"
	payload      = "application/x-protobuf"
)

type refusal struct {
	status int
	after  time.Duration
	said   string
}

func (r *refusal) Error() string { return fmt.Sprintf("answered %d: %q", r.status, r.said) }

func (l *load) token(ctx context.Context) error {
	_, err := l.mint(ctx, &agentv1.EnrollmentTokenRequest{
		TenantId: tenant, Scope: &agentv1.EnrollmentTokenRequest_NamePrefix{NamePrefix: "unused"}, ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
	})
	return err
}

// A session is the control plane's to remember, and one that started again
// remembers none, so an operator it no longer knows signs in again.
func (l *load) mint(ctx context.Context, asked *agentv1.EnrollmentTokenRequest) (*agentv1.MintedEnrollmentToken, error) {
	spent := ""
	for {
		session, err := l.signIn(ctx, spent)
		if err != nil {
			return nil, err
		}
		var minted agentv1.MintedEnrollmentToken
		err = exchange(ctx, l.operator, controlPlane+control.EnrollmentTokensPath, session, asked, http.StatusCreated, &minted)
		if refused, answered := errors.AsType[*refusal](err); answered && refused.status == http.StatusUnauthorized && session != spent {
			spent = session
			continue
		}
		if err != nil {
			return nil, err
		}
		l.keep("tokens", minted.GetToken().GetTokenId())
		return &minted, nil
	}
}

func (l *load) signIn(ctx context.Context, spent string) (string, error) {
	l.signing.Lock()
	defer l.signing.Unlock()
	if l.session != spent {
		return l.session, nil
	}
	var opened controlv1.SessionResponse
	if err := exchange(ctx, l.operator, controlPlane+control.SessionPath, "", &controlv1.SessionRequest{}, http.StatusCreated, &opened); err != nil {
		return "", err
	}
	l.session = opened.GetToken()
	return l.session, nil
}

// A question is known in the trail by the window it asked about, which no
// other question shares; one about what is held now has none of its own.
func (l *load) question(ctx context.Context, round int) error {
	asked := time.Now().UTC()
	from := asked.Add(-time.Hour)
	hunted := &huntv1.Query{Range: &huntv1.TimeRange{Start: timestamppb.New(from), End: timestamppb.New(asked)}, Limit: 10}
	about := []string{l.fleet[round%reporting].id}
	questions := []struct {
		path  string
		asked proto.Message
	}{
		{hunt.EventsPath, hunted},
		{hunt.DetectionsPath, hunted},
		{hunt.AssetsPath, &inventoryv1.AssetQuery{AgentIds: about}},
		{hunt.ItemsPath, &inventoryv1.ItemQuery{AgentId: about[0], Kind: inventoryv1.Kind_KIND_PACKAGE}},
		{hunt.FindingsPath, &vulnerabilityv1.FindingQuery{AgentIds: about}},
		{hunt.AssessmentsPath, &vulnerabilityv1.AssessmentQuery{AgentIds: about}},
		{hunt.AdvisoriesPath, &vulnerabilityv1.AdvisoryQuery{Question: &vulnerabilityv1.AdvisoryQuery_Package{Package: &vulnerabilityv1.AdvisedPackage{Ecosystem: "Debian:12", Name: exposed}}}},
	}
	put := questions[round%len(questions)]
	if err := exchange(ctx, l.analyst, queryPlane+put.path, "", put.asked, http.StatusOK, nil); err != nil {
		return fmt.Errorf("%s: %w", put.path, err)
	}
	if put.asked == proto.Message(hunted) {
		l.keep("questions", from.Format(time.RFC3339Nano))
	}
	return nil
}

// A person asks again after a broken connection or an answer that blames the
// platform, and an answer that blames what they asked is a failure.
func (l *load) unlessRefused(err error) {
	if refused, answered := errors.AsType[*refusal](err); answered && refused.status < http.StatusInternalServerError && refused.status != http.StatusTooManyRequests {
		l.fail(err)
	}
}

func (p *platform) caller(authority *devpki.Authority, subject string) (*http.Client, error) {
	presented, err := identity(authority, subject)
	if err != nil {
		return nil, err
	}
	return p.presenting(authority, presented)
}

func (p *platform) presenting(authority *devpki.Authority, certificates ...tls.Certificate) (*http.Client, error) {
	trusted, err := authorityOf(authority)
	if err != nil {
		return nil, err
	}
	return &http.Client{Timeout: time.Minute, Transport: &http.Transport{
		DialContext:     p.dial,
		TLSClientConfig: &tls.Config{RootCAs: trusted, Certificates: certificates, MinVersion: tls.VersionTLS13},
	}}, nil
}

func exchange(ctx context.Context, client *http.Client, location, session string, asked proto.Message, want int, into proto.Message) error {
	encoded, err := proto.Marshal(asked)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, location, bytes.NewReader(encoded))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", payload)
	if session != "" {
		request.Header.Set("Authorization", "Bearer "+session)
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	answer, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if err != nil {
		return err
	}
	if response.StatusCode != want {
		after, _ := strconv.Atoi(response.Header.Get("Retry-After"))
		return &refusal{status: response.StatusCode, after: time.Duration(max(after, 1)) * time.Second, said: string(answer)}
	}
	if into == nil {
		return nil
	}
	return proto.Unmarshal(answer, into)
}
