//go:build images

package images_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/agentstatus"
	"github.com/dynasmon/Seagull-backend-v2/internal/control"
	"github.com/dynasmon/Seagull-backend-v2/internal/ingest"
	"github.com/dynasmon/Seagull-backend-v2/tests/fixtures"
	agentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/agent/v1"
	eventv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/event/v1"
	ingestv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/ingest/v1"
	inventoryv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/inventory/v1"
)

const (
	reporting      = 10
	copying        = 6
	copiedOnce     = holdsAtMost
	eventsPerBatch = 20
	failuresOf     = 2
	reportEvery    = agentstatus.MinInterval
	silentAfter    = agentstatus.Silence * reportEvery
	lastRound      = 900_000
)

type member struct {
	id     string
	client *http.Client
}

type parcel struct {
	message proto.Message
	carried int
	kept    func()
}

func (l *load) enroll(ctx context.Context, secret string) (*member, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	asked, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return nil, err
	}
	installation, err := l.p.presenting(l.p.material.agents)
	if err != nil {
		return nil, err
	}
	defer installation.CloseIdleConnections()
	var issued agentv1.IssuedCertificate
	if err := exchange(ctx, installation, "https://control-api:8447"+control.EnrollmentPath, "", &agentv1.EnrollmentRequest{
		Token: secret, CsrPem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: asked}),
		Platform: &agentv1.Platform{Os: "linux", Architecture: "amd64", Hostname: "images"}, AgentVersion: "2.0.0",
	}, http.StatusCreated, &issued); err != nil {
		return nil, err
	}
	block, _ := pem.Decode(issued.GetCertificatePem())
	if block == nil {
		return nil, errors.New("the answer carries no certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	client, err := l.p.presenting(l.p.material.agents, tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf})
	return &member{id: leaf.Subject.CommonName, client: client}, err
}

// The gateway learns who is admitted from the log the control plane writes, so
// it turns away an agent whose enrollment it has not read yet.
func (l *load) admitted(ctx context.Context, m *member) error {
	for {
		first := l.assessment(m, -1)
		err := l.send(ctx, m, ingest.AssessmentsPath, first)
		if err == nil {
			first.kept()
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the gateway never admitted %s: %w", m.id, err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (l *load) deliver(ctx context.Context, m *member, path string, made parcel) {
	for ctx.Err() == nil {
		err := l.send(ctx, m, path, made)
		if err == nil {
			made.kept()
			return
		}
		wait := 250 * time.Millisecond
		if refused, answered := errors.AsType[*refusal](err); answered {
			if refused.status != http.StatusServiceUnavailable && refused.status != http.StatusTooManyRequests {
				l.fail(fmt.Errorf("%s of %s: %w", path, m.id, err))
				return
			}
			wait = refused.after
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
}

func (l *load) send(ctx context.Context, m *member, path string, made parcel) error {
	var acknowledged ingestv1.BatchAck
	if err := exchange(ctx, m.client, "https://ingest-gateway:8443"+path, "", made.message, http.StatusOK, &acknowledged); err != nil {
		return err
	}
	if !acknowledged.GetAccepted() || !acknowledged.GetDurable() || int(acknowledged.GetReceived()) != made.carried {
		return &refusal{status: http.StatusOK, said: fmt.Sprintf("%v, for a batch of %d", &acknowledged, made.carried)}
	}
	return nil
}

func (l *load) events(m *member, round int) parcel {
	made := make([]*eventv1.Event, 0, eventsPerBatch)
	identities := make([]string, 0, eventsPerBatch)
	for n := range eventsPerBatch {
		number := round*eventsPerBatch + n + 1
		logged := fixtures.SSHAuthentication{EventID: fmt.Sprintf("%s-e%08d", m.id, number), AgentID: m.id, Hostname: m.id, Sequence: uint64(number)}
		if n >= failuresOf {
			logged.Outcome, logged.Reason, logged.Method, logged.Username, logged.SourceIP = eventv1.Outcome_OUTCOME_SUCCESS, "accepted", "publickey", "deploy", "10.0.0.7"
		}
		made = append(made, logged.Event())
		identities = append(identities, logged.EventID)
	}
	return parcel{message: fixtures.Batch(fmt.Sprintf("%s-events-%06d", m.id, round), made...), carried: eventsPerBatch, kept: func() {
		l.keep("events", identities...)
		l.keep("failures", identities[:failuresOf]...)
	}}
}

func (l *load) report(m *member, round int) parcel {
	written := l.status(m, "-installation", "-boot", round)
	return parcel{message: fixtures.StatusBatch(fmt.Sprintf("%s-status-%06d", m.id, round), written), carried: 1, kept: func() {
		l.renew("status", m.id, strconv.FormatUint(written.GetSequence(), 10))
	}}
}

// Two installations hold the agent's certificate and each runs in two places,
// which the judge is to find: a copy of each, and one identity they share.
func (l *load) copies(m *member, round int) parcel {
	var written []*agentv1.Status
	for _, installation := range []string{"-installation-a", "-installation-b"} {
		for _, boot := range []string{"-boot-1", "-boot-2"} {
			written = append(written, l.status(m, installation, installation+boot, round))
		}
	}
	return parcel{message: fixtures.StatusBatch(fmt.Sprintf("%s-status-%06d", m.id, round), written...), carried: len(written), kept: func() {
		judged := "copied_installation copied_installation"
		if round > 0 {
			judged += " shared_identity"
		}
		l.renew("agent findings", m.id, judged)
	}}
}

// An agent that reports once and never again: what the judge decides of it is
// decided from this report or not at all.
func (l *load) copyOnce(attempt int) error {
	ctx, cancel := context.WithTimeout(context.Background(), deliveredIn)
	defer cancel()
	once := l.fleet[reporting+copying+attempt]
	l.deliver(ctx, once, ingest.StatusPath, l.copies(once, 0))
	l.copied = once.id
	return errors.Join(l.failure(), ctx.Err())
}

// The judge says what it decided once the backbone took it, and counts what
// the backbone refused: of one that does not answer it can say neither.
func (l *load) undecided() (float64, error) {
	lines, err := l.p.logged("fleet-judge")
	if err != nil || slices.ContainsFunc(lines, func(said line) bool {
		return said.event == "agent_finding_decided" && said.held["agent_id"] == l.copied
	}) {
		return 0, err
	}
	return 1, nil
}

func (l *load) status(m *member, installation, boot string, round int) *agentv1.Status {
	written := fixtures.Report{AgentID: m.id, InstallationID: m.id + installation, BootID: m.id + boot, Sequence: uint64(round + 1), Interval: reportEvery}.Status()
	written.Run.StartedAt = timestamppb.New(l.began.Add(-time.Hour))
	return written
}

func (l *load) scan(m *member, round int, vulnerable bool) parcel {
	at := time.Now().UTC().Truncate(time.Millisecond)
	version := fixedIn
	if vulnerable {
		version = "1.0-1"
	}
	packages := fixtures.PackageScan{RecordID: fmt.Sprintf("%s-packages-%06d", m.id, round), AgentID: m.id, Hostname: m.id, At: at,
		Packages: append(fixtures.DebianPackages(3), fixtures.Installed{Name: exposed, Version: version, Architecture: "amd64", Manager: "dpkg"})}.Record()
	system := proto.Clone(packages).(*inventoryv1.Record)
	system.RecordId = fmt.Sprintf("%s-system-%06d", m.id, round)
	system.Kind = inventoryv1.Kind_KIND_OPERATING_SYSTEM
	system.Items = []*inventoryv1.Item{{Body: &inventoryv1.Item_OperatingSystem{OperatingSystem: &inventoryv1.OperatingSystem{
		Name: "Debian GNU/Linux", Version: "12", Platform: "debian", Codename: "bookworm", Family: "debian",
	}}}}
	return parcel{message: fixtures.InventoryBatch(fmt.Sprintf("%s-inventory-%06d", m.id, round), system, packages), carried: 2, kept: func() {
		l.renew("package", m.id, packages.GetRecordId())
		l.renew("operating_system", m.id, system.GetRecordId())
		l.renew("scanned", m.id, strconv.FormatInt(at.UnixMilli(), 10))
	}}
}

func (l *load) assessment(m *member, round int) parcel {
	id := fmt.Sprintf("%s-assessment-%06d", m.id, round+1)
	return parcel{message: fixtures.AssessmentBatch(id+"-batch", fixtures.Posture{AssessmentID: id, AgentID: m.id}.Assessment()), carried: 1, kept: func() {
		l.keep("assessments", id)
	}}
}
