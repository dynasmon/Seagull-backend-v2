//go:build soak

package soak_test

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/inventory"
	"github.com/dynasmon/Seagull-backend-v2/tests/fixtures"
	agentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/agent/v1"
	assessmentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/assessment/v1"
	eventv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/event/v1"
	inventoryv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/inventory/v1"
)

const (
	systemKind  = "operating_system"
	packageKind = "package"
)

// What sshd logged on the agent: an event is kept as its draws until a batch
// carries it, so a backlog of hours costs a few bytes an event.
type sshEvent struct {
	sequence uint64
	at       time.Time
	draw     float64
	octet    int
	port     uint32
}

type eventSource struct {
	f            *fleet
	m            *member
	draw         *rand.Rand
	next         time.Time
	sequence     uint64
	pending      []sshEvent
	acknowledged uint64
}

func (e *eventSource) advance(until time.Time) {
	for !e.next.After(until) && !e.next.After(e.f.ends) {
		e.sequence++
		e.pending = append(e.pending, sshEvent{sequence: e.sequence, at: e.next, draw: e.draw.Float64(), octet: 1 + e.draw.IntN(254), port: uint32(1024 + e.draw.IntN(64_000))})
		e.next = e.f.nextArrival(e.m.index, e.draw, e.next)
	}
}

func (e *eventSource) due() (time.Time, bool) { return e.next, !e.next.After(e.f.ends) }

func (e *eventSource) backlog() int { return len(e.pending) }

func (e *eventSource) compose(batchID string, most int) proto.Message {
	built := make([]*eventv1.Event, 0, most)
	for _, logged := range e.pending[:most] {
		spec := fixtures.SSHAuthentication{
			EventID:    fmt.Sprintf("%s-%09d", e.m.id, logged.sequence),
			AgentID:    e.m.id,
			Hostname:   e.m.id,
			At:         logged.at,
			Sequence:   logged.sequence,
			SourcePort: logged.port,
		}
		switch {
		case logged.draw < e.f.AcceptedShare:
			spec.Outcome, spec.Reason, spec.Method, spec.Username, spec.SourceIP = eventv1.Outcome_OUTCOME_SUCCESS, "accepted", "publickey", "deploy", e.m.admin
		case logged.draw < e.f.AcceptedShare+e.f.InsideFailures:
			spec.Username, spec.SourceIP = "backup", e.m.service
		default:
			spec.SourceIP = fmt.Sprintf("203.0.113.%d", logged.octet)
		}
		built = append(built, spec.Event())
	}
	return fixtures.Batch(batchID, built...)
}

func (e *eventSource) acknowledge(count int) {
	e.acknowledged = e.pending[count-1].sequence
	e.pending = slices.Delete(e.pending, 0, count)
}

type reportSource struct {
	f            *fleet
	m            *member
	next         time.Time
	sequence     uint64
	pending      []fixtures.Report
	acknowledged uint64
}

func (r *reportSource) advance(until time.Time) {
	for !r.next.After(until) && !r.next.After(r.f.ends) {
		r.sequence++
		r.pending = append(r.pending, fixtures.Report{
			AgentID: r.m.id, InstallationID: r.m.id + "-installation", BootID: r.m.id + "-boot",
			Sequence: r.sequence, At: r.next, Interval: r.f.ReportEvery,
		})
		r.next = r.next.Add(r.f.ReportEvery)
	}
}

func (r *reportSource) due() (time.Time, bool) { return r.next, !r.next.After(r.f.ends) }

func (r *reportSource) backlog() int { return len(r.pending) }

func (r *reportSource) compose(batchID string, most int) proto.Message {
	reports := make([]*agentv1.Status, 0, most)
	for _, report := range r.pending[:most] {
		reports = append(reports, report.Status())
	}
	return fixtures.StatusBatch(batchID, reports...)
}

func (r *reportSource) acknowledge(count int) {
	r.acknowledged = r.pending[count-1].Sequence
	r.pending = slices.Delete(r.pending, 0, count)
}

// An hourly scan of the host, as AG-014 takes it: the first sends every kind,
// a later one sends the packages when they changed and any kind a day after it
// was last sent. A snapshot holds the versions as they were when it was taken.
type snapshot struct {
	kind  string
	round int
	at    time.Time
	bumps map[int]int
}

type scanSource struct {
	f            *fleet
	m            *member
	draw         *rand.Rand
	next         time.Time
	round        int
	bumps        map[int]int
	sent         map[string]time.Time
	pending      []snapshot
	acknowledged map[string]string
}

func (s *scanSource) advance(until time.Time) {
	for !s.next.After(until) && !s.next.After(s.f.ends) {
		changed := s.round > 0 && s.draw.Float64() < s.f.InventoryChanges
		if changed {
			s.bumps[s.draw.IntN(len(s.f.packages))]++
		}
		for _, kind := range []string{systemKind, packageKind} {
			last, ever := s.sent[kind]
			stale := ever && !s.next.Before(last.Add(s.f.RefreshAfter-s.f.ScanEvery/2))
			if !ever || stale || (changed && kind == packageKind) {
				s.pending = append(s.pending, snapshot{kind: kind, round: s.round, at: s.next, bumps: maps.Clone(s.bumps)})
				s.sent[kind] = s.next
			}
		}
		s.round++
		s.next = s.next.Add(s.f.ScanEvery)
	}
}

func (s *scanSource) due() (time.Time, bool) { return s.next, !s.next.After(s.f.ends) }

func (s *scanSource) backlog() int { return len(s.pending) }

func (s *scanSource) compose(batchID string, most int) proto.Message {
	records := make([]*inventoryv1.Record, 0, most)
	for _, taken := range s.pending[:most] {
		records = append(records, s.record(taken))
	}
	return fixtures.InventoryBatch(batchID, records...)
}

func (s *scanSource) record(taken snapshot) *inventoryv1.Record {
	id := fmt.Sprintf("%s-%s-%04d", s.m.id, taken.kind, taken.round)
	if taken.kind == packageKind {
		held := slices.Clone(s.f.packages)
		for index, bumps := range taken.bumps {
			held[index].Version = strings.TrimSuffix(held[index].Version, "1") + fmt.Sprint(1+bumps)
		}
		return fixtures.PackageScan{RecordID: id, AgentID: s.m.id, Hostname: s.m.id, At: taken.at, Packages: held}.Record()
	}
	return &inventoryv1.Record{
		RecordId:      id,
		SchemaVersion: inventory.SchemaVersion,
		Kind:          inventoryv1.Kind_KIND_OPERATING_SYSTEM,
		Mode:          inventoryv1.Mode_MODE_SNAPSHOT,
		CollectedAt:   timestamppb.New(taken.at),
		Origin: &eventv1.Origin{
			AgentId:  s.m.id,
			TenantId: "default",
			Host:     &eventv1.Host{Hostname: s.m.id, Os: "linux", Architecture: "amd64"},
		},
		Collection: &eventv1.Collection{Collector: "syscollector", Source: "os-release"},
		Items: []*inventoryv1.Item{{Body: &inventoryv1.Item_OperatingSystem{OperatingSystem: &inventoryv1.OperatingSystem{
			Name: "Debian GNU/Linux", Version: "12", Platform: "debian", Codename: "bookworm", Family: "debian",
		}}}},
	}
}

func (s *scanSource) acknowledge(count int) {
	for _, taken := range s.pending[:count] {
		s.acknowledged[taken.kind] = fmt.Sprintf("%s-%s-%04d", s.m.id, taken.kind, taken.round)
	}
	s.pending = slices.Delete(s.pending, 0, count)
}

type assessmentSource struct {
	f            *fleet
	m            *member
	draw         *rand.Rand
	next         time.Time
	round        int
	sent         time.Time
	pending      []fixtures.Posture
	acknowledged int
}

func (a *assessmentSource) advance(until time.Time) {
	for !a.next.After(until) && !a.next.After(a.f.ends) {
		changed := a.draw.Float64() < a.f.AssessmentChanges
		stale := a.round > 0 && !a.next.Before(a.sent.Add(a.f.RefreshAfter-a.f.ScanEvery/2))
		if a.round == 0 || changed || stale {
			a.pending = append(a.pending, fixtures.Posture{AssessmentID: fmt.Sprintf("%s-assessment-%04d", a.m.id, a.round), AgentID: a.m.id, At: a.next})
			a.sent = a.next
		}
		a.round++
		a.next = a.next.Add(a.f.ScanEvery)
	}
}

func (a *assessmentSource) due() (time.Time, bool) { return a.next, !a.next.After(a.f.ends) }

func (a *assessmentSource) backlog() int { return len(a.pending) }

func (a *assessmentSource) compose(batchID string, most int) proto.Message {
	assessed := make([]*assessmentv1.Assessment, 0, most)
	for _, posture := range a.pending[:most] {
		assessed = append(assessed, posture.Assessment())
	}
	return fixtures.AssessmentBatch(batchID, assessed...)
}

func (a *assessmentSource) acknowledge(count int) {
	a.acknowledged += count
	a.pending = slices.Delete(a.pending, 0, count)
}
