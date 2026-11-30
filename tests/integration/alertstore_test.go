//go:build integration

package integration_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/alert"
	"github.com/dynasmon/Seagull-backend-v2/internal/alertstore"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
	"github.com/dynasmon/Seagull-backend-v2/internal/postgres"
	alertv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/alert/v1"
	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
	detectionv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/detection/v1"
	eventv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/event/v1"
)

func alertStoreAddress(t *testing.T) string {
	t.Helper()
	value := strings.TrimSpace(os.Getenv("SEAGULL_TEST_ALERT_STORE"))
	if value == "" {
		t.Skip("set SEAGULL_TEST_ALERT_STORE to run the alert store integration suite")
	}
	return value
}

func alertSettings(address string) postgres.Config {
	return postgres.Config{
		Address:     address,
		Database:    storeDatabase,
		User:        storeUser,
		Password:    "seagull",
		SSLMode:     "disable",
		MaxConns:    8,
		Timeout:     30 * time.Second,
		ConnTimeout: 10 * time.Second,
	}
}

// The schema arrives by command, as in a deployment; the store only verifies.
func migratedAlertStore(t *testing.T, address string) *postgres.Store {
	t.Helper()
	return migratedRelationalStore(t, alertSettings(address))
}

func ownRelationalStore(t *testing.T, address string) (*postgres.Store, string) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	database := fmt.Sprintf("own_%d", time.Now().UnixNano())
	administer, err := pgx.Connect(ctx, "postgres://"+storeUser+":seagull@"+address+"/"+storeDatabase+"?sslmode=disable")
	if err != nil {
		t.Fatalf("connect to create a database: %v", err)
	}
	if _, err := administer.Exec(ctx, "CREATE DATABASE "+database); err != nil {
		t.Fatalf("create %s: %v", database, err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, _ = administer.Exec(ctx, "DROP DATABASE IF EXISTS "+database+" WITH (FORCE)")
		_ = administer.Close(ctx)
	})

	settings := alertSettings(address)
	settings.Database = database
	return migratedRelationalStore(t, settings), database
}

func migratedRelationalStore(t *testing.T, settings postgres.Config) *postgres.Store {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	migrator, err := postgres.NewMigrator(ctx, settings)
	if err != nil {
		t.Fatalf("build the migrator: %v", err)
	}
	if _, err := migrator.Apply(ctx); err != nil {
		t.Fatalf("apply the schema: %v", err)
	}
	if err := migrator.Close(); err != nil {
		t.Fatalf("close the migrator: %v", err)
	}

	store, err := postgres.New(ctx, settings)
	if err != nil {
		t.Fatalf("build the alert store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	if err := store.VerifySchema(ctx); err != nil {
		t.Fatalf("a freshly migrated store did not pass verification: %v", err)
	}
	return store
}

// A tenant nobody else uses, drawn per run: raising is idempotent on the alert's
// name, so a suite that reuses one would find what the run before it left and
// prove nothing.
func isolated(t *testing.T) string {
	t.Helper()
	var seed [8]byte
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatalf("draw a tenant: %v", err)
	}
	return "tenant-" + hex.EncodeToString(seed[:])
}

func folding(t *testing.T, window, cooldown time.Duration) *alert.Tuning {
	t.Helper()
	tuning, err := alert.NewTuning(
		alert.Fold{Keyed: []alert.Part{alert.PartRule, alert.PartAgent}, Window: window, Cooldown: cooldown},
		nil, nil)
	if err != nil {
		t.Fatalf("compile a tuning: %v", err)
	}
	return tuning
}

func candidate(t *testing.T, tuning *alert.Tuning, tenant, id string, severity detectionv1.Severity, at time.Time) alert.Candidate {
	t.Helper()
	made, err := alert.Consider(detectedIn(tenant, id, severity, at), tuning, at)
	if err != nil {
		t.Fatalf("consider: %v", err)
	}
	return made
}

func recorded(t *testing.T, store *postgres.Store, candidates ...alert.Candidate) []alert.Outcome {
	t.Helper()
	outcomes, err := store.Record(context.Background(), candidates)
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	return outcomes
}

func raisedFrom(t *testing.T, tenant, id string, severity detectionv1.Severity, at time.Time) *alertv1.Alert {
	t.Helper()
	made, err := alert.Raise(detectedIn(tenant, id, severity, at), at)
	if err != nil {
		t.Fatalf("raise: %v", err)
	}
	return made
}

func mustConsider(t *testing.T, raised *alertv1.Alert) alert.Candidate {
	t.Helper()
	raised.CorrelationKey = raised.GetAlertId()
	return alert.Candidate{
		Alert:       raised,
		DetectionID: raised.GetDetectionId(),
		Key:         raised.GetAlertId(),
		At:          raised.GetFirstSeen().AsTime(),
	}
}

func detectedIn(tenant, id string, severity detectionv1.Severity, at time.Time) *detectionv1.Detection {
	return &detectionv1.Detection{
		DetectionId:   id,
		SchemaVersion: 1,
		Rule: &detectionv1.Rule{
			Id:       "ssh.failed_password_from_outside",
			Revision: 3,
			Name:     "Failed SSH password from outside the estate",
			Source:   &detectionv1.Source{Catalogue: "sigma", Identifier: "5013fd8a"},
		},
		RulesetId:      "89ab5f2c1d",
		Severity:       severity,
		Technique:      &detectionv1.Technique{Tactic: "credential_access", Id: "T1110.001", Name: "Password Guessing"},
		EventClass:     eventv1.EventClass_EVENT_CLASS_AUTHENTICATION,
		Origin:         &eventv1.Origin{TenantId: tenant, AgentId: "integration-agent"},
		SourceEventIds: []string{id + "-event"},
		EventTime:      timestamppb.New(at),
		DetectedTime:   timestamppb.New(at.Add(time.Minute)),
	}
}

func TestAReplayedDetectionDoesNotRaiseASecondAlertNorUndoTriage(t *testing.T) {
	store := migratedAlertStore(t, alertStoreAddress(t))
	ctx := context.Background()

	tenant := isolated(t)
	tuning := folding(t, 15*time.Minute, 0)
	one := candidate(t, tuning, tenant, tenant+"-alert", detectionv1.Severity_SEVERITY_HIGH, time.Now().UTC())

	if outcomes := recorded(t, store, one); outcomes[0] != alert.OutcomeRaised {
		t.Fatalf("the first record answered %s", outcomes[0])
	}

	moved, err := store.Move(ctx, one.Alert.GetAlertId(), []string{tenant}, alert.Move{
		To: alert.Acknowledged, Actor: "integration-responder", At: time.Now().UTC(),
	}, drafted(auditv1.Event_ACTION_ALERT_MOVED))
	if err != nil {
		t.Fatalf("acknowledge: %v", err)
	}
	if moved.GetRevision() != 2 {
		t.Fatalf("the acknowledged alert is at revision %d", moved.GetRevision())
	}

	if outcomes := recorded(t, store, one); outcomes[0] != alert.OutcomeRepeated {
		t.Fatalf("replaying the detection answered %s", outcomes[0])
	}

	read, err := store.Alert(ctx, one.Alert.GetAlertId(), []string{tenant})
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if read.GetState() != alertv1.State_STATE_ACKNOWLEDGED || read.GetRevision() != 2 {
		t.Fatalf("the replay put the alert back to %s at revision %d", read.GetState(), read.GetRevision())
	}
	if read.GetChangedBy() != "integration-responder" {
		t.Errorf("the replay reattributed the alert to %q", read.GetChangedBy())
	}
}

func TestWhatWasStoredComesBackAsTheAlertThatWasRaised(t *testing.T) {
	store := migratedAlertStore(t, alertStoreAddress(t))
	ctx := context.Background()

	tenant := isolated(t)
	raised := raisedFrom(t, tenant, tenant+"-alert", detectionv1.Severity_SEVERITY_CRITICAL, time.Now().UTC().Truncate(time.Millisecond))

	recorded(t, store, mustConsider(t, raised))

	read, err := store.Alert(ctx, raised.GetAlertId(), []string{tenant})
	if err != nil {
		t.Fatalf("read back: %v", err)
	}

	for field, pair := range map[string][2]string{
		"tenant":     {read.GetTenantId(), raised.GetTenantId()},
		"detection":  {read.GetDetectionId(), raised.GetDetectionId()},
		"rule":       {read.GetRule().GetId(), raised.GetRule().GetId()},
		"rule name":  {read.GetRule().GetName(), raised.GetRule().GetName()},
		"catalogue":  {read.GetRule().GetSource().GetCatalogue(), raised.GetRule().GetSource().GetCatalogue()},
		"technique":  {read.GetTechnique().GetId(), raised.GetTechnique().GetId()},
		"agent":      {read.GetAgentId(), raised.GetAgentId()},
		"changed by": {read.GetChangedBy(), raised.GetChangedBy()},
	} {
		if pair[0] != pair[1] {
			t.Errorf("the %s came back %q and was stored as %q", field, pair[0], pair[1])
		}
	}
	if read.GetSeverity() != raised.GetSeverity() || read.GetEventClass() != raised.GetEventClass() {
		t.Errorf("severity or class came back as %s / %s", read.GetSeverity(), read.GetEventClass())
	}
	if !read.GetRaisedAt().AsTime().Equal(raised.GetRaisedAt().AsTime()) {
		t.Errorf("it was raised at %s and came back at %s", raised.GetRaisedAt().AsTime(), read.GetRaisedAt().AsTime())
	}
	if !read.GetEventTime().AsTime().Equal(raised.GetEventTime().AsTime()) {
		t.Errorf("the event happened at %s and came back at %s", raised.GetEventTime().AsTime(), read.GetEventTime().AsTime())
	}

	trail, err := store.History(ctx, raised.GetAlertId(), []string{tenant})
	if err != nil {
		t.Fatalf("read the trail: %v", err)
	}
	if len(trail.GetTransitions()) != 1 {
		t.Fatalf("a freshly raised alert has %d lines of trail", len(trail.GetTransitions()))
	}
	if trail.GetTransitions()[0].GetActor() != alert.Platform {
		t.Errorf("the alert was raised by %q", trail.GetTransitions()[0].GetActor())
	}
}

func TestTwoPeopleMovingOneAlertAtOnceLeavesOneWinnerAndOneRefusal(t *testing.T) {
	store := migratedAlertStore(t, alertStoreAddress(t))
	ctx := context.Background()

	tenant := isolated(t)
	raised := raisedFrom(t, tenant, tenant+"-alert", detectionv1.Severity_SEVERITY_HIGH, time.Now().UTC())
	recorded(t, store, mustConsider(t, raised))

	var (
		wait     sync.WaitGroup
		mutex    sync.Mutex
		outcomes []error
	)
	for _, actor := range []string{"alice", "bob"} {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, err := store.Move(ctx, raised.GetAlertId(), []string{tenant}, alert.Move{
				To: alert.Acknowledged, Actor: actor, At: time.Now().UTC(), Expected: 1,
			}, drafted(auditv1.Event_ACTION_ALERT_MOVED))
			mutex.Lock()
			outcomes = append(outcomes, err)
			mutex.Unlock()
		}()
	}
	wait.Wait()

	won, refused := 0, 0
	for _, err := range outcomes {
		switch {
		case err == nil:
			won++
		case errors.Is(err, alert.ErrMoved):
			refused++
		default:
			t.Fatalf("a concurrent move failed for a third reason: %v", err)
		}
	}
	if won != 1 || refused != 1 {
		t.Fatalf("%d moves won and %d were refused", won, refused)
	}

	trail, err := store.History(ctx, raised.GetAlertId(), []string{tenant})
	if err != nil {
		t.Fatalf("read the trail: %v", err)
	}
	if len(trail.GetTransitions()) != 2 {
		t.Fatalf("the trail carries %d lines after one winning move", len(trail.GetTransitions()))
	}
}

func TestARefusedMoveLeavesNeitherAStateNorALineOfTrail(t *testing.T) {
	store := migratedAlertStore(t, alertStoreAddress(t))
	ctx := context.Background()

	tenant := isolated(t)
	raised := raisedFrom(t, tenant, tenant+"-alert", detectionv1.Severity_SEVERITY_HIGH, time.Now().UTC())
	recorded(t, store, mustConsider(t, raised))

	if _, err := store.Move(ctx, raised.GetAlertId(), []string{tenant}, alert.Move{
		To: alert.FalsePositive, Actor: "alice", At: time.Now().UTC(),
	}, drafted(auditv1.Event_ACTION_ALERT_MOVED)); !errors.Is(err, alert.ErrNeedsReason) {
		t.Fatalf("a false positive with no reason produced %v", err)
	}

	read, err := store.Alert(ctx, raised.GetAlertId(), []string{tenant})
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if read.GetState() != alertv1.State_STATE_OPEN || read.GetRevision() != 1 {
		t.Fatalf("the refused move left the alert %s at revision %d", read.GetState(), read.GetRevision())
	}

	trail, err := store.History(ctx, raised.GetAlertId(), []string{tenant})
	if err != nil {
		t.Fatalf("read the trail: %v", err)
	}
	if len(trail.GetTransitions()) != 1 {
		t.Fatalf("the refused move left %d lines of trail", len(trail.GetTransitions()))
	}
}

func TestAnAlertIsNeverReadOutsideItsTenant(t *testing.T) {
	store := migratedAlertStore(t, alertStoreAddress(t))
	ctx := context.Background()

	tenant := isolated(t)
	raised := raisedFrom(t, tenant, tenant+"-alert", detectionv1.Severity_SEVERITY_HIGH, time.Now().UTC())
	recorded(t, store, mustConsider(t, raised))

	if _, err := store.Alert(ctx, raised.GetAlertId(), []string{"somebody-else"}); !errors.Is(err, alert.ErrUnknownAlert) {
		t.Fatalf("reading out of scope produced %v", err)
	}
	if _, err := store.History(ctx, raised.GetAlertId(), []string{"somebody-else"}); !errors.Is(err, alert.ErrUnknownAlert) {
		t.Fatalf("reading a trail out of scope produced %v", err)
	}
	if _, err := store.Move(ctx, raised.GetAlertId(), []string{"somebody-else"}, alert.Move{
		To: alert.Acknowledged, Actor: "mallory", At: time.Now().UTC(),
	}, drafted(auditv1.Event_ACTION_ALERT_MOVED)); !errors.Is(err, alert.ErrUnknownAlert) {
		t.Fatalf("moving out of scope produced %v", err)
	}

	page, err := store.Page(ctx, &alertv1.Query{}, []string{"somebody-else"})
	if err != nil {
		t.Fatalf("list out of scope: %v", err)
	}
	for _, one := range page.GetAlerts() {
		if one.GetAlertId() == raised.GetAlertId() {
			t.Fatal("a listing out of scope returned the alert")
		}
	}
}

func TestAPageIsNewestFirstAndTheCursorWalksTheRestOfIt(t *testing.T) {
	store := migratedAlertStore(t, alertStoreAddress(t))
	ctx := context.Background()

	tenant := isolated(t)
	base := time.Now().UTC().Truncate(time.Millisecond)
	for index := range 5 {
		raised := raisedFrom(t, tenant, tenant+"-alert-"+string(rune('a'+index)),
			detectionv1.Severity_SEVERITY_HIGH, base.Add(time.Duration(index)*time.Second))
		recorded(t, store, mustConsider(t, raised))
	}

	var walked []string
	cursor := ""
	for range 5 {
		page, err := store.Page(ctx, &alertv1.Query{Limit: 2, Cursor: cursor}, []string{tenant})
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		for _, one := range page.GetAlerts() {
			walked = append(walked, one.GetAlertId())
		}
		cursor = page.GetNextCursor()
		if cursor == "" {
			break
		}
	}

	if len(walked) != 5 {
		t.Fatalf("the cursor walked %d alerts of 5", len(walked))
	}
	for index := 1; index < len(walked); index++ {
		if walked[index] >= walked[index-1] {
			t.Fatalf("the page is not newest first: %v", walked)
		}
	}

	if _, err := store.Page(ctx, &alertv1.Query{Cursor: "not-a-cursor"}, []string{tenant}); !errors.Is(err, alert.ErrCursor) {
		t.Fatalf("a composed cursor produced %v", err)
	}
}

func TestAListingAnswersTheQuestionAnOperatorActuallyAsks(t *testing.T) {
	store := migratedAlertStore(t, alertStoreAddress(t))
	ctx := context.Background()

	tenant := isolated(t)
	at := time.Now().UTC()
	high := raisedFrom(t, tenant, tenant+"-high", detectionv1.Severity_SEVERITY_HIGH, at)
	medium := raisedFrom(t, tenant, tenant+"-medium", detectionv1.Severity_SEVERITY_MEDIUM, at.Add(-time.Minute))
	recorded(t, store, mustConsider(t, high), mustConsider(t, medium))
	if _, err := store.Move(ctx, high.GetAlertId(), []string{tenant}, alert.Move{
		Assignee: alert.Assigning("integration-responder"), Actor: "integration-responder", At: at,
	}, drafted(auditv1.Event_ACTION_ALERT_MOVED)); err != nil {
		t.Fatalf("assign: %v", err)
	}

	for name, asked := range map[string]*alertv1.Query{
		"by severity": {Severities: []detectionv1.Severity{detectionv1.Severity_SEVERITY_HIGH}},
		"by state":    {States: []alertv1.State{alertv1.State_STATE_OPEN}, Severities: []detectionv1.Severity{detectionv1.Severity_SEVERITY_HIGH}},
		"by holder":   {Assignee: "integration-responder"},
		"by rule":     {RuleId: "ssh.failed_password_from_outside", Severities: []detectionv1.Severity{detectionv1.Severity_SEVERITY_HIGH}},
		"by agent":    {AgentId: "integration-agent", Severities: []detectionv1.Severity{detectionv1.Severity_SEVERITY_HIGH}},
	} {
		page, err := store.Page(ctx, asked, []string{tenant})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(page.GetAlerts()) != 1 || page.GetAlerts()[0].GetAlertId() != high.GetAlertId() {
			t.Errorf("%s returned %d alerts", name, len(page.GetAlerts()))
		}
	}

	page, err := store.Page(ctx, &alertv1.Query{}, []string{tenant})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(page.GetAlerts()) != 2 {
		t.Fatalf("an unfiltered listing returned %d alerts", len(page.GetAlerts()))
	}
}

type oneBatch struct{ records []alertstore.Record }

func (o oneBatch) Consume(ctx context.Context, deliver alertstore.Deliver) error {
	return deliver(ctx, o.records)
}

func TestTheWriterTurnsRealDetectionsIntoWorkAndReplayingThemAddsNothing(t *testing.T) {
	store := migratedAlertStore(t, alertStoreAddress(t))
	tenant := isolated(t)
	at := time.Now().UTC().Truncate(time.Millisecond)

	records := make([]alertstore.Record, 0, 3)
	for name, severity := range map[string]detectionv1.Severity{
		"low":      detectionv1.Severity_SEVERITY_LOW,
		"medium":   detectionv1.Severity_SEVERITY_MEDIUM,
		"critical": detectionv1.Severity_SEVERITY_CRITICAL,
	} {
		encoded, err := proto.Marshal(detectedIn(tenant, tenant+"-"+name, severity, at))
		if err != nil {
			t.Fatalf("encode a detection: %v", err)
		}
		records = append(records, alertstore.Record{Key: []byte("integration-agent"), Value: encoded})
	}
	records = append(records, alertstore.Record{Key: []byte("integration-agent"), Value: []byte("not a detection")})

	build := func() *alertstore.Writer {
		writer, err := alertstore.NewWriter(alertstore.WriterOptions{
			Source:        oneBatch{records: records},
			Sink:          store,
			Stories:       store.Incidents(),
			Tuning:        folding(t, 15*time.Minute, 0),
			Floor:         detectionv1.Severity_SEVERITY_MEDIUM,
			Metrics:       alertstore.NewMetrics(metrics.New("integration-alerts")),
			Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
			WriteTimeout:  30 * time.Second,
			RetryDelay:    100 * time.Millisecond,
			MaxRetryDelay: time.Second,
		})
		if err != nil {
			t.Fatalf("build the writer: %v", err)
		}
		return writer
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	if err := build().Run(ctx); err != nil {
		t.Fatalf("run the writer: %v", err)
	}

	page, err := store.Page(ctx, &alertv1.Query{}, []string{tenant})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(page.GetAlerts()) != 1 {
		t.Fatalf("the batch left %d alerts; one rule on one agent is one piece of work", len(page.GetAlerts()))
	}

	one := page.GetAlerts()[0]
	if one.GetOccurrences() != 2 {
		t.Fatalf("the alert is made of %d detections, want the two that cleared the floor", one.GetOccurrences())
	}
	if one.GetState() != alertv1.State_STATE_OPEN || one.GetRevision() != 1 {
		t.Errorf("it arrived %s at revision %d", one.GetState(), one.GetRevision())
	}

	made, err := store.Occurrences(ctx, one.GetAlertId(), []string{tenant})
	if err != nil {
		t.Fatalf("read what it is made of: %v", err)
	}
	if len(made.GetOccurrences()) != 2 {
		t.Fatalf("it names %d detections", len(made.GetOccurrences()))
	}
	for _, folded := range made.GetOccurrences() {
		if strings.HasSuffix(folded.GetDetectionId(), "-low") {
			t.Error("a detection below the floor was folded in")
		}
	}

	if err := build().Run(ctx); err != nil {
		t.Fatalf("replay the batch: %v", err)
	}
	replayed, err := store.Page(ctx, &alertv1.Query{}, []string{tenant})
	if err != nil {
		t.Fatalf("list after replay: %v", err)
	}
	if len(replayed.GetAlerts()) != 1 || replayed.GetAlerts()[0].GetOccurrences() != 2 {
		t.Fatalf("replaying left %d alerts of %d occurrences",
			len(replayed.GetAlerts()), replayed.GetAlerts()[0].GetOccurrences())
	}
}

func TestDetectionsSharingAKeyFoldIntoOneAlertAndKeepEveryDetection(t *testing.T) {
	store := migratedAlertStore(t, alertStoreAddress(t))
	ctx := context.Background()

	tenant := isolated(t)
	tuning := folding(t, 15*time.Minute, 0)
	base := time.Now().UTC().Truncate(time.Millisecond)

	first := candidate(t, tuning, tenant, tenant+"-1", detectionv1.Severity_SEVERITY_HIGH, base)
	second := candidate(t, tuning, tenant, tenant+"-2", detectionv1.Severity_SEVERITY_HIGH, base.Add(time.Minute))
	third := candidate(t, tuning, tenant, tenant+"-3", detectionv1.Severity_SEVERITY_HIGH, base.Add(2*time.Minute))

	outcomes := recorded(t, store, first, second, third)
	if outcomes[0] != alert.OutcomeRaised || outcomes[1] != alert.OutcomeFolded || outcomes[2] != alert.OutcomeFolded {
		t.Fatalf("three detections one key apart answered %v", outcomes)
	}

	one, err := store.Alert(ctx, first.Alert.GetAlertId(), []string{tenant})
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if one.GetOccurrences() != 3 {
		t.Fatalf("the alert counts %d occurrences", one.GetOccurrences())
	}
	if !one.GetFirstSeen().AsTime().Equal(base) {
		t.Errorf("it says it was first seen at %s", one.GetFirstSeen().AsTime())
	}
	if !one.GetLastSeen().AsTime().Equal(base.Add(2 * time.Minute)) {
		t.Errorf("it says it was last seen at %s", one.GetLastSeen().AsTime())
	}

	made, err := store.Occurrences(ctx, one.GetAlertId(), []string{tenant})
	if err != nil {
		t.Fatalf("read what it is made of: %v", err)
	}
	if len(made.GetOccurrences()) != 3 {
		t.Fatalf("folding kept %d of three detections", len(made.GetOccurrences()))
	}
}

func TestADetectionOutsideTheWindowStartsItsOwnAlert(t *testing.T) {
	store := migratedAlertStore(t, alertStoreAddress(t))
	tenant := isolated(t)
	tuning := folding(t, time.Minute, 0)
	base := time.Now().UTC().Truncate(time.Millisecond)

	inside := recorded(t, store,
		candidate(t, tuning, tenant, tenant+"-1", detectionv1.Severity_SEVERITY_HIGH, base),
		candidate(t, tuning, tenant, tenant+"-2", detectionv1.Severity_SEVERITY_HIGH, base.Add(30*time.Second)))
	if inside[1] != alert.OutcomeFolded {
		t.Fatalf("a detection inside the window answered %s", inside[1])
	}

	outside := recorded(t, store,
		candidate(t, tuning, tenant, tenant+"-3", detectionv1.Severity_SEVERITY_HIGH, base.Add(10*time.Minute)))
	if outside[0] != alert.OutcomeRaised {
		t.Fatalf("a detection past the window answered %s", outside[0])
	}
}

// The card asks for a deterministic cooldown, so every window is measured from
// the detection's event time and never from the clock: this runs the same
// candidate twice against two very different wall clocks.
func TestAClosedAlertIsNotReraisedInsideItsCooldown(t *testing.T) {
	store := migratedAlertStore(t, alertStoreAddress(t))
	ctx := context.Background()

	tenant := isolated(t)
	tuning := folding(t, time.Minute, 30*time.Minute)
	base := time.Now().UTC().Truncate(time.Millisecond)

	first := candidate(t, tuning, tenant, tenant+"-1", detectionv1.Severity_SEVERITY_HIGH, base)
	recorded(t, store, first)

	closed, err := store.Move(ctx, first.Alert.GetAlertId(), []string{tenant}, alert.Move{
		To: alert.Resolved, Actor: "integration-responder", At: base,
	}, drafted(auditv1.Event_ACTION_ALERT_MOVED))
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if closed.GetClosure().GetClosedAt() == nil {
		t.Fatal("a closed alert carries no closure instant")
	}
	closedAt := closed.GetClosure().GetClosedAt().AsTime()

	inside := candidate(t, tuning, tenant, tenant+"-2", detectionv1.Severity_SEVERITY_HIGH, closedAt.Add(time.Minute))
	if outcomes := recorded(t, store, inside); outcomes[0] != alert.OutcomeCooledDown {
		t.Fatalf("a detection inside the cooldown answered %s", outcomes[0])
	}

	after := candidate(t, tuning, tenant, tenant+"-3", detectionv1.Severity_SEVERITY_HIGH, closedAt.Add(time.Hour))
	if outcomes := recorded(t, store, after); outcomes[0] != alert.OutcomeRaised {
		t.Fatalf("a detection past the cooldown answered %s", outcomes[0])
	}

	page, err := store.Page(ctx, &alertv1.Query{}, []string{tenant})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(page.GetAlerts()) != 2 {
		t.Fatalf("the cooldown left %d alerts, want the closed one and the one raised after it", len(page.GetAlerts()))
	}
}

// Detections are partitioned by agent and a correlation key need not name one,
// so two writers can reach one logical alert at once. Reading for an open alert
// locks nothing when there is not one yet, which is exactly the moment both
// would raise one; the key is held for the transaction so the second writer
// reads what the first wrote and folds into it.
func TestTwoWritersReachingOneKeyAtOnceRaiseOneAlert(t *testing.T) {
	address := alertStoreAddress(t)
	tenant := isolated(t)
	tuning := folding(t, 15*time.Minute, 0)
	at := time.Now().UTC()

	const writers = 8
	stores := make([]*postgres.Store, writers)
	candidates := make([]alert.Candidate, writers)
	for index := range writers {
		stores[index] = migratedAlertStore(t, address)
		candidates[index] = candidate(t, tuning, tenant,
			fmt.Sprintf("%s-detection-%d", tenant, index), detectionv1.Severity_SEVERITY_HIGH, at)
	}

	var (
		start    sync.WaitGroup
		done     sync.WaitGroup
		mu       sync.Mutex
		outcomes []alert.Outcome
		failures []error
	)
	start.Add(1)
	for index := range writers {
		done.Add(1)
		go func() {
			defer done.Done()
			start.Wait()

			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()

			answered, err := stores[index].Record(ctx, []alert.Candidate{candidates[index]})
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failures = append(failures, err)
				return
			}
			outcomes = append(outcomes, answered[0])
		}()
	}
	start.Done()
	done.Wait()

	if len(failures) > 0 {
		t.Fatalf("a writer could not record: %v", failures)
	}

	raised := 0
	for _, outcome := range outcomes {
		if outcome == alert.OutcomeRaised {
			raised++
		}
	}
	if raised != 1 {
		t.Fatalf("%d writers sharing one correlation key raised %d alerts", writers, raised)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	page, err := stores[0].Page(ctx, &alertv1.Query{}, []string{tenant})
	if err != nil {
		t.Fatalf("list what was raised: %v", err)
	}
	if len(page.GetAlerts()) != 1 {
		t.Fatalf("the tenant holds %d alerts", len(page.GetAlerts()))
	}
	if occurrences := page.GetAlerts()[0].GetOccurrences(); occurrences != writers {
		t.Errorf("the alert counts %d occurrences and %d detections reached it", occurrences, writers)
	}
}
