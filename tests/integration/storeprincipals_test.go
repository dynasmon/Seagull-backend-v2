//go:build integration

package integration_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	chgo "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dynasmon/Seagull-backend-v2/internal/assessmentstore"
	"github.com/dynasmon/Seagull-backend-v2/internal/clickhouse"
	"github.com/dynasmon/Seagull-backend-v2/internal/detectionstore"
	"github.com/dynasmon/Seagull-backend-v2/internal/hunt"
	"github.com/dynasmon/Seagull-backend-v2/internal/matching"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
	"github.com/dynasmon/Seagull-backend-v2/internal/platform/metrics"
	"github.com/dynasmon/Seagull-backend-v2/internal/statusstore"
	"github.com/dynasmon/Seagull-backend-v2/tests/fixtures"
	agentv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/agent/v1"
	huntv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/hunt/v1"
	inventoryv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/inventory/v1"
	vulnerabilityv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/vulnerability/v1"
)

const (
	storeAccessDenied         = 497
	storeAuthenticationFailed = 516
)

// A database of its own with its schema applied and every component granted on
// it, as store-migrator leaves a deployment. The store's users are the
// server's and not the database's, so each run converges them onto this one.
type grantedStore struct {
	address   string
	database  string
	admin     driver.Conn
	passwords map[clickhouse.Component]config.Secret
	changes   []string
}

func (s grantedStore) as(component clickhouse.Component) clickhouse.Config {
	settings := settingsFor(s.address, s.database)
	settings.User, settings.Password = string(component), s.passwords[component]
	return settings
}

func randomHex(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(raw)
}

// The read plane's password carries what SQL quotes, so a password is shown to
// reach the store as it was written.
func storePasswords(t *testing.T) map[clickhouse.Component]config.Secret {
	t.Helper()
	passwords := map[clickhouse.Component]config.Secret{}
	for _, grant := range clickhouse.Grants() {
		passwords[grant.Component] = config.Secret(randomHex(t))
	}
	passwords[clickhouse.QueryAPI] = config.Secret(`it's a "quoted" \ password? ` + randomHex(t))
	return passwords
}

func grantContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

func storeMigrator(t *testing.T, settings clickhouse.Config) *clickhouse.Migrator {
	t.Helper()
	migrator, err := clickhouse.NewMigrator(settings, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("build the migrator: %v", err)
	}
	t.Cleanup(func() { _ = migrator.Close() })
	return migrator
}

func principalStore(t *testing.T, address string) grantedStore {
	t.Helper()
	database, admin := freshDatabase(t, address)
	granted := grantedStore{address: address, database: database, admin: admin, passwords: storePasswords(t)}
	migrator := storeMigrator(t, settingsFor(address, database))
	if _, err := migrator.Apply(grantContext(t)); err != nil {
		t.Fatalf("apply the schema: %v", err)
	}
	changes, err := migrator.ApplyGrants(grantContext(t), clickhouse.Grants(), granted.passwords)
	if err != nil {
		t.Fatalf("grant every component: %v", err)
	}
	granted.changes = changes
	return granted
}

func regrant(t *testing.T, store grantedStore, passwords map[clickhouse.Component]config.Secret) []string {
	t.Helper()
	changes, err := storeMigrator(t, settingsFor(store.address, store.database)).ApplyGrants(grantContext(t), clickhouse.Grants(), passwords)
	if err != nil {
		t.Fatalf("grant every component again: %v", err)
	}
	return changes
}

func connectedAs(t *testing.T, settings clickhouse.Config) driver.Conn {
	t.Helper()
	connection, err := chgo.Open(&chgo.Options{
		Addr:     []string{settings.Address},
		Auth:     chgo.Auth{Database: settings.Database, Username: settings.User, Password: settings.Password.Reveal()},
		Settings: chgo.Settings{"async_insert": 0},
	})
	if err != nil {
		t.Fatalf("connect as %s: %v", settings.User, err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	return connection
}

func refusedWith(err error, code int32) bool {
	var exception *chgo.Exception
	return errors.As(err, &exception) && exception.Code == code
}

type verifiable interface {
	VerifySchema(ctx context.Context) error
}

func verified(t *testing.T, store verifiable) {
	t.Helper()
	if err := store.VerifySchema(grantContext(t)); err != nil {
		t.Fatalf("verify the schema: %v", err)
	}
}

// What the store holds for a user, as its administrator reads it, one line per
// privilege: access, database, table, column, partial revoke, grant option.
func heldBy(t *testing.T, admin driver.Conn, user string) []string {
	t.Helper()
	rows, err := admin.Query(grantContext(t), `SELECT toString(access_type), ifNull(database, '*'), ifNull(table, '*'),
		ifNull(column, ''), is_partial_revoke, grant_option FROM system.grants WHERE user_name = ?`, user)
	if err != nil {
		t.Fatalf("read what %s holds: %v", user, err)
	}
	defer func() { _ = rows.Close() }()
	var held []string
	for rows.Next() {
		var (
			access, database, table, column string
			revoke, onward                  uint8
		)
		if err := rows.Scan(&access, &database, &table, &column, &revoke, &onward); err != nil {
			t.Fatalf("read what %s holds: %v", user, err)
		}
		held = append(held, fmt.Sprintf("%s %s.%s %s %d %d", access, database, table, column, revoke, onward))
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read what %s holds: %v", user, err)
	}
	slices.Sort(held)
	return held
}

func wantedOf(database string, grant clickhouse.Grant) []string {
	var wanted []string
	for _, table := range grant.Reads {
		wanted = append(wanted, fmt.Sprintf("SELECT %s.%s  0 0", database, table))
	}
	for _, table := range grant.Inserts {
		wanted = append(wanted, fmt.Sprintf("INSERT %s.%s  0 0", database, table))
	}
	for _, table := range grant.Deletes {
		wanted = append(wanted, fmt.Sprintf("ALTER DELETE %s.%s  0 0", database, table))
	}
	slices.Sort(wanted)
	return wanted
}

func rolesOf(t *testing.T, admin driver.Conn, user string) []string {
	t.Helper()
	rows, err := admin.Query(grantContext(t), "SELECT granted_role_name FROM system.role_grants WHERE user_name = ?", user)
	if err != nil {
		t.Fatalf("read the roles of %s: %v", user, err)
	}
	defer func() { _ = rows.Close() }()
	var roles []string
	for rows.Next() {
		var role string
		if err := rows.Scan(&role); err != nil {
			t.Fatalf("read the roles of %s: %v", user, err)
		}
		roles = append(roles, role)
	}
	return roles
}

func heldAsGranted(t *testing.T, store grantedStore) {
	t.Helper()
	for _, grant := range clickhouse.Grants() {
		if held, want := heldBy(t, store.admin, string(grant.Component)), wantedOf(store.database, grant); !slices.Equal(held, want) {
			t.Errorf("%s holds %v, want %v", grant.Component, held, want)
		}
		if roles := rolesOf(t, store.admin, string(grant.Component)); len(roles) > 0 {
			t.Errorf("%s acts in the roles %v", grant.Component, roles)
		}
	}
}

// The manifest is held to the code: each component runs what its adapters run,
// its schema verified first, as its own user, against the store the others
// filled.
func TestEveryComponentReadsAndWritesWhatItsCodeDoesAsItself(t *testing.T) {
	store := principalStore(t, storeAddress(t))
	heldAsGranted(t, store)
	owner, agentID := tenant(t), agentIdentifier(t)
	at := time.Now().UTC().Truncate(time.Millisecond)
	eventID, advisory := fmt.Sprintf("principals-%d", at.UnixNano()), "DSA-"+owned(t)

	t.Run("event-writer", func(t *testing.T) {
		writer, err := clickhouse.NewStore(store.as(clickhouse.EventWriter))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = writer.Close() })
		verified(t, writer)
		keep(t, writer, admitted(owner, eventID, "alice", at))
	})
	t.Run("detection-writer", func(t *testing.T) {
		writer, err := clickhouse.NewDetectionStore(store.as(clickhouse.DetectionWriter))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = writer.Close() })
		verified(t, writer)
		if err := writer.Store(grantContext(t), []detectionstore.Row{detectionstore.Project(madeDetection(owner, eventID, at))}); err != nil {
			t.Fatalf("store a detection: %v", err)
		}
	})
	t.Run("inventory-projector", func(t *testing.T) {
		projector, err := clickhouse.NewInventoryStore(store.as(clickhouse.InventoryProjector))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = projector.Close() })
		verified(t, projector)
		fold(t, projector, owner, fixtures.PackageScan{RecordID: "inv-principals", AgentID: agentID, Hostname: agentID + ".acme.example", At: at,
			Packages: []fixtures.Installed{{Name: "openssl", Version: "3.0.13-1", Architecture: "amd64", Manager: "dpkg"}}})
	})
	t.Run("status-projector", func(t *testing.T) {
		projector, err := clickhouse.NewStatusStore(store.as(clickhouse.StatusProjector))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = projector.Close() })
		verified(t, projector)
		_, row := received(owner, agentID, 1, at)
		if err := projector.Store(grantContext(t), []statusstore.Row{row}); err != nil {
			t.Fatalf("store a status report: %v", err)
		}
	})
	t.Run("assessment-projector", func(t *testing.T) {
		projector, err := clickhouse.NewAssessmentStore(store.as(clickhouse.AssessmentProjector))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = projector.Close() })
		verified(t, projector)
		_, row := assessedOn(owner, agentID, "assessment-principals", 1, at, at)
		if err := projector.Store(grantContext(t), []assessmentstore.Row{row}); err != nil {
			t.Fatalf("store an assessment: %v", err)
		}
	})
	t.Run("agent-finding-writer", func(t *testing.T) {
		writer, err := clickhouse.NewAgentFindingStore(store.as(clickhouse.AgentFindingWriter))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = writer.Close() })
		verified(t, writer)
		storeDecisions(t, writer, decision{owner: owner, agentID: agentID, episode: "principals", kind: agentv1.Finding_KIND_SILENCE, opened: at, decided: at}.row(t))
	})
	t.Run("advisory-writer", func(t *testing.T) {
		writer, err := clickhouse.NewAdvisoryStore(store.as(clickhouse.AdvisoryWriter))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = writer.Close() })
		verified(t, writer)
		hold(t, writer, advised(version(advisory, "openssl", at, 1, "3.0.14-1")),
			&vulnerabilityv1.Record{Record: &vulnerabilityv1.Record_Sync{Sync: &vulnerabilityv1.FeedSync{
				Source: "osv", Feed: "Debian", Outcome: vulnerabilityv1.FeedSync_OUTCOME_COMPLETE,
				CheckedAt: timestamppb.New(at), SyncedAt: timestamppb.New(at), NewestListed: timestamppb.New(at), Listed: 1, Held: 1,
			}}})
	})
	t.Run("finding-writer", func(t *testing.T) {
		writer, err := clickhouse.NewFindingStore(store.as(clickhouse.FindingWriter))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = writer.Close() })
		verified(t, writer)
		decided := fixtures.Decision{TenantID: owner, AgentID: agentID, DecidedAt: at}
		keepFindings(t, writer, decided.Record(), decided.Assessment(1, 0))
	})
	t.Run("vulnerability-matcher", func(t *testing.T) {
		reader := matchingReaderAt(t, store.as(clickhouse.VulnerabilityMatcher))
		ctx, asset := grantContext(t), matching.Asset{TenantID: owner, AgentID: agentID}
		if _, _, err := reader.Asset(ctx, asset); err != nil {
			t.Errorf("read an asset: %v", err)
		}
		if holders, err := reader.Holders(ctx, []string{"openssl"}); err != nil || !slices.Contains(holders, asset) {
			t.Errorf("the holders of openssl are %v (%v)", holders, err)
		}
		if _, err := reader.Systems(ctx); err != nil {
			t.Errorf("read the systems: %v", err)
		}
		if _, err := reader.Read(ctx, "Debian:12", []string{"openssl"}); err != nil {
			t.Errorf("read the intelligence: %v", err)
		}
		if _, err := reader.Synced(ctx, "osv", "Debian", at.Add(time.Hour)); err != nil {
			t.Errorf("read when the feed synced: %v", err)
		}
		if _, err := reader.Before(ctx, "osv", advisory, at, 1); err != nil {
			t.Errorf("read what an advisory named before: %v", err)
		}
		if _, err := reader.Decisions(ctx, asset); err != nil {
			t.Errorf("read the decisions about an asset: %v", err)
		}
	})
	t.Run("query-api", func(t *testing.T) {
		reader, err := clickhouse.NewHunter(store.as(clickhouse.QueryAPI))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = reader.Close() })
		verified(t, reader)
		ctx, compiler, window := grantContext(t), huntCompiler(t), &huntv1.Query{Range: within(at.Add(-time.Hour), at.Add(time.Hour))}
		if found, err := reader.Events(ctx, hunted(t, compiler, hunt.Events, owner, window)); err != nil || len(found) != 1 || found[0].GetEventId() != eventID {
			t.Errorf("hunted %d events (%v), want the one event-writer stored", len(found), err)
		}
		if _, err := reader.Detections(ctx, hunted(t, compiler, hunt.Detections, owner, window)); err != nil {
			t.Errorf("hunt the detections: %v", err)
		}
		plane, err := hunt.NewLister(hunt.ListerOptions{
			Inventory: reader, Vulnerabilities: reader, Compiler: compiler,
			Metrics: hunt.NewMetrics(metrics.New("principals")), Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatal(err)
		}
		scope := granted(t, owner)
		if _, err := plane.Assets(ctx, scope, &inventoryv1.AssetQuery{}); err != nil {
			t.Errorf("list the assets: %v", err)
		}
		if _, err := plane.Items(ctx, scope, &inventoryv1.ItemQuery{AgentId: agentID, Kind: inventoryv1.Kind_KIND_PACKAGE}); err != nil {
			t.Errorf("list the items of an asset: %v", err)
		}
		findings, err := plane.Findings(ctx, scope, &vulnerabilityv1.FindingQuery{})
		if err != nil || len(findings.GetFindings()) != 1 {
			t.Fatalf("listed %d findings (%v), want the one finding-writer stored", len(findings.GetFindings()), err)
		}
		named := findings.GetFindings()[0]
		if _, err := plane.History(ctx, scope, &vulnerabilityv1.FindingHistoryQuery{AgentId: agentID, ItemId: named.GetItemId(), VulnerabilityId: named.GetVulnerabilityId()}); err != nil {
			t.Errorf("list the history of a finding: %v", err)
		}
		if _, err := plane.Assessments(ctx, scope, &vulnerabilityv1.AssessmentQuery{}); err != nil {
			t.Errorf("list the assessments: %v", err)
		}
		platform := granted(t, "default")
		if _, err := plane.Advisories(ctx, platform, &vulnerabilityv1.AdvisoryQuery{
			Question: &vulnerabilityv1.AdvisoryQuery_Advisory{Advisory: &vulnerabilityv1.AdvisoryName{Source: "osv", Id: advisory}},
		}); err != nil {
			t.Errorf("read an advisory: %v", err)
		}
		if _, err := plane.Advisories(ctx, platform, &vulnerabilityv1.AdvisoryQuery{
			Question: &vulnerabilityv1.AdvisoryQuery_Package{Package: &vulnerabilityv1.AdvisedPackage{Ecosystem: "Debian:12", Name: "openssl"}},
		}); err != nil {
			t.Errorf("read the advisories of a package: %v", err)
		}
	})
	t.Run("control-api", func(t *testing.T) {
		ctx, agents, tenants := grantContext(t), []string{agentID, "web-01"}, []string{owner}
		seen, err := clickhouse.NewLiveness(store.as(clickhouse.ControlAPI), clickhouse.DefaultLivenessHorizon, clickhouse.DefaultLivenessBackdating)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = seen.Close() })
		if last, err := seen.LastSeen(ctx, agents, tenants); err != nil || last["web-01"].IsZero() {
			t.Errorf("an agent was last seen %v (%v), want when event-writer stored its event", last, err)
		}
		if _, err := seen.Newest(ctx, agents, tenants); err != nil {
			t.Errorf("read the newest reports: %v", err)
		}
		if _, err := seen.Heard(ctx, agents, tenants); err != nil {
			t.Errorf("read when agents were heard: %v", err)
		}
		postures, err := clickhouse.NewAssessmentStore(store.as(clickhouse.ControlAPI))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = postures.Close() })
		if _, err := postures.Postures(ctx, agents, tenants); err != nil {
			t.Errorf("read the postures: %v", err)
		}
		found, err := clickhouse.NewAgentFindingStore(store.as(clickhouse.ControlAPI))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = found.Close() })
		if _, err := found.Open(ctx, agents, tenants); err != nil {
			t.Errorf("read the open findings: %v", err)
		}
		if _, err := found.Search(ctx, &agentv1.FindingQuery{}, tenants); err != nil {
			t.Errorf("search the findings: %v", err)
		}
		if _, err := found.CountOpen(ctx); err != nil {
			t.Errorf("count the open findings: %v", err)
		}
	})
}

// The trail is chained and sealed by the one component granted to write it,
// through the writer cmd/audit-writer runs, as itself.
func TestTheAuditWriterChainsAndSealsTheTrailAsItself(t *testing.T) {
	addresses := brokers(t)
	store := principalStore(t, storeAddress(t))
	writer, err := clickhouse.NewAuditStore(store.as(clickhouse.AuditWriter))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })
	verified(t, writer)

	owner := tenant(t)
	topic, quarantineTopic := temporaryTopic(t, addresses), temporaryTopic(t, addresses)
	publishAudit(t, addresses, topic, keyed(t, owner, auditEvent("a0", owner)), keyed(t, owner, auditEvent("a1", owner)), keyed(t, "", auditEvent("f0", "")))
	chainAudit(t, addresses, topic, quarantineTopic, writer, 3)

	if entries := auditRows(t, store.admin); entries != 3 {
		t.Errorf("the trail holds %d entries, want 3", entries)
	}
	if sealed := checkpointRows(t, store.admin); sealed < 2 {
		t.Errorf("the trail holds %d checkpoints, want one at least for each of its two chains", sealed)
	}
}

func tablesOf(t *testing.T, admin driver.Conn, database string) map[string]string {
	t.Helper()
	rows, err := admin.Query(grantContext(t),
		"SELECT table, name FROM system.columns WHERE database = ? AND position = 1", database)
	if err != nil {
		t.Fatalf("read the tables of %s: %v", database, err)
	}
	defer func() { _ = rows.Close() }()
	first := map[string]string{}
	for rows.Next() {
		var table, column string
		if err := rows.Scan(&table, &column); err != nil {
			t.Fatalf("read the tables of %s: %v", database, err)
		}
		first[table] = column
	}
	if len(first) == 0 {
		t.Fatalf("%s holds no table", database)
	}
	return first
}

// Every component is refused, by the store, whatever its grant does not name:
// reading another's table, inserting into one it does not write, and changing,
// emptying, merging or dropping any table at all, and removing rows from any
// but the audit trail, which its writer alone prunes past its retention.
func TestNoComponentReadsWritesOrChangesWhatItsGrantDoesNotName(t *testing.T) {
	store := principalStore(t, storeAddress(t))
	tables := tablesOf(t, store.admin, store.database)
	for _, grant := range clickhouse.Grants() {
		connection := connectedAs(t, store.as(grant.Component))
		ctx := grantContext(t)
		for _, table := range slices.Sorted(maps.Keys(tables)) {
			var attempts []string
			if !slices.Contains(grant.Deletes, table) {
				attempts = append(attempts, "ALTER TABLE "+table+" DELETE WHERE 0", "DELETE FROM "+table+" WHERE 0")
			}
			attempts = append(attempts,
				"ALTER TABLE "+table+" UPDATE "+tables[table]+" = "+tables[table]+" WHERE 0",
				"TRUNCATE TABLE "+table,
				"OPTIMIZE TABLE "+table+" FINAL DEDUPLICATE",
				"DROP TABLE "+table,
			)
			for _, statement := range attempts {
				if err := connection.Exec(ctx, statement); !refusedWith(err, storeAccessDenied) {
					t.Errorf("%s ran %q: %v", grant.Component, statement, err)
				}
			}
			if !slices.Contains(grant.Reads, table) {
				if rows, err := connection.Query(ctx, "SELECT count() FROM "+table); !refusedWith(err, storeAccessDenied) {
					if rows != nil {
						_ = rows.Close()
					}
					t.Errorf("%s read %s: %v", grant.Component, table, err)
				}
			}
			if !slices.Contains(grant.Inserts, table) {
				if batch, err := connection.PrepareBatch(ctx, "INSERT INTO "+table); !refusedWith(err, storeAccessDenied) {
					if batch != nil {
						_ = batch.Abort()
					}
					t.Errorf("%s may insert into %s: %v", grant.Component, table, err)
				}
			}
		}
		for _, statement := range []string{
			"CREATE TABLE principals_probe (a UInt8) ENGINE = Memory",
			"CREATE USER principals_probe",
			fmt.Sprintf("GRANT SELECT ON %s.* TO `%s`", store.database, grant.Component),
		} {
			if err := connection.Exec(ctx, statement); !refusedWith(err, storeAccessDenied) {
				t.Errorf("%s ran %q: %v", grant.Component, statement, err)
			}
		}
	}
}

// Whatever a component's user was given beyond its grant — a privilege, a role,
// a second credential — is gone after the next run, whoever gave it, and what
// belongs to nobody the migrator makes is left as it is.
func TestWhatAComponentHoldsBeyondItsGrantIsTakenOnTheNextRun(t *testing.T) {
	store := principalStore(t, storeAddress(t))
	suffix := randomHex(t)
	role, operator := "operator_role_"+suffix, "operator_"+suffix
	trail := "`" + store.database + "`.audit_entries"
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_ = store.admin.Exec(ctx, "DROP ROLE IF EXISTS "+role)
		_ = store.admin.Exec(ctx, "DROP USER IF EXISTS "+operator)
	})
	for _, statement := range []string{
		"CREATE ROLE " + role,
		"GRANT INSERT ON " + trail + " TO " + role,
		"GRANT " + role + " TO `query-api`",
		"GRANT ALTER UPDATE ON " + trail + " TO `audit-writer`",
		"GRANT SELECT ON " + trail + " TO `control-api` WITH GRANT OPTION",
		"GRANT SELECT(tenant_id) ON `" + store.database + "`.security_events TO `event-writer`",
		"GRANT INSERT ON `" + store.database + "`.agent_status TO `status-projector` WITH GRANT OPTION",
		"REVOKE SELECT ON `" + store.database + "`.schema_migrations FROM `assessment-projector`",
		"GRANT SELECT(version) ON `" + store.database + "`.schema_migrations TO `assessment-projector`",
		"ALTER USER `finding-writer` ADD IDENTIFIED WITH plaintext_password BY 'planted'",
		"CREATE USER " + operator + " IDENTIFIED WITH sha256_password BY 'operator password'",
		"GRANT SELECT ON `" + store.database + "`.security_events TO " + operator,
	} {
		run(t, store.admin, statement)
	}

	changes := regrant(t, store, store.passwords)
	heldAsGranted(t, store)
	for _, revoked := range []clickhouse.Component{
		clickhouse.QueryAPI, clickhouse.AuditWriter, clickhouse.ControlAPI, clickhouse.EventWriter,
		clickhouse.StatusProjector, clickhouse.AssessmentProjector,
	} {
		reported := slices.ContainsFunc(changes, func(change string) bool {
			return strings.HasPrefix(change, "revoked ") && strings.HasSuffix(change, " from "+string(revoked))
		})
		if !reported {
			t.Errorf("nothing revoked from %s was reported: %v", revoked, changes)
		}
	}
	planted := store.as(clickhouse.FindingWriter)
	planted.Password = "planted"
	if err := connectedAs(t, planted).Ping(grantContext(t)); !refusedWith(err, storeAuthenticationFailed) {
		t.Errorf("a credential planted beside finding-writer's still reaches the store: %v", err)
	}
	if held := heldBy(t, store.admin, operator); !slices.Equal(held, []string{fmt.Sprintf("SELECT %s.security_events  0 0", store.database)}) {
		t.Errorf("an operator's own user holds %v after the run", held)
	}
	if roles := rolesOf(t, store.admin, string(clickhouse.QueryAPI)); len(roles) > 0 {
		t.Errorf("query-api still acts in %v", roles)
	}
}

func TestASecondRunSetsEveryCredentialAgainAndChangesNothingElse(t *testing.T) {
	store := principalStore(t, storeAddress(t))
	changes := regrant(t, store, store.passwords)
	if len(changes) != len(clickhouse.Grants()) {
		t.Errorf("a second run made %d changes, want one credential per component: %v", len(changes), changes)
	}
	for _, change := range changes {
		if !strings.HasPrefix(change, "set the credential of ") {
			t.Errorf("a second run %s", change)
		}
	}
	heldAsGranted(t, store)
}

func TestAComponentReachesTheStoreOnlyWithThePasswordSetLast(t *testing.T) {
	store := principalStore(t, storeAddress(t))
	if err := connectedAs(t, store.as(clickhouse.QueryAPI)).Ping(grantContext(t)); err != nil {
		t.Fatalf("query-api did not reach the store with the password it was given: %v", err)
	}

	previous := store.as(clickhouse.QueryAPI)
	rotated := maps.Clone(store.passwords)
	rotated[clickhouse.QueryAPI] = config.Secret(randomHex(t))
	regrant(t, store, rotated)

	if err := connectedAs(t, previous).Ping(grantContext(t)); !refusedWith(err, storeAuthenticationFailed) {
		t.Errorf("the password set before still reaches the store: %v", err)
	}
	store.passwords = rotated
	if err := connectedAs(t, store.as(clickhouse.QueryAPI)).Ping(grantContext(t)); err != nil {
		t.Errorf("the password set last does not reach the store: %v", err)
	}
}

// The store accepts a grant on a table it does not keep, so a grant the schema
// has not caught up with would be refused at the first read rather than when
// the migrator ran; the migrator asks as each component and fails the run.
func TestGrantingWhatTheStoreDoesNotKeepFailsTheRun(t *testing.T) {
	address := storeAddress(t)
	database, _ := freshDatabase(t, address)
	_, err := storeMigrator(t, settingsFor(address, database)).ApplyGrants(grantContext(t), clickhouse.Grants(), storePasswords(t))
	if err == nil || !strings.Contains(err.Error(), "schema_migrations") {
		t.Fatalf("granting on a database without a schema: %v", err)
	}
}

func TestAnAdministratorThatCannotManageAccessIsRefusedByName(t *testing.T) {
	address := storeAddress(t)
	database, admin := freshDatabase(t, address)
	limited := "limited_" + randomHex(t)
	run(t, admin, "CREATE USER "+limited+" IDENTIFIED WITH sha256_password BY 'limited password'")
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_ = admin.Exec(ctx, "DROP USER IF EXISTS "+limited)
	})
	run(t, admin, "GRANT ALL ON `"+database+"`.* TO "+limited)
	if _, err := storeMigrator(t, settingsFor(address, database)).Apply(grantContext(t)); err != nil {
		t.Fatalf("apply the schema: %v", err)
	}

	settings := settingsFor(address, database)
	settings.User, settings.Password = limited, "limited password"
	if _, err := storeMigrator(t, settings).ApplyGrants(grantContext(t), clickhouse.Grants(), storePasswords(t)); err == nil || !strings.Contains(err.Error(), "access management") {
		t.Fatalf("an administrator that cannot make users: %v", err)
	}
}

func TestAComponentTheMigratorCannotReachAsItselfFailsTheRun(t *testing.T) {
	store := principalStore(t, storeAddress(t))
	run(t, store.admin, "ALTER USER `control-api` HOST IP '192.0.2.1'")
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_ = store.admin.Exec(ctx, "ALTER USER `control-api` HOST ANY")
	})

	_, err := storeMigrator(t, settingsFor(store.address, store.database)).ApplyGrants(grantContext(t), clickhouse.Grants(), store.passwords)
	if err == nil || !strings.Contains(err.Error(), "control-api") || !refusedWith(err, storeAuthenticationFailed) {
		t.Fatalf("a component the store refuses the migrator as: %v", err)
	}
}
