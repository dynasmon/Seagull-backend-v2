package clickhouse

import (
	"slices"
	"strings"
	"testing"
)

// The tables the migrations leave a deployment with: every table a migration
// creates, but the one a rebuild stages and exchanges, which only the migrator
// touches.
func keptTables(t *testing.T) []string {
	t.Helper()
	staged := map[string]bool{}
	for _, rebuilt := range rebuilds {
		staged[rebuilt.staging] = true
	}
	var kept []string
	for _, applied := range migrations {
		for _, statement := range applied.statements {
			head, _, _ := strings.Cut(statement, "(")
			fields := strings.Fields(head)
			if len(fields) < 3 || !strings.EqualFold(fields[0], "CREATE") || !strings.EqualFold(fields[1], "TABLE") {
				continue
			}
			name := identifier(fields[len(fields)-1])
			if !staged[name] && !slices.Contains(kept, name) {
				kept = append(kept, name)
			}
		}
	}
	if len(kept) == 0 {
		t.Fatal("the schema creates no table")
	}
	return kept
}

func inserters(table string) []Component {
	var found []Component
	for _, grant := range Grants() {
		if slices.Contains(grant.Inserts, table) {
			found = append(found, grant.Component)
		}
	}
	return found
}

// A table nobody is granted to insert into is one its writer is refused in a
// deployment, and a table two components insert into has no owner.
func TestEveryTableTheSchemaKeepsIsWrittenByOneComponent(t *testing.T) {
	for _, kept := range keptTables(t) {
		if writers := inserters(kept); len(writers) != 1 {
			t.Errorf("%s is written by %v", kept, writers)
		}
	}
	if writers := inserters(ledger); len(writers) != 0 {
		t.Errorf("%s records what the migrator applied and is written by %v", ledger, writers)
	}
}

// The store accepts a grant on a table that does not exist, so a name that drifts
// from the schema is granted without a word and refused at the first read.
func TestEveryTableAGrantNamesIsOneTheSchemaKeeps(t *testing.T) {
	kept := append(keptTables(t), ledger)
	granted := map[Component]bool{}
	for _, grant := range Grants() {
		if granted[grant.Component] {
			t.Errorf("%s is granted twice, and a second grant replaces the first", grant.Component)
		}
		granted[grant.Component] = true
		if len(grant.Reads) == 0 && len(grant.Inserts) == 0 {
			t.Errorf("%s is granted nothing", grant.Component)
		}
		for _, named := range append(slices.Clone(grant.Reads), grant.Inserts...) {
			if !slices.Contains(kept, named) {
				t.Errorf("%s is granted %s, which the schema does not keep", grant.Component, named)
			}
		}
	}
}

func TestOnlyTheAuditWriterWritesTheAuditTrail(t *testing.T) {
	for _, trail := range []string{"audit_entries", "audit_checkpoints"} {
		if writers := inserters(trail); !slices.Equal(writers, []Component{AuditWriter}) {
			t.Errorf("%s is written by %v", trail, writers)
		}
	}
}

func TestOnlyTheAuditWriterRemovesAndOnlyFromTheTrail(t *testing.T) {
	for _, grant := range Grants() {
		switch {
		case grant.Component == AuditWriter:
			if !slices.Equal(grant.Deletes, []string{"audit_entries", "audit_checkpoints"}) {
				t.Errorf("the audit writer removes from %v, want the trail it prunes", grant.Deletes)
			}
		case len(grant.Deletes) > 0:
			t.Errorf("%s removes from %v", grant.Component, grant.Deletes)
		}
	}
}

func TestTheReadPlaneTheControlPlaneAndTheMatcherWriteNothing(t *testing.T) {
	for _, grant := range Grants() {
		switch grant.Component {
		case QueryAPI, ControlAPI, VulnerabilityMatcher:
			if len(grant.Inserts) > 0 || len(grant.Deletes) > 0 || len(grant.Reads) == 0 {
				t.Errorf("%s inserts into %v and reads %v", grant.Component, grant.Inserts, grant.Reads)
			}
		}
	}
}
