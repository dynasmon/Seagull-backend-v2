package clickhouse

import (
	"slices"
	"testing"
)

// The database a deployment names is written into the statements that grant
// on it, so a name that could close its quote is refused rather than escaped.
func TestAnIdentifierIsQuotedAndOneThatCouldCloseItsQuoteIsRefused(t *testing.T) {
	if quotedName, err := backquoted("seagull"); err != nil || quotedName != "`seagull`" {
		t.Errorf("seagull was quoted as %q (%v)", quotedName, err)
	}
	if quotedName, err := backquoted("audit-writer"); err != nil || quotedName != "`audit-writer`" {
		t.Errorf("audit-writer was quoted as %q (%v)", quotedName, err)
	}
	for _, refused := range []string{"", "sea`gull", `sea\gull`, "sea\x00gull", "sea\ngull"} {
		if quotedName, err := backquoted(refused); err == nil {
			t.Errorf("%q was quoted as %q", refused, quotedName)
		}
	}
}

// A privilege the store holds counts as the one a grant names only when it is
// that privilege on that table and nothing more: held on a column, held with the
// option to grant it on, or partially revoked, it is another privilege.
func TestOnlyAPrivilegeHeldAsTheGrantNamesItSatisfiesIt(t *testing.T) {
	selected := privilege{access: "SELECT", database: "seagull", table: "agent_status"}
	inserted := privilege{access: "INSERT", database: "seagull", table: "agent_status"}
	insertedOnward := privilege{access: "INSERT", database: "seagull", table: "agent_status", grantOption: true}
	deleted := privilege{access: "ALTER DELETE", database: "seagull", table: "agent_status"}
	column := privilege{access: "SELECT", database: "seagull", table: "security_events", column: "tenant_id"}
	revoked := privilege{access: "SELECT", database: "seagull", table: "agent_findings", revoke: true}
	everywhere := privilege{access: "SELECT"}

	missing, extra := differences(
		[]privilege{selected, insertedOnward, deleted, column, revoked, everywhere},
		[]privilege{selected, inserted},
	)
	if !slices.Equal(missing, []privilege{inserted}) {
		t.Errorf("missing %v, want only %v", missing, inserted)
	}
	if want := []privilege{insertedOnward, deleted, column, revoked, everywhere}; !slices.Equal(extra, want) {
		t.Errorf("beyond the grant %v, want %v", extra, want)
	}

	if missing, extra := differences([]privilege{inserted, selected}, []privilege{selected, inserted}); len(missing) != 0 || len(extra) != 0 {
		t.Errorf("what the grant names, held in another order, differs by %v and %v", missing, extra)
	}
}

func TestAPrivilegeIsNamedAsTheStoreHoldsIt(t *testing.T) {
	for held, want := range map[privilege]string{
		{access: "SELECT", database: "seagull", table: "agent_status"}:                        "SELECT on seagull.agent_status",
		{access: "SELECT", database: "seagull", table: "security_events", column: "agent_id"}: "SELECT(agent_id) on seagull.security_events",
		{access: "INSERT", database: "seagull", table: "audit_entries", grantOption: true}:    "INSERT on seagull.audit_entries with grant option",
		{access: "ALTER DELETE", database: "seagull"}:                                         "ALTER DELETE on seagull.*",
		{access: "ALL"}: "ALL on *.*",
		{access: "SELECT", database: "seagull", table: "agent_findings", revoke: true}: "a partial revoke of SELECT on seagull.agent_findings",
	} {
		if named := held.String(); named != want {
			t.Errorf("%#v is named %q, want %q", held, named, want)
		}
	}
}
