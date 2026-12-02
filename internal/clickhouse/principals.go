package clickhouse

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/dynasmon/Seagull-backend-v2/internal/platform/config"
)

const accessDenied = 497

// A privilege as system.grants records it: a database or a table left empty is
// every one, as `*` reads in a grant.
type privilege struct {
	access      string
	database    string
	table       string
	column      string
	revoke      bool
	grantOption bool
}

func (p privilege) String() string {
	target := "*.*"
	switch {
	case p.database != "" && p.table != "":
		target = p.database + "." + p.table
	case p.database != "":
		target = p.database + ".*"
	}
	access := p.access
	if p.column != "" {
		access += "(" + p.column + ")"
	}
	named := access + " on " + target
	if p.grantOption {
		named += " with grant option"
	}
	if p.revoke {
		named = "a partial revoke of " + named
	}
	return named
}

func (g Grant) privileges(database string) []privilege {
	wanted := make([]privilege, 0, len(g.Reads)+len(g.Inserts)+len(g.Deletes))
	for _, table := range g.Reads {
		wanted = append(wanted, privilege{access: "SELECT", database: database, table: table})
	}
	for _, table := range g.Inserts {
		wanted = append(wanted, privilege{access: "INSERT", database: database, table: table})
	}
	for _, table := range g.Deletes {
		wanted = append(wanted, privilege{access: "ALTER DELETE", database: database, table: table})
	}
	return wanted
}

func (g Grant) tables() []string {
	named := slices.Concat(g.Reads, g.Inserts, g.Deletes)
	slices.Sort(named)
	return slices.Compact(named)
}

func differences(held, wanted []privilege) (missing, extra []privilege) {
	for _, one := range wanted {
		if !slices.Contains(held, one) {
			missing = append(missing, one)
		}
	}
	for _, one := range held {
		if !slices.Contains(wanted, one) {
			extra = append(extra, one)
		}
	}
	return missing, extra
}

func backquoted(name string) (string, error) {
	if name == "" || strings.ContainsAny(name, "`\\\x00\n\r") {
		return "", fmt.Errorf("%q cannot be named in a statement", name)
	}
	return "`" + name + "`", nil
}

// One statement replaces whatever the user was granted directly with exactly
// its grant, so there is no moment in which it holds both or neither.
func grantStatement(database string, grant Grant) (string, error) {
	user, err := backquoted(string(grant.Component))
	if err != nil {
		return "", err
	}
	qualifier, err := backquoted(database)
	if err != nil {
		return "", err
	}
	var targets []string
	accesses := map[string][]string{}
	for _, one := range grant.privileges(database) {
		if _, listed := accesses[one.table]; !listed {
			targets = append(targets, one.table)
		}
		accesses[one.table] = append(accesses[one.table], one.access)
	}
	if len(targets) == 0 {
		return "", fmt.Errorf("%s is granted nothing", grant.Component)
	}
	clauses := make([]string, 0, len(targets))
	for _, table := range targets {
		quoted, err := backquoted(table)
		if err != nil {
			return "", err
		}
		clauses = append(clauses, strings.Join(accesses[table], ", ")+" ON "+qualifier+"."+quoted)
	}
	return "GRANT " + strings.Join(clauses, ", ") + " TO " + user + " WITH REPLACE OPTION", nil
}

// Every component gets its credential and exactly its grant: whatever else its
// user holds is taken, whoever gave it, and a user that is not a component's is
// never touched. Setting the credential replaces every way the user had to
// authenticate, so a password planted beside it goes with the old one.
func (m *Migrator) ApplyGrants(ctx context.Context, grants []Grant, passwords map[Component]config.Secret) ([]string, error) {
	if len(grants) == 0 {
		return nil, errors.New("there is no grant to apply")
	}
	for _, grant := range grants {
		if passwords[grant.Component].Empty() {
			return nil, fmt.Errorf("no password was given for %s", grant.Component)
		}
	}

	var changed []string
	for _, grant := range grants {
		converged, err := m.converge(ctx, grant, passwords[grant.Component])
		changed = append(changed, converged...)
		if err != nil {
			return changed, err
		}
	}
	for _, grant := range grants {
		if err := m.heldTo(ctx, grant, passwords[grant.Component]); err != nil {
			return changed, err
		}
	}
	return changed, nil
}

func (m *Migrator) converge(ctx context.Context, grant Grant, password config.Secret) ([]string, error) {
	user, err := backquoted(string(grant.Component))
	if err != nil {
		return nil, err
	}
	statement, err := grantStatement(m.configuration.Database, grant)
	if err != nil {
		return nil, err
	}

	for _, credential := range []string{
		"CREATE USER IF NOT EXISTS " + user + " IDENTIFIED WITH sha256_password BY ?",
		"ALTER USER " + user + " IDENTIFIED WITH sha256_password BY ?",
	} {
		if err := m.connection.Exec(ctx, credential, password.Reveal()); err != nil {
			return nil, administered(fmt.Errorf("set the credential of %s: %w", grant.Component, err))
		}
	}
	changed := []string{"set the credential of " + string(grant.Component)}

	held, err := m.held(ctx, grant.Component)
	if err != nil {
		return changed, err
	}
	missing, extra := differences(held, grant.privileges(m.configuration.Database))
	if len(missing) > 0 || len(extra) > 0 {
		if err := m.connection.Exec(ctx, statement); err != nil {
			return changed, administered(fmt.Errorf("grant %s: %w", grant.Component, err))
		}
		for _, one := range missing {
			changed = append(changed, fmt.Sprintf("granted %s to %s", one, grant.Component))
		}
		for _, one := range extra {
			changed = append(changed, fmt.Sprintf("revoked %s from %s", one, grant.Component))
		}
	}

	roles, err := m.roles(ctx, grant.Component)
	if err != nil {
		return changed, err
	}
	for _, role := range roles {
		quoted, err := backquoted(role)
		if err != nil {
			return changed, fmt.Errorf("revoke a role from %s: %w", grant.Component, err)
		}
		if err := m.connection.Exec(ctx, "REVOKE "+quoted+" FROM "+user); err != nil {
			return changed, administered(fmt.Errorf("revoke the role %s from %s: %w", role, grant.Component, err))
		}
		changed = append(changed, fmt.Sprintf("revoked the role %s from %s", role, grant.Component))
	}
	return changed, nil
}

func (m *Migrator) held(ctx context.Context, component Component) ([]privilege, error) {
	rows, err := m.connection.Query(ctx, `SELECT toString(access_type), ifNull(database, ''), ifNull(table, ''),
		ifNull(column, ''), is_partial_revoke, grant_option FROM system.grants WHERE user_name = ?`, string(component))
	if err != nil {
		return nil, administered(fmt.Errorf("read what %s holds: %w", component, err))
	}
	defer func() { _ = rows.Close() }()
	var held []privilege
	for rows.Next() {
		var (
			one            privilege
			revoke, onward uint8
		)
		if err := rows.Scan(&one.access, &one.database, &one.table, &one.column, &revoke, &onward); err != nil {
			return nil, fmt.Errorf("read what %s holds: %w", component, err)
		}
		one.revoke, one.grantOption = revoke == 1, onward == 1
		held = append(held, one)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read what %s holds: %w", component, err)
	}
	return held, nil
}

func (m *Migrator) roles(ctx context.Context, component Component) ([]string, error) {
	rows, err := m.connection.Query(ctx,
		"SELECT granted_role_name FROM system.role_grants WHERE user_name = ? ORDER BY granted_role_name", string(component))
	if err != nil {
		return nil, administered(fmt.Errorf("read the roles of %s: %w", component, err))
	}
	defer func() { _ = rows.Close() }()
	var roles []string
	for rows.Next() {
		var role string
		if err := rows.Scan(&role); err != nil {
			return nil, fmt.Errorf("read the roles of %s: %w", component, err)
		}
		roles = append(roles, role)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the roles of %s: %w", component, err)
	}
	return roles, nil
}

// A privilege reaches a user only through its grants and its roles, both made
// exact above; what is left to prove is that the credential works and that the
// tables granted exist, since the store accepts a grant on a table it does not
// keep. So the migrator asks as each component what it sees.
func (m *Migrator) heldTo(ctx context.Context, grant Grant, password config.Secret) error {
	configuration := m.configuration
	configuration.User, configuration.Password = string(grant.Component), password
	connection, err := connect(configuration)
	if err != nil {
		return err
	}
	defer func() { _ = connection.Close() }()

	seen, err := visibleTables(ctx, connection, configuration.Database)
	if err != nil {
		return fmt.Errorf("reach the store as %s: %w", grant.Component, err)
	}
	if named := grant.tables(); !slices.Equal(seen, named) {
		return fmt.Errorf("the store does not hold %s to its grant: it sees %s in %s, and its grant names %s",
			grant.Component, enumerated(seen), configuration.Database, enumerated(named))
	}
	return nil
}

func visibleTables(ctx context.Context, connection driver.Conn, database string) ([]string, error) {
	rows, err := connection.Query(ctx, "SELECT name FROM system.tables WHERE database = ? ORDER BY name", database)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var seen []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		seen = append(seen, name)
	}
	return seen, rows.Err()
}

func enumerated(names []string) string {
	if len(names) == 0 {
		return "nothing"
	}
	return strings.Join(names, ", ")
}

func administered(err error) error {
	var exception *clickhouse.Exception
	if errors.As(err, &exception) && exception.Code == accessDenied {
		return fmt.Errorf("the store's administrator may not manage access, which making every component's user needs "+
			"(access management; CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 in the reference image): %w", err)
	}
	return err
}
