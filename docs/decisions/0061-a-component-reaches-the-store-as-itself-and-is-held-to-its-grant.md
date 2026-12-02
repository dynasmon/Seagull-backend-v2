# 61. A component reaches the store as itself and is held to its grant: the migrator makes its user from a directory of passwords, grants it the tables its code reads and the ones it adds to and nothing else, and only the audit writer adds to the trail

> Amended by [ADR 62](0062-the-audit-trail-is-a-chain-per-tenant-made-from-a-topic-by-its-one-writer.md):
> `audit-writer` also removes rows from `audit_entries` and `audit_checkpoints`,
> through a range of a chain it sealed as pruned after the chain verified, the one
> removal any component is granted; `query-api` reads both tables.

## Context

Every process reached ClickHouse as the one user the store's image is bootstrapped
with, `seagull`, an administrator: the writers, the matcher, `query-api` and
`control-api` alike. Building the audit trail found it on 2026-11-25 (BE-039): a
process the trail audits held what alters the record of what it did. Nathan
decided then, on the session's recommendation, that `store-migrator` would make
least-privilege users from a directory of passwords, as
[ADR 60](0060-a-component-reaches-the-backbone-as-itself-and-is-held-to-its-grant.md)
does on the backbone: `audit-writer` adding to the trail alone, `query-api` and
`control-api` reading alone, the other writers left on the shared user as a
recorded residual.

Building it found two things that changed the weight of that residual. ClickHouse
makes users only for an administrator that manages access, which its image gives
nobody unless told to, so the shared user the writers kept would have had to
manage every user too. And whoever may add to `audit_entries` can append an entry
at the head of a chain — the digest is not keyed — which the audit writer extends
and seals in its next batch: a head above the newest checkpoint is not a
divergence, and given a high enough log offset the writer even passes over real
records as already chained. Every writer held that through `seagull`. Nathan
decided on 2026-12-01 that every component reaching the store gets a user of its
own.

Probing ClickHouse 26.8, the release the stack runs, settled what the store
offers. A user made by SQL holds its grants and the roles granted to it, and
nothing else: system tables, `url()`, `file()` and temporary tables are refused to
it. Any privilege on a table, a column's included, shows the table in
`system.tables`. One `GRANT ... WITH REPLACE OPTION` replaces everything granted to
the user directly, a grant option included, and leaves its roles, which are active
at login by default. A grant on a table the store does not keep is accepted.
`ALTER USER ... IDENTIFIED WITH` replaces every way the user had to authenticate, a
password added beside its own included. A user of the same name defined in
`users.xml` makes `CREATE USER` fail. The password of `CREATE USER` and `ALTER USER`
is masked in the query log and the server's.

## Decision

**The grants are a manifest in code.** `clickhouse.Grants` names, for each of the
twelve components that reach the store, the tables it reads and the tables it adds
to, as its adapters ask them of the store. A grant is `SELECT` on what it reads
and `INSERT` on what it adds to; the migrations ledger is read by every component
that verifies its schema before it serves.

| Component | Reads | Adds to |
|---|---|---|
| `event-writer` | ledger | `security_events` |
| `detection-writer` | ledger | `security_detections` |
| `inventory-projector` | ledger | `asset_inventory`, `asset_package_holders`, `asset_inventory_scans` |
| `status-projector` | ledger | `agent_status` |
| `assessment-projector` | ledger | `agent_assessments` |
| `agent-finding-writer` | ledger | `agent_findings` |
| `advisory-writer` | ledger | `vulnerability_advisories`, `vulnerability_affected`, `vulnerability_feed_syncs` |
| `finding-writer` | ledger | `vulnerability_findings`, `vulnerability_assessments` |
| `vulnerability-matcher` | ledger, `asset_inventory`, `asset_inventory_scans`, `asset_package_holders`, `vulnerability_affected`, `vulnerability_advisories`, `vulnerability_feed_syncs`, `vulnerability_findings` | |
| `audit-writer` | ledger, `audit_entries`, `audit_checkpoints` | `audit_entries`, `audit_checkpoints` |
| `query-api` | ledger, `security_events`, `security_detections`, `asset_inventory`, `asset_inventory_scans`, `vulnerability_findings`, `vulnerability_assessments`, `vulnerability_advisories`, `vulnerability_affected` | |
| `control-api` | `security_events`, `agent_status`, `agent_assessments`, `agent_findings` | |

No component alters, updates, deletes, truncates, optimizes, drops or creates
anything, and none manages access: the schema, its rebuilds and the users are the
migrator's. Tests hold the manifest to the schema — every table the migrations keep
is added to by exactly one component, and no grant names a table the schema does
not keep, since the store would accept it — to the card — `audit-writer` alone adds
to the trail, and `query-api`, `control-api` and the matcher add to nothing — and to
the tree: every executable the Makefile builds that reaches the store is granted
under its own name, but `store-migrator`, which administers it and holds no grant.

**A component reaches the store as its name.** `clickhouse.LoadConfig` takes the
user a process reaches the store as when its deployment names none: a component's
service name, and for `store-migrator` the store's administrator, `seagull` in the
reference. `SEAGULL_*_STORE_USER` still names another, and a component reads its
password from `SEAGULL_*_STORE_PASSWORD_FILE`, as any secret may be read.

**`store-migrator` makes every component's user.** Once the schema is current it
reads `SEAGULL_STORE_PRINCIPALS_DIR`, which is required: a directory holding one
file named after each component with that component's password — the shape of a
Kubernetes Secret mounted as a volume — read through a root no name or link may
leave, and only for the components granted. `backbone-migrator` reads its own
directory through the same reader, `config.ReadSecrets`. For each component the
migrator makes the user when it is missing and sets its credential again
(`sha256_password`, which replaces every other way the user had to authenticate);
reads what the user holds directly from `system.grants` and, when that is not its
grant exactly, replaces it with its grant in one statement, so there is no moment
in which the user holds both or neither; and revokes every role granted to it. It
reports each change and never touches a user that is not a component's. Its
administrator must manage access — `CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1` in the
reference image — and one that may not is told so by name.

**The migrator refuses to finish while a component is not held to its grant.** It
then asks as each component, which must reach the store with the password it was
given and see in the database exactly the tables its grant names. A privilege
reaches a user the store made only through its own grants and its roles, both of
which the run has just made exact; what the migrator cannot see from there is
whether the credential works and whether the tables it granted exist. The store
accepts a grant on a table it does not keep, so a grant the schema has not caught
up with fails the run instead of a component's first read, and a component the
store refuses the migrator as fails the run by name.

**The reference deployment hands each component its own password and nothing
else.** `make up` makes `.local/store-principals/`, one password per component,
kept once made. Compose mounts the directory into `store-migrator` alone and each
component's file into that component alone, gives no component the administrator's
password, and points every component at the database the migrator migrates and
grants. A test holds the Compose file to it.

**It is proven against the store the stack runs.** The integration suite migrates a
database of its own, grants every component on it and works as each through the
adapters its executable builds: the eight writers verify their schema and add a
record each, the matcher, the read plane and the control plane read what they
added, and the audit writer chains and seals a trail through the writer
`cmd/audit-writer` runs. Every component is refused reading a table its grant does
not name, adding to one it does not write and deleting, updating, truncating,
optimizing or dropping any table, the trail's included. A privilege beyond a
grant, one held on a column instead of the table or with the option to grant it on,
a role and a second credential are gone after the next run, while an operator's own
user keeps its grant; a second run only sets the credentials again;
a password set again is the only one that reaches the store; a run before the
schema, a run whose administrator may not manage access and a run that cannot reach
the store as a component each fail by name.

## What this deliberately does not do

**It does not take the trail away from the store's administrator.** The
administrator, and whoever holds its password, can still change anything, the
trail included. It is the migrator's alone, a command that runs to completion and
serves nothing. A record removed or altered still breaks the chain's verification;
a record the administrator adds is the one residual a signed checkpoint cannot tell
from the writer's.

**It does not limit what a reader reads within a table.** A grant is a table's,
never a column's or a row's; the scope of a read stays the read plane's
([ADR 13](0013-a-query-is-a-scope-a-window-and-a-question.md)).

**It does not remove a user the manifest stops naming**, nor a user's host
restriction. The first is ADR 60's reason: the migrator cannot tell a user the
platform made from one an operator made. A restriction an operator adds must admit
the migrator, which verifies by logging in as each component.

**It does not rotate credentials on its own.** A changed password file is set on
the migrator's next run, and a process picks it up when it restarts; until then it
keeps the connections it has and is refused new ones.

**It does not secure the connection.** Each process verifies TLS to the store by
default, as before; development Compose turns it off.

## Consequences

- A deployment gives `store-migrator` the principals directory and an
  administrator that manages access, and each component its own password file;
  each run sets every credential again, because a password cannot be read back to
  compare, and reports it.
- A grant narrowed by a release takes effect when its migrator runs, so a process
  of the release before, still running, may be refused what it read until it is
  replaced.
- A component pointed at another database than the migrator's is refused: the
  grants are made on the migrator's database.
- A stack made before this needs `make up` again: its store is recreated managing
  access and its migrator makes the users. A component started without its password
  file is refused by the store.
- [ADR 49](0049-a-finding-is-decided-by-one-reader-from-the-stores-their-owners-filled.md)
  is amended: the matcher's credential reads alone in development as in a
  deployment, made by the migrator rather than reused from the stores' user.
