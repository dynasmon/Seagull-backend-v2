# 62. The audit trail is a chain per tenant made from a topic by its one writer: every decision is recorded where it is decided, the chains are sealed with a key no audited process holds, verified from their newest seal, and pruned only through a seal that verified

> Amends [ADR 13](0013-a-query-is-a-scope-a-window-and-a-question.md): the read
> plane still writes no store, and it publishes the record of every question it
> answers before the answer leaves. Amends
> [ADR 61](0061-a-component-reaches-the-store-as-itself-and-is-held-to-its-grant.md):
> `audit-writer` also removes rows from its two tables, and `query-api` reads
> them.

## Context

Accountability was kept per entity: an alert, an incident, an agent and a
certificate each carried a trail of its own, and the rest was logs. Nothing
recorded in one place a session opened or refused, a permission denied, the
access policy a process ran under, a ruleset published or activated, or a
question asked of the read plane, and nothing could prove that what a trail held
was what was written. A log line is not a record: it has no schema, no owner, no
lifecycle, and whoever runs the process can remove it.

v1 kept `admin_audit_events` in its relational store, numbered, with before and
after and an outcome, and chained with HMAC-SHA256, a range being pruned sealed
into a checkpoint. The shape was right and the place was not: the process the
trail audits wrote the table that audits it, held the HMAC key that proves it,
and could have rewritten both.

Fourteen cards name the audit trail as a dependency, so its shape was decided
ahead of its stage (Nathan, 2026-11-10, BE-039): a mutation records itself through
an outbox in its own transaction, a process with no relational store publishes
the record itself and answers once the backbone holds it, one process of its own
chains the topic into the analytical store, the trail is read through the read
plane with `audit:read`, and no audited component holds a credential that writes
it. What the chain is made of, how it is sealed, kept and verified was decided as
it was built, between 2026-11-25 and 2026-12-02, each on the session's
recommendation.

## Decision

**An audit event is a contract.** `seagull.audit.v1.Event` names the actor (an
operator, an agent or the platform, its subject and its session), one action of a
closed set of nineteen, the target (a `control.v1.Resource` and its identifier),
the outcome (succeeded, failed or denied) with the code the caller was answered,
the reason the actor gave (at most 1 KiB, cut on a character), where it came from
(the component, the request and the address), and for a change the identifiers of
the documents before and after it — never their content, a secret or a value.
For a question it names the dataset and the window asked, never the answer. An
event is at most 4 KiB, its identifier is random or, where the event is derived
from a log, derived from the record it describes, and `audit.Validate` refuses
one outside its contract wherever one is made or read.

**Every decision is recorded where it is decided, and the record cannot be lost
once the decision stands.**

| Decided | Recorded | When the record cannot be written |
|---|---|---|
| a change kept in the control store: an agent registered, bound, moved or renewed, an alert or an incident moved, a disposition recorded or withdrawn, an agent policy, an update root, catalog or package published, a release assigned, a rollout started, changed or moved by the platform | `control-api`, to `audit_outbox` in the PostgreSQL transaction of the change | the change does not happen |
| a ruleset published or activated | derived from `security.rulesets`, once each, by the process that reads it (`audit_derived`) | at the next pass; nothing the log holds is missed |
| a session opened | before its token is handed out | the session is not opened |
| a session ended | after it ended | the session stays ended |
| a session refused, a permission denied | `control-api` and `query-api`, after the rate limiter admitted the request | the refusal stands |
| the access policy a process is pinned to, by its digest | `control-api` at start | the process does not start |
| a question of the read plane, reading the trail included | `query-api`, on each chain it read, before the answer leaves | the question is not answered |

An announcer carries `audit_outbox` to `security.audit` oldest first, and removes
exactly the rows the backbone acknowledged. A ruleset lives on its own log, so
that log is the outbox of its records: a publication the producer reported failed
and the broker kept, and a neighbouring replica's, are recorded too. A refusal
names a tenant only when the caller holds it, so a caller cannot make a tenant's
chain by naming one. What a rate limiter or a capacity bound refuses, and what is
refused before a certificate is read, is counted and not recorded: recording it
would make the flood those bounds exist for a flood of records.

**One chain per tenant, and one for what belongs to no tenant, made from the
topic by its one writer.** `security.audit` is keyed by the chain, so a chain's
records are read from one partition in one order. `audit-writer`, the topic's
only consumer, appends each to its chain: a sequence from 1 without a gap, the
digest of the entry before it, and a SHA-256 digest over the event exactly as it
was published, its chain, its sequence and that previous digest, as
`seagull.audit.v1.Entry` writes it down, so verifying one needs nothing but the
bytes stored and any language can. An entry depends on nothing but the entry
before it and the record, and the writer keeps nothing between batches: it asks
the store which events each chain holds and where it stands, then appends the
rest, so a redelivery, a record published twice, a writer that lost its
partition and a reading of the topic again from its start make the same rows. A
record that does not decode, breaks the contract or arrives off its chain's key or
partition is quarantined.

**The store keeps every row it was given.** `audit_entries` and
`audit_checkpoints` are plain `MergeTree` tables, ordered by chain and sequence,
with no partition and no TTL: two rows at one sequence are evidence, and a merge
choosing between them would let a credential that may only insert replace an
entry. Only `audit-writer` inserts into them (ADR 61); no audited process holds a
credential that writes them.

**Every batch ends with the chains it moved sealed, by a key no audited process
holds.** A digest chain has no key, so whoever writes the store could otherwise
cut a chain's tail, or rewrite it, without a trace. After a batch's entries are
stored and before its position is committed, the writer signs where each chain it
moved stands, as `seagull.audit.v1.Checkpoint` writes it down: the newest sequence
and its digest, how far the chain was pruned, the digest of the checkpoint before,
the key's identifier and the instant it signed, with Ed25519. The key is the
installation's, generated once, read by `cmd/audit-writer` alone and mounted into
no other process; only `internal/auditstore` seals, and only `query-api` is handed
the public half. A chain the store holds behind its newest checkpoint, or apart
from it, is never extended: the writer stops with every partition it reads, so no
event is skipped and the seal still proves what was there, until the entries are
put back or made again by reading the topic from before them. Two writers that
raced over one batch leave two true checkpoints, and a chain goes on from its
newest: the highest sequence, then the highest point it was pruned through, then
the earliest signed, then the smaller signature.

**A chain is verified from its newest checkpoint.** The verification follows
`previous` back from the newest checkpoint to the one the chain was pruned
through, or to its first, then reads the entries forward from there, each linked
to the one before and every checkpoint on the path signed by the key and sealing
the entry the store holds. It reads a page at a time, so a chain of four hundred
days is never held whole, and stops at the first break, naming its sequence and
its cause: a sequence missing, an entry altered or relinked, two different entries
at one sequence (whichever is read first), the pruned anchor missing, a checkpoint
signed by another key, with a bad signature, out of order, or sealing another
entry. `audit-writer` verifies every chain on an interval, a day by default, with
the public half of its key, and reports a broken chain by metric and by log,
naming the chain, the sequence and the cause. A reviewer verifies one through
`query-api`, which holds the public half alone and so could not sign over what it
found; its cursor carries where the verification stands, signed with the chain it
was asked for.

**A chain is pruned only through a checkpoint that verified.** An entry is kept
for `SEAGULL_AUDIT_WRITER_RETENTION`, 400 days by default and never under 30,
counted from when the checkpoint that sealed it was signed. Only a chain that has
just verified is pruned, in two passes: the first seals, at the chain's newest
checkpoint, that the chain is pruned through the newest checkpoint on its path
signed before the retention; the next, an hour later at least, removes the entries
up to it and the checkpoints before it. The checkpoint the rest of the chain is
verified from stays, and so does a chain's newest entry, which the next one is
chained from. Pruning a chain that did not verify would seal what was altered away.
Removing is `ALTER DELETE` on the two audit tables, granted to `audit-writer`
alone; whatever else removes a row reads as a broken chain. Every decision is
taken from the store, so two writers keeping the trail at once seal the same range
and remove the same rows.

**The trail is read through the read plane, within scope.** `query-api` lists a
window of entries newest first, by chain, action, actor or target, lists one
chain's checkpoints, and verifies one chain, to a caller the policy grants
`audit:read`: the chains of the tenants it holds, and the platform's chain only
when its binding is of the platform. The reference policy gives it to the
administrator and the tenant administrator. An export pages through a listing
with its cursor. Reading the trail is a question like any other, recorded on each
chain it read.

## What this deliberately does not do

**It does not take the trail away from the store's administrator.** Whoever holds
ClickHouse's administrator can remove or alter any row, and a verification finds
it; a record that administrator appends at a chain's head before the writer's next
batch is the one change a seal cannot tell from the writer's (ADR 61).

**It does not prove the tail past the newest checkpoint until the next seal.**
Entries written in the batch the writer is still sealing are covered by the
checkpoint that batch ends with; between the two, a verification proves the chain
through its newest checkpoint and no further.

**It does not rotate the key.** A checkpoint signed by another key than the one a
verifier holds reads as a break (`BREAK_CHECKPOINT_KEY`). Changing the key today
breaks the verification of every chain sealed before the change, until a key set
with a validity per key is decided.

**It does not push the trail to another system.** Export is paging the read plane;
delivering it to an external SIEM is BE-082's.

**It does not audit telemetry reads record by record, nor the agent listener's
refusals.** A question is recorded with its dataset and window, never its answer;
the gateway's refusals arrive with every pull and are judged by the fleet's
findings.

**It does not index the trail by when events occurred.** A listing is bounded by
its window, its page and the rows a question may read; a trail that outgrows that
is a reason for a skip index, not for a wider budget.

**It does not hold on a replicated store.** The writer reads its own writes; a
replicated ClickHouse (BE-087) needs quorum inserts and sequentially consistent
reads of these tables.

## Consequences

- An installation generates the signing key once, keeps it with `audit-writer`
  alone and gives `query-api` its public half; `make up` does both in development.
  A key lost is replaced only at the price of a rotation: verified with the new
  key, every chain breaks at the last checkpoint the old one signed.
- A chain whose store lost or replaced entries stops `audit-writer` and every
  partition it reads until the chain is made whole; `security.audit` keeps 30 days
  by default, the reach of reading it again.
- The read plane answers no question it could not record, and the control plane
  makes no change it could not record: an outage of the backbone now refuses the
  read plane's questions, and an outage of PostgreSQL refuses changes as before.
- An audit reader of a tenant sees all of that tenant's chain, since a chain is
  verified whole; a question within several tenants is one event on each tenant's
  chain, and names no other tenant.
- ADR 13 is amended: the read plane writes no store, publishes the record of each
  question before it answers, and reads the audit tables. ADR 61 is amended:
  `audit-writer` removes rows from the two audit tables, the one removal any
  component holds, and `query-api` reads them.
