# 64. Every process owes the signals and the log lines its contract declares: the contract is checked against the source both ways, a label is bounded by what the platform names, an objective is held over 28 days and alerted on by how fast it spends its budget, and a record carries no trace

## Context

[ADR 4](0004-one-process-skeleton.md) gave every process one metric registry, a
readiness registry and an operational listener serving `/healthz`, `/readyz` and
`/metrics`. It did not say what a process owes there. By the time the platform
ran seventeen services and three jobs, 212 instruments were declared in 33
constructors, consistently named and with no agent or event among their labels,
and 154 events were logged under snake case names. Nothing held either: a signal
could be renamed, given a label or dropped, and an event renamed, without
anything failing, and nothing in the repository said which process exported
what, which checks it reported ready on or what its log lines were called.

What an operator reads them for was missing as well. No objective said how late
the platform may be, so no alert said it was: two rule files watched the agent
roster and the detection state, and nothing else. A reader's lag was counted in
records, not in time; no count of quarantined records was shared by the readers
that quarantine; the time from an event to its detection, and from a detection
to its alert, was not measured up to the moment the result was durable; and
nothing drew any of it. Nathan decided on 2026-11-10 that the platform would not
trace, and asked for the reason to be recorded with the signal contract
(BE-040); it was recorded nowhere in the repository.

v1 kept over a hundred metric specifications in one registry every part of it
imported, wrote JSON log lines carrying a request identifier and a trace
identifier, and served an API that asked Prometheus. Its registry had no owner
per process (ADR 4), and its trace identifier was read from the caller's
`X-Trace-Id` header, so a caller chose what appeared in its logs.

## Decision

**`docs/observability.md` is the contract: what each process exports, the
checks it reports ready on, the lines it writes, and the objectives the platform
holds itself to. `tests/architecture` reads the same from the source and refuses
the two when they differ either way.**

### A process owes what its section declares

The contract names three shared sets — every service, every backbone client,
every backbone reader — and, for each service, the sets it carries, its own
signals with their type, labels and meaning, its readiness checks and how its
failures show. The test derives, per executable, the instruments declared by the
functions it calls, transitively, and the checks it registers, and compares them
with that section by name, type and labels. A signal, a label or a check is
added, renamed or removed in the contract in the change that does it in the
code.

The test reads an instrument only where it is plain, so an instrument is
declared once per process, with literal options, by a function the executable
calls, and registered where it is declared: never by a method, never as package
state. That is ADR 4's rule, one registry and instruments made once, made
something a build can check.

### A label is bounded by what the platform names

A label multiplies every series of its metric by the values it takes, so each
label the contract allows names what bounds it: the outcomes its package names,
the topics the topology declares, the event classes the contract declares (one
this build does not know counted as `unknown`), the routes a process registers.
A label naming an identifier the platform holds more of as it grows — an agent,
an event, a tenant, an address, a session, a user and the like — is refused by
the test whatever the contract says. What happened to one record, one agent or
one tenant is in the record and in the log line.

A labelled series an objective divides is exported at zero, for every value its
process knows, from the moment its instrument is made. `rate()` cannot see the
increase that brings a series into being, so a term born at its first increment
would leave a ratio short of what it counted, while the term beside it, counted
from zero, would not be.

### An objective is held over 28 days and alerted on by how fast it spends its budget

Seven objectives, defaults an estate edits:

| Objective | Held to |
| --- | --- |
| Ingest acknowledgement | 99.9% of the batches a gateway tries to make durable are acknowledged within 1 s |
| Event to detection | 99% of events are decided, and the decision durable on the backbone, within 30 s of the gateway publishing them |
| Detection to alert | 99% of detections are taken by the alert writer, what they raised durable, within 30 s of the engine publishing them |
| Quarantine | 99.9% of the records a reader reads are processed, not quarantined |
| Reader lag | no record held uncommitted for longer than 5 min (`warning`) or 30 min (`critical`) |
| Roster | no gateway goes longer than its bound without confirming its roster |
| Feed freshness | the platform's copy of every feed is younger than 6 h (`warning`) and 24 h (`critical`) |

An objective that is a share alerts on how fast it spends its budget, the part
of what it measures allowed to miss: `critical` once the last hour and the last
five minutes both spend it more than 14.4 times as fast as 28 days allow, and
`warning` once the last six hours and the last thirty minutes both spend it more
than six times as fast. The long window keeps a burst from paging; the short one
ends the alert soon after what caused it ends. An objective that is a bound
alerts once its gauge has stayed past it for a quarter of an hour, the roster's
for a minute. Beside the objectives, a process that answers no scrape for five
minutes, starts three times in a quarter of an hour, or is refused by the
backbone for five minutes alerts on its own.

The two latencies run from an instant every record already carries — its
timestamp on the backbone, set by the clock of the process that published it —
to the moment a reader commits what it did with it, which a reader does only
once that is durable. The engine's delay on the raw events is the event-to-detection
objective; the alert writer's on the detections is the detection-to-alert one.

A threshold is one of the bucket bounds of the histogram it reads, since a
histogram knows nothing between two bounds; the gateway's publish duration
gained a bound at 1 s for its objective. A reader's lag is held in seconds, the
age of the oldest record it fetched and has not committed. How many records it
is behind says how late it is only at a known rate, which differs by topic and
by hour, so that count is exported and drawn, and held to nothing.

The rules live in `deploy/prometheus`, and every alert fires in a test that
`make test-alerts` runs. `tests/architecture` refuses a rule that reads a signal
the contract does not declare, a label the signal does not carry, a service or a
topic that does not exist, or a bound the histogram does not have, and an alert
that no test sees fire or that the contract does not name.

### What reads them is versioned beside them

`deploy/prometheus/prometheus.yml` scrapes every service under a `job` named
after it, at its operational listener, and loads every rule file. Grafana is
provisioned from `deploy/grafana`: an `Objectives` dashboard written by hand,
and one dashboard per service drawn from its section of the contract by
`make record-dashboards`, which the test compares with what the contract draws.
In development both run under the `observability` profile, which `make up`
leaves out, on images pinned by digest. Prometheus shares one network with the
services, `operations`, which no store and no broker joins, and keeps 30 days so
an objective can be read over its 28.

### A log line is an event with named fields

Every process writes its lines to standard output, one JSON object a line unless
a deployment asks for text, through a logger the platform configures, which
gives each line its `service` and `version`. A line's message is its event, a
lower snake case name written where the line is; its fields are named the same
wherever they appear; and its level says what it asks of whoever reads it. The
contract lists, for every set, service and job, the events its process writes,
the levels it writes each at and the fields each carries of its own, and the
fields a logger carries: `request_id` and `route` on the lines of a request,
`agent_id` on the gateway's about a batch, `caller` on the read plane's. The
test reads the same from the functions every executable calls and the methods of
every type they name, and refuses the two when they differ, a line written
through the `log/slog` package's own functions rather than a process's logger,
and an event or a field it cannot read a name for.

The request identifier is minted by the platform for every request, never taken
from it, and it is the identifier the audit record of what the request changed
or asked carries as its origin
([ADR 62](0062-the-audit-trail-is-a-chain-per-tenant-made-from-a-topic-by-its-one-writer.md)).

### No trace

No process starts or carries a trace. The pipeline is asynchronous, and an
objective measures from an instant the record already carries, its publication,
to the moment its reader made durable what it did with it, read as a histogram;
a record also carries when it happened and when it was received or decided. A
trace context in every record's headers would be paid by every record to answer
what those instants answer, and a request is followed from its log lines to the
audit trail by its identifier. The question is reopened when one person's
request crosses `control-api` and `query-api` (BE-079).

## What this deliberately does not do

**Decide what an estate runs to watch itself.** The profile is for development
and for reading the contract. What the reference deployment runs is decided
with it (BE-086). No Alertmanager runs in the profile: an alert is recorded and
drawn, and reaches nobody.

**Keep log lines.** A process writes them to standard output; collecting and
keeping them is the deployment's.

**Measure per agent or per tenant.** An objective is the platform's, by service
and, for a reader, by topic. A tenant late while the platform is on time shows
in its records and in the log lines, not in a series.

**Hold a reader's lag in records to anything.** It is drawn beside the lag in
seconds, which the objective reads.

## Consequences

- **A change to what a process exports, reports or logs is a change to the
  contract.** The architecture test fails until the contract names a new signal,
  label, check, event, level or field, and until it stops naming one the code no
  longer has.
- **Instrumentation is written so a build can read it**: literal options, a
  function the executable calls, a line through a process's logger, an event and
  a field named by a literal. A computed name is refused, not trusted.
- **The rules assume the names a deployment gives**: each service scraped under
  a `job` named after it, each topic under its default name. An estate that
  renames one edits the rules with it.
- **A threshold moves with a bucket.** Holding an objective at a bound a
  histogram does not have is a code change beside the rule change.
- **A service's dashboard is the contract drawn.** One edited by hand is
  refused, and `make record-dashboards` draws it again.
- **A request is followed by its identifier, a record by its instants.** What
  crosses processes synchronously, once BE-079 makes a person's request do so,
  reopens the trace.
