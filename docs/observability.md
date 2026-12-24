# Operational signals

Every long-running process answers three questions on its operational listener
(`SEAGULL_OPS_ADDRESS`, loopback unless a deployment says otherwise, see
[the configuration](configuration.md#shared-by-every-process)): `/healthz`, which
answers while the process runs and probes nothing; `/readyz`, which answers `ok`
only while every check named below passes, and `draining` once the process is
stopping; and `/metrics`, the signals named below, in the Prometheus exposition
format.

This document is the contract for the last two, and for the
[log lines](#log-lines) every process writes. `tests/architecture` reads from
the source what every executable exports, which readiness checks it reports and
which events it logs, and refuses this document when the two differ either way.
A signal or an event is added, renamed or given another label or field here in
the change that does it in the code. Why it is held this way is
[ADR 64](decisions/0064-every-process-owes-the-signals-and-the-log-lines-its-contract-declares.md).

## Conventions

- A name is `seagull_`, the subsystem of the package that owns the instrument,
  and what it measures. A counter ends in `_total`, and nothing else does; a
  duration ends in `_seconds`; an instant ends in `_timestamp_seconds`, since the
  epoch.
- An instrument is declared once per process, with literal options, by a function
  the executable calls ([ADR 4](decisions/0004-one-process-skeleton.md)): never by
  a method, never as package state.
- What happened to one record, one agent or one tenant is in the record and in
  the log line, never in a label.
- A labelled series an objective divides is exported at zero, for every value
  its process knows, from the moment its instrument is made: the outcomes its
  package names, the topics its reader reads. `rate()` cannot see the increase
  that brings a series into being, so a term born at its first increment would
  leave the ratio short of what it counted, while the term beside it, counted
  from zero, would not be.
- A readiness check names a dependency without which the process cannot do its
  work. `/readyz` answers the verdict alone, since it is reachable from the
  operational network; the names are here.

## Labels

A label multiplies every series of its metric by the values it takes, so each
one names what bounds it. A label naming an agent, an event, a tenant, an
address or any other identifier the platform holds more of as it grows is
refused whatever this table says: that belongs in the record and in the log line.

| Label | Bounded by |
| --- | --- |
| `action` | the actions a policy grants ([ADR 14](decisions/0014-a-token-says-who-and-the-policy-says-what.md)) and the actions the audit contract declares |
| `cause` | what ends a session, as the control plane names it |
| `class` | the event classes the contract declares; a class this build does not know is counted as `unknown` |
| `condition` | the conditions the status contract declares; a report naming another is refused before it is counted |
| `dataset` | the datasets the query plane answers from |
| `feed` | the feeds a deployment follows, at most the five `SEAGULL_ADVISORY_FEEDS` accepts |
| `go_version` | the toolchain the binary was built with: one series per process |
| `kind` | the kinds the counting package names: of an inventory item, a finding about an agent, an update document, a trigger |
| `liveness` | the liveness classes the status contract declares |
| `log` | the five logs the fleet judge reads |
| `method` | the method each route is registered for, and `HEAD` beside `GET`: a request with any other is answered by the router before it is counted |
| `modified` | whether the binary was built from a modified tree |
| `movement` | whether a partition was assigned to the reader, revoked from it, or lost with the reader's group session |
| `outcome` | the outcomes the counting package names, a handful for each metric |
| `owner` | the owners of the stores the matcher waits for |
| `part` | the key parts the estate's alerting file names, each one the contract declares ([ADR 35](decisions/0035-an-alert-key-names-a-field-the-contract-declares.md)) |
| `partition` | the partitions of the topic, as the topology declares them |
| `policy` | the policy in force: one series, cleared when another is pinned |
| `reason` | the refusals the counting package names; for `seagull_alertstore_suppressed_total`, the reason each of the estate's suppressions writes down |
| `resource` | the resources a policy grants |
| `revision` | the commit the binary was built from: one series per process |
| `route` | the routes a process registers, or the analysis routes its build has |
| `rule` | the rules the estate's suppressions name |
| `ruleset` | the ruleset in force: one series, cleared when another is pinned |
| `scope` | what an assessment of an asset covered |
| `service` | the process: one series |
| `severity` | the severities the detection contract declares |
| `standing` | where a certificate other than the one in force stood when it was presented: `tolerated`, `unheard` (newer than the roster) or `replaced` |
| `state` | the states the counting package names: of a rule, a finding, a decision |
| `status_class` | `2xx`, `3xx`, `4xx` and `5xx` |
| `step` | the gates of a rollout: a wave opened, or the rollout paused |
| `table` | the tables the advisory writer writes |
| `topic` | the topics the backbone topology declares |
| `version` | the release the binary was built as: one series per process |

## Log lines

Every process, a job as well, writes its log lines to standard output, one JSON
object a line unless `SEAGULL_LOG_FORMAT` asks for `text`, and leaves out those
below the level `SEAGULL_LOG_LEVEL` sets, `info` by default
([the configuration](configuration.md#shared-by-every-process)). A process that
cannot start, or stops on an error, writes that error alone to standard error,
as `<process>: <error>`, and exits non-zero.

A line's message is its event: a lower snake case name, written as it is where
the line is, that says what happened. Its fields say what it happened to, and a
field is named the same wherever it appears. Every set, service and job below
ends with the events its process writes, the levels it writes each at and the
fields each carries of its own. `tests/architecture` reads the same from the
source, from the functions every executable calls and the methods of every type
they name, and refuses this document when the two differ either way, and an
event or a field it cannot read a name for.

A line also carries the fields of the logger it is written through:

| Field | Carried by | Says |
| --- | --- | --- |
| `time` | every line | When it was written, by the clock of the process. |
| `level` | every line | `DEBUG`, `INFO`, `WARN` or `ERROR`. |
| `msg` | every line | The event. |
| `source` | every line, while the level is `debug` | The file and line that wrote it. |
| `service` | every line | The process, as its section here is named. |
| `version` | every line | The release the binary was built as. |
| `request_id` | the lines of a request: served, rejected or failed, a handler's panic, the gateway's lines about the batch it carries, and the read plane's about a question it refused, could not answer or could not record | An identifier minted for the request, which the audit record of what the request changed or asked carries as its origin. |
| `route` | the lines of a request | The route the request came in on. |
| `agent_id` | the gateway's lines about a batch | The agent that sent it, as its certificate names it. |
| `caller` | the read plane's lines about a question it refused, could not answer or could not record | Who asked, as their certificate names them. |

A level says what a line asks of whoever reads it:

- `debug`: what a process does at every request, written only while a
  deployment asks for it.
- `info`: what a process did, became or was told, which asks nothing.
- `warn`: what a process refused, or found not as it should be, and went on
  from: a record stepped over or quarantined, a check failing, a dependency it
  asks again.
- `error`: work a process could not do and does again, or answered with a
  failure, and evidence that what the platform keeps was altered.

## Shared signals

### Every service

The skeleton every long-running process is built on
([ADR 4](decisions/0004-one-process-skeleton.md)). A process that is down is
`up == 0` to the scraper, and `SeagullProcessDown` fires once it has been for
five minutes; one that restarts in a loop shows a `process_start_time_seconds`
that keeps moving, and `SeagullProcessRestarting` fires once it has moved three
times in a quarter of an hour. A readiness check that does not answer within
`SEAGULL_READINESS_TIMEOUT` fails as `no answer within` that budget, and is not
asked again until it returns, so a dependency that hangs costs readiness its budget
and no more. A backbone check asks every broker its client knows at once and holds
on the first answer, so a broker that hangs fails it only while no other answers.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_build_info` | gauge | `service`, `version`, `revision`, `modified`, `go_version` | Identity of the running binary. |
| `seagull_http_requests_total` | counter | `route`, `method`, `status_class` | HTTP requests served, by route and status class, the operational listener's among them. |
| `seagull_http_request_duration_seconds` | histogram | `route` | Time spent serving an HTTP request, by route. |
| `seagull_http_handler_panics_total` | counter | `route` | Handlers that terminated with a panic; the request was answered 500 and the process went on. |
| `go_*` | collector | — | The Go runtime: goroutines, heap, garbage collection, scheduler. |
| `process_*` | collector | — | The process: CPU, resident memory, open and maximum descriptors, start time. |

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `service_configured` | info | `revision`, `modified`, `ops_address` | The process is built and about to run: the commit its binary was built from, whether the tree was modified, and the address its operational listener took. |
| `component_started` | info | `component` | A component of the process began to run: a listener, a reader, a sweep. |
| `listener_ready` | info | `listener`, `address`, `tls` | A listener took its address and serves, over TLS or not. |
| `readiness_changed` | info, warn | `status`, `degraded.<check>` | `/readyz` was asked and answered otherwise than it last did: `info` once it answers `ok`, `warn` once it answers `degraded` or `draining`, with why each failing check failed under its name. |
| `request_served` | debug | `method`, `status`, `elapsed` | A request answered below `400`, and how long it took. |
| `request_rejected` | warn | `method`, `status`, `elapsed` | A request answered `4xx`. |
| `request_failed` | error | `method`, `status`, `elapsed` | A request answered `5xx`. |
| `handler_panic` | error | `panic`, `method` | A handler ended in a panic: the request was answered `500` unless something had been written already, and the process went on. |
| `shutdown_started` | info | `trigger`, `grace` | The process began to stop, on a signal or because the component `trigger` names ended, and gives what is in flight `grace` to finish. |
| `shutdown_completed` | info | `failures` | The process stopped; above zero, components ended in error or the grace ran out, and the process exits with an error. |

### Every backbone client

Every process that reaches the backbone, as itself and held to its grant
([ADR 60](decisions/0060-a-component-reaches-the-backbone-as-itself-and-is-held-to-its-grant.md)).
While the backbone refuses it, `backbone-access` fails its readiness and the
denials say whether the backbone refused who the process is or what it asked for.
Refusals that go on for five minutes fire `SeagullBackboneAccessDenied`: a
reader refused its group or its topic fetches nothing, so its lag need not grow,
and holds no partition of it, which `SeagullBackboneTopicUnread` reports without
saying why.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_backbone_denials_total` | counter | `reason` | Connections, requests and records the backbone refused this process, by whether it refused who the process is (`authentication`) or what it asked for (`authorization`). |
| `seagull_backbone_acknowledging_replicas` | gauge | — | Fewest replicas that hold a record once the backbone acknowledges it, as declared and verified at startup. |

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `backbone_durability` | info, warn | `durability`, `replicas`, `min_in_sync_replicas`, `acknowledged_by` | What an acknowledgement of the backbone is worth on the weakest topic the process uses, as declared: `warn` when the topology is declared for development or fewer than two replicas hold a record once it is acknowledged. |
| `backbone_topology_drift` | warn | `drift` | At startup, a topic the process uses differs from what the topology declares in a way it can still work with, one line for each difference; one it cannot work with stops the process. `backbone-migrator` applies the topology again. |

### Every backbone reader

Every process that reads a topic in a consumer group and commits its position
only once what it did with a batch is durable. A reader that cannot make a batch
durable retries it and does not commit, so its lag in records grows; a refused
commit means the batch is delivered again, which every reader is built to take.
A commit the group refuses because it no longer knows the reader's session, or
has moved past its generation, as after the reader paused longer than its 45 s
session with a batch in hand, is a batch lost: it is counted and said once, and
the reader goes on with what the group gives it once its client has rejoined.
Only a member the group says holds a partition moves its position, so a batch
lost with partitions that went to another reader is read again from there. Any
other refused commit ends the process. A reader that loses three
batches in a quarter of an hour serves only between its pauses, and
`SeagullBackboneBatchesLost` fires.
A commit that reaches no broker, refused at the dial or closed before anything
answers, is made again for up to 30 s, the time the client gives a commit, so a
reader whose group's coordinating broker dies or is starting again keeps its
process while the backbone moves the group to another broker.
A partition between two leaders is answered for by no broker. The analysis engine
asking where the window it rebuilds starts, and a process reading a log whole
before it serves, ask again for up to 30 s and then end, so neither goes on from
a window left empty or a log read short. A group that moves on while a window is
rebuilt ends nothing: whoever holds the partitions next rebuilds them.
A reader is handed partitions and gives them back as replicas come and go, and
says how many of each topic it holds from its start, before the group has handed
it any.

A partition the backbone answers for with an error counts a fetch error. A
reader the backbone does not answer, because it is down or the way to it is cut,
counts none, since the client asks again on its own: its `backbone` readiness
fails, refreshing its lag fails, and its lag in records stays what it last read.
Once its group session ends it gives back what it held as `lost`, says nothing
more of their lag and holds no partition; once no replica of a reader has held a
partition of a topic for five minutes, `SeagullBackboneTopicUnread` fires.

A reader that quarantines what it cannot process counts it by the topic it read
it from, once the quarantine has taken it, so the share of what a reader read
that it could not process is one ratio for every reader; a reader that
quarantines nothing exports no series.

The record delay is measured at the commit, which a reader makes only once what
it did with a batch is durable: for the analysis engine it is an event's way
from the gateway to its detections being on the backbone, for the alert writer a
detection's way to its alert. It is timed by the clock of the process that
published the record, never by a time an agent wrote.

The lag in seconds is the age, by the clock of the process that published it,
of the oldest record the reader holds and has not committed. It is set every
five seconds with the end offsets, so a reader that cannot make a batch durable
shows its wait growing without fetching again. Records read back below the
committed position to rebuild what a rule remembers are not counted. Between a
commit and the next batch it keeps the age it had, since only the end of the
partition says the reader caught up, which a reader the backbone does not answer
cannot read.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_backbone_records_fetched_total` | counter | `topic` | Records fetched from the backbone; a record delivered again is counted again. |
| `seagull_backbone_records_quarantined_total` | counter | `topic` | Records this reader could not process and the quarantine took, by the topic they were read from; a record delivered again and refused again is counted again. |
| `seagull_backbone_record_delay_seconds` | histogram | `topic` | Time from a record's publication to this reader committing what it did with it, by topic; records read back to rebuild state are not timed. |
| `seagull_backbone_fetch_errors_total` | counter | `topic`, `partition` | Failed fetches, by topic and partition. |
| `seagull_backbone_commit_errors_total` | counter | — | Refused attempts to advance the group position. |
| `seagull_backbone_batches_lost_total` | counter | `reason` | Batches this reader made durable whose commit its group refused, because the group no longer knew its session (`unknown_member_id`) or had moved past its generation (`illegal_generation`); only a member the group says holds their partitions moves its position past them. Both series are exported at zero from the reader's start. |
| `seagull_backbone_consumer_lag_records` | gauge | `topic`, `partition` | Records between the committed processing position and the end of the partition. |
| `seagull_backbone_consumer_lag_seconds` | gauge | `topic`, `partition` | Age of the oldest record this reader fetched and has not committed, by topic and partition; zero once it reached the end of the partition. |
| `seagull_backbone_consumer_lag_refresh_errors_total` | counter | `topic` | Failed attempts to refresh partition end offsets. |
| `seagull_backbone_partitions_held` | gauge | `topic` | Partitions of the topic this reader is currently assigned. |
| `seagull_backbone_partitions_moved_total` | counter | `topic`, `movement` | Partitions this reader took from its group or gave back to it. |
| `seagull_backbone_state_rebuild_partitions_total` | counter | `topic` | Partitions read back from an earlier position so what a rule remembers could be rebuilt. |
| `seagull_backbone_state_rebuild_records_total` | counter | `topic` | Records a rebuild put back in front of the reader. |
| `seagull_backbone_state_rebuild_incomplete_total` | counter | `topic`, `partition` | Partitions whose rebuild could not reach the start of their window, because the topic no longer holds it. |

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `batch_lost` | warn | `topic`, `reason` | The group refused the commit of a batch the reader had made durable, because it no longer knew the reader's session (`unknown_member_id`) or had moved past its generation (`illegal_generation`). The reader goes on once its client has rejoined, and only a member the group says holds the batch's partitions moves its position past it. `topic` names every topic the reader reads, separated by commas. |
| `state_rebuild_incomplete` | warn | `topic`, `partition`, `position`, `reason` | A reader rebuilding what its rules remember could not read a partition it was handed back far enough: the topic no longer holds records it never decided (`undecided_records_gone`), or the last record it committed, from which the window is measured (`last_committed_record_gone`). Its rules count from where the topic begins. |

## Services

### ingest-gateway

Admits what agents send, over mutual TLS, into the backbone, and acknowledges a
batch only once the backbone holds it
([ADR 1](decisions/0001-durable-before-acknowledged.md)).

Carries [every service](#every-service) and [every backbone client](#every-backbone-client).

Readiness: `backbone`, `backbone-access`, `inventory-backbone`, `status-backbone`, `assessment-backbone`.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_ingest_batches_total` | counter | `outcome` | Event batches by admission outcome: `accepted`, `rejected`, or `unavailable` when the backbone did not take them. |
| `seagull_ingest_events_total` | counter | `outcome` | Events by admission outcome. |
| `seagull_ingest_rejections_total` | counter | `reason` | Rejected event batches by reason. |
| `seagull_ingest_batch_events` | histogram | — | Events carried by an admitted batch. |
| `seagull_ingest_publish_duration_seconds` | histogram | — | Time spent making an event batch durable in the backbone. |
| `seagull_ingest_event_lag_seconds` | histogram | — | Distance between the time an event happened and the time the platform accepted it. |
| `seagull_ingest_inventory_batches_total` | counter | `outcome` | Inventory batches by admission outcome. |
| `seagull_ingest_inventory_records_total` | counter | `outcome` | Inventory records by admission outcome. |
| `seagull_ingest_inventory_rejections_total` | counter | `reason` | Rejected inventory batches by reason. |
| `seagull_ingest_inventory_items_total` | counter | `kind` | Admitted inventory items by the kind of thing they are. |
| `seagull_ingest_inventory_batch_records` | histogram | — | Records carried by an admitted inventory batch. |
| `seagull_ingest_inventory_record_items` | histogram | — | Items carried by an admitted inventory record. |
| `seagull_ingest_inventory_publish_duration_seconds` | histogram | — | Time spent making an inventory batch durable in the backbone. |
| `seagull_ingest_inventory_lag_seconds` | histogram | — | Distance between the time a collector looked and the time the platform accepted what it saw. |
| `seagull_ingest_status_batches_total` | counter | `outcome` | Status batches by admission outcome. |
| `seagull_ingest_status_reports_total` | counter | `outcome` | Status reports by admission outcome. |
| `seagull_ingest_status_rejections_total` | counter | `reason` | Rejected status batches by reason. |
| `seagull_ingest_status_report_conditions_total` | counter | `condition` | Admitted status reports by the condition the agent said it was in. |
| `seagull_ingest_status_publish_duration_seconds` | histogram | — | Time spent making a status batch durable in the backbone. |
| `seagull_ingest_status_lag_seconds` | histogram | — | Distance between the time an agent wrote a report and the time the platform accepted it. |
| `seagull_ingest_assessment_batches_total` | counter | `outcome` | Assessment batches by admission outcome. |
| `seagull_ingest_assessments_total` | counter | `outcome` | Assessments by admission outcome. |
| `seagull_ingest_assessment_rejections_total` | counter | `reason` | Rejected assessment batches by reason. |
| `seagull_ingest_assessment_results_total` | counter | `outcome` | Results of admitted assessments by what the check found. |
| `seagull_ingest_assessment_publish_duration_seconds` | histogram | — | Time spent making an assessment batch durable in the backbone. |
| `seagull_ingest_assessment_lag_seconds` | histogram | — | Distance between the time an agent finished an assessment and the time the platform accepted it. |
| `seagull_ingest_inflight_bytes` | gauge | — | Bytes the requests in flight hold: each body, and what decoding it allocates once it is weighed. |
| `seagull_ingest_inflight_byte_ceiling` | gauge | — | Bytes the requests in flight hold at once before the gateway refuses work. |
| `seagull_ingest_inflight_requests` | gauge | — | Requests the gateway is holding at once. |
| `seagull_ingest_inflight_request_ceiling` | gauge | — | Requests the gateway holds at once before it refuses work. |
| `seagull_ingest_roster_confirmed_age_seconds` | gauge | — | Time since the roster was last found to hold every decision the agent log held. |
| `seagull_ingest_roster_stale_after_seconds` | gauge | — | How long the roster may go unconfirmed before the gateway admits nothing. |
| `seagull_ingest_roster_applied_age_seconds` | gauge | — | Time since the newest decision the roster applied was written to the agent log. |
| `seagull_ingest_roster_behind_records` | gauge | — | Records of the agent log the roster had not applied when it last asked. |
| `seagull_ingest_roster_checks_total` | counter | `outcome` | Times the roster was measured against the agent log, by what was found. |
| `seagull_ingest_certificates_total` | counter | `standing` | Requests presented with a certificate other than the one in force: admitted inside the tolerance, newer than the roster, or replaced. |
| `seagull_ingest_refusals_total` | counter | `outcome` | Refusals of a replaced certificate, by whether the backbone took the record carrying them or the gateway held too many to keep them. |
| `seagull_ingest_beacons_total` | counter | `outcome` | Beacons the gateway sent, by whether they said it admits, and the ones the backbone did not take. |

How it fails, and what says so:

- The backbone does not take a batch within `SEAGULL_GATEWAY_PUBLISH_TIMEOUT`,
  whether a broker refuses it, holds it unanswered or is gone: the agent is answered
  `503 backbone_unavailable` and keeps its copy,
  `seagull_ingest_batches_total{outcome="unavailable"}` (and its inventory, status
  and assessment twins) grows, the `batch_not_durable` log line names the batch,
  and `backbone` fails its readiness while the backbone cannot be reached. A batch
  given up at the budget may still land and the agent's resend lands it again;
  every store keeps a record once by its identity.
- The roster cannot be confirmed: every batch is answered `503 roster_stale` once
  `seagull_ingest_roster_confirmed_age_seconds` passes
  `seagull_ingest_roster_stale_after_seconds`, counted among the rejections by
  that reason; `SeagullAgentRosterStale` fires.
- The gateway is full: `503 gateway_at_capacity`, counted among the rejections by
  that reason, with the in-flight bytes or requests at their ceiling.
- Agents send what cannot be admitted: the rejections by reason.

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `agent_roster_read` | info | `agents_topic`, `agents_known`, `agents_refused` | The gateway read the agent log through before opening its listener: the agents it knows, and those it admits nothing from because their record could not be read. |
| `rate_limit_off` | warn | `setting` | The listener limits no caller's rate, because the setting it names turned it off. |
| `batch_admitted` | debug | `stream`, `batch_id`, `records` | The backbone holds a batch of the stream, and the agent is answered that it can let go of it. |
| `batch_rejected` | warn | `stream`, `batch_id`, `code`, `field`, `event_index`, `body_bytes`, `decoded_bytes` | A batch the gateway refused, by the code the agent is answered with: where it broke the contract, by field and event, or for `batch_too_large` what its body and its decoding would hold. |
| `batch_not_durable` | error | `stream`, `batch_id`, `records`, `error` | The backbone did not take a batch: the agent is answered `503` and keeps its copy. |
| `agent_admission_refused` | warn | `offset`, `key`, `error` | A record of the agent log could not be read, and the agent it names is admitted nothing until a record about it can be. |
| `agent_roster_stale` | warn | `confirmed_ago`, `behind`, `error` | The roster went past its bound without being found to hold every decision the agent log holds, so the gateway admits nothing: when it was last confirmed, how far behind it was, and why it could not ask. |
| `agent_roster_current` | info | — | The roster is confirmed again, and the gateway admits again. |
| `agent_certificate_refused` | warn | `agent_id`, `tenant_id`, `route`, `refusals`, `first_refused_at`, `last_refused_at` | Requests refused for presenting a certificate the registry replaced, once the backbone took their record for the fleet judge: how many, on which route, and when the first and the last were refused. |
| `agent_refusals_unpublished` | warn | `records`, `error` | The backbone did not take the refusals gathered since the last sweep; they are kept and published again. |
| `gateway_beacon_unsent` | warn | `admitting`, `error` | The backbone did not take the beacon saying whether the gateway admits; a fleet judge that hears no gateway admit stops judging silence. |

### control-api

The control plane: operators, agents' certificates, rulesets, alerts and
incidents, the registry, policies, updates, rollouts and enrollment, each change
recorded with its audit record.

Carries [every service](#every-service) and [every backbone client](#every-backbone-client).

Readiness: `backbone`, `backbone-access`, `alert-store`, `telemetry-store`.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_control_policy_info` | gauge | `policy` | Identity of the policy the process is pinned to. |
| `seagull_control_policy_roles` | gauge | — | Roles the current policy declares. |
| `seagull_control_policy_bindings` | gauge | — | Subjects the current policy binds. |
| `seagull_control_policy_pinned_timestamp_seconds` | gauge | — | When the process last changed the policy it is pinned to. |
| `seagull_control_policy_reloads_total` | counter | `outcome` | Attempts to read the policy source again, by what came of them. |
| `seagull_control_authentications_total` | counter | `outcome` | Attempts to establish who a caller is, by what came of them. |
| `seagull_control_authorizations_total` | counter | `reason`, `resource`, `action` | Decisions about what a caller may do, by why they were decided that way. |
| `seagull_control_sessions_live` | gauge | — | Sessions this process has minted and still honours. |
| `seagull_control_sessions_opened_total` | counter | — | Sessions minted. |
| `seagull_control_sessions_ended_total` | counter | `cause` | Sessions that stopped being spendable, by what ended them. |
| `seagull_control_rate_limited_total` | counter | — | Requests refused for spending more than a caller's share. |
| `seagull_control_rulesets_published_total` | counter | `outcome` | Attempts to publish a ruleset, by what came of them. |
| `seagull_control_rulesets_activated_total` | counter | `outcome` | Attempts to activate a published ruleset, by what came of them. |
| `seagull_control_alerts_moved_total` | counter | `outcome` | Attempts to move an alert, by the state it reached or by refusal. |
| `seagull_control_incidents_moved_total` | counter | `outcome` | Attempts to move an incident, by the state it reached or by refusal. |
| `seagull_control_agents_moved_total` | counter | `outcome` | Attempts to register or move an agent, by the state it reached or by refusal. |
| `seagull_control_agent_admissions_total` | counter | `outcome` | Attempts to tell the data plane what was decided about an agent, by what came of them. |
| `seagull_control_agent_admissions_outstanding` | gauge | — | Agents whose recorded state the data plane has not been told about. |
| `seagull_control_agent_admissions_oldest_outstanding_seconds` | gauge | — | Time since the oldest decision about an agent the data plane has not been told about was recorded; zero when none is. |
| `seagull_control_agent_certificates_issued_total` | counter | `outcome` | Certificates an operator asked the platform to sign, by the state the agent reached or by refusal. |
| `seagull_control_agent_certificates_renewed_total` | counter | `outcome` | Certificates an agent asked to replace with the one it held, by what came of them. |
| `seagull_control_agent_certificates_total` | counter | `standing` | Requests to the agent listener presented with a certificate other than the one in force: served inside the tolerance, or refused as replaced. |
| `seagull_control_enrollment_tokens_total` | counter | `outcome` | Enrollment tokens operators minted and revoked, and the requests refused. |
| `seagull_control_agent_enrollments_total` | counter | `outcome` | Installations that enrolled with a token, those answered again after a lost answer, and the enrollments refused, by why. |
| `seagull_control_agent_policies_published_total` | counter | `outcome` | Signed agent policies an operator asked the platform to publish, by what came of them. |
| `seagull_control_agent_policies_served_total` | counter | `outcome` | Agents asking for the policy that names them, by what they were answered. |
| `seagull_control_agent_updates_published_total` | counter | `kind`, `outcome` | Update roots, packages, catalogs and assignments an operator asked the platform to take, by what came of them. |
| `seagull_control_agent_updates_offered_total` | counter | `outcome` | Agents asking whether to update, by what they were answered. |
| `seagull_control_agent_packages_served_total` | counter | `outcome` | Agents asking for the package of a release, by what they were answered. |
| `seagull_control_agent_rollouts_in_force` | gauge | — | Rollouts active or paused, as the platform last read them. |
| `seagull_control_agent_rollout_readings_total` | counter | `outcome` | Readings of how far a rollout in force went, by what came of them. |
| `seagull_control_agent_rollout_gates_total` | counter | `step` | Waves the platform opened and rollouts it paused, on what it read of the agents they reached. |
| `seagull_control_vulnerability_dispositions_total` | counter | `outcome` | Dispositions people recorded, by kind, the ones they withdrew, and the requests refused. |
| `seagull_control_fleet_agents` | gauge | `liveness` | Agents the registry admits, by how recently their newest status report arrived, as the platform last read the whole fleet. |
| `seagull_control_fleet_findings_open` | gauge | `kind` | Findings about agents that are still open, by kind, as the platform last read the whole fleet. |
| `seagull_control_fleet_readings_total` | counter | `outcome` | Readings of the liveness of the whole fleet, by what came of them. |
| `seagull_control_agent_findings_published_total` | counter | `outcome` | Decisions the control plane made about agents and handed to the findings log, by what came of them. |
| `seagull_control_agent_findings_outstanding` | gauge | — | Decisions the control plane made about agents that the findings log has not taken yet. |
| `seagull_control_audit_records_total` | counter | `action`, `outcome` | Audit records written for what this process decided, by action and whether the outbox took them. |
| `seagull_control_audit_announced_total` | counter | `outcome` | Audit records carried from the outbox to the audit topic, by what came of them. |
| `seagull_control_audit_outstanding` | gauge | — | Audit records the outbox holds that the audit topic has not been told about. |

How it fails, and what says so:

- A decision about an agent does not reach `security.agents`:
  `seagull_control_agent_admissions_oldest_outstanding_seconds` grows and
  `SeagullAgentDecisionUnpublished` fires; a gateway still admits by what it
  decided before.
- The audit topic does not take what the outbox holds:
  `seagull_control_audit_outstanding` grows; the changes themselves are recorded.
- PostgreSQL or ClickHouse cannot be reached: `alert-store` or `telemetry-store`
  fails its readiness, and the routes that need them answer `503`, each logged as
  `request_not_answered`.
- A policy cannot be read again: `seagull_control_policy_reloads_total{outcome="refused"}`
  and the `policy_reload_refused` log line, and the process stays pinned to the
  policy it had.

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `control_api_configured` | info | `address`, `policy`, `roles`, `bindings`, `session_lifetime`, `session_key_configured`, `rulesets_topic`, `rulesets_published`, `ruleset_active`, `ruleset_activations`, `alert_store_database`, `agents_topic`, `agent_findings_topic`, `liveness_horizon`, `liveness_backdating`, `permissions_not_shown_to_callers`, `renewal_address`, `enrollment_address`, `agent_authority`, `agent_authority_expires_at`, `agent_certificate_lifetime`, `agent_policy_signers`, `agent_update_root`, `agent_rollout_interval`, `agent_fleet_interval` | The settings the control plane started with: its listeners, the agent authority, the topics, the policy, the sessions, and the rulesets it found published and active. |
| `policy_pinned` | info | `policy`, `roles`, `bindings` | The process decides by this policy now: its digest, roles and bindings. |
| `policy_reload_refused` | error | `error` | The policy source could not be read again, or does not hold a policy; the process stays pinned to the one it has. |
| `rate_limit_off` | warn | `setting` | The operators' listener limits no caller's rate, because the setting it names turned it off. |
| `starting_ruleset_published` | info | `ruleset`, `rules` | The rules the installation starts from were published as a ruleset. |
| `starting_ruleset_activated` | info | `ruleset`, `replaced` | The ruleset the installation starts from was put in force, since no person had put another. |
| `starting_ruleset_empty` | warn | `active` | The rules the installation starts from hold none, so nothing is published from them; `active` is the ruleset in force. |
| `starting_ruleset_refused` | error | `ruleset`, `rule`, `revision`, `active` | The rules the installation starts from would publish a rule again at a revision the log holds asking something else, so they are not published, and `active` stays in force. |
| `ruleset_record_refused` | warn | `offset`, `key`, `error` | A record of the ruleset log could not be read while it was replayed, and was stepped over. |
| `control_request_allowed` | info | `route`, `subject`, `policy`, `session`, `permission` | The guard let a caller through to a route: who, by which policy, in which session if it used one, and the permission the route needs if it needs one. |
| `control_request_refused` | warn | `route`, `subject`, `code`, `method`, `path`, `status` | The guard refused a request before its route saw it: who asked, and the code and status they were answered with. |
| `request_not_answered` | error | `code`, `error` | A request the control plane could not answer for want of what it depends on, a store, the backbone, the authority or a setting: it is answered `503` with `code`, and the error is written here and never in the answer. |
| `audit_record_unwritten` | error | `action`, `code`, `error` | The audit record of a refusal, a failure or a change made outside a transaction could not be written to the outbox: a session it records is ended, and a policy it records is not served. |
| `audit_records_unreadable` | warn | `error` | The outbox could not be read; what it holds is carried at a later sweep. |
| `audit_records_not_published` | warn | `records`, `first`, `error` | The audit topic did not take what the outbox holds; it is carried again at the next sweep. |
| `audit_records_not_cleared` | warn | `records`, `first`, `error` | The outbox could not record what the audit topic took, or still holds what this sweep carried first; it is carried again, and the audit writer finds it chained already. |
| `ruleset_audit_records_unwritten` | warn | `error` | The audit records of what the ruleset log says was published and activated could not be written to the outbox; they are written at the next pass. |
| `ruleset_audit_record_refused` | error | `ruleset`, `error` | The audit record of a ruleset publication or activation could not be made from what the ruleset log holds, so the trail will not carry it. |
| `agent_admission_not_published` | warn | `agent_id`, `revision`, `error` | What was decided about an agent did not reach the agent log; it is carried at the next sweep, and gateways admit by what they were told before. |
| `agent_admission_not_rewritten` | warn | `agent_id`, `revision`, `error` | A decision the agent log holds in an older shape could not be written again in the shape this build writes; it is tried again at the next sweep. |
| `agent_admissions_unreadable` | warn | `error` | The registry could not be read for the decisions the agent log was not told, or holds in an older shape. |
| `enrollment_token_minted` | info | `token_id`, `tenant_id`, `agent_id`, `name_prefix`, `uses`, `expires_at`, `actor` | An operator minted an enrollment token: for which tenant, agent or name prefix, how many uses, until when. |
| `enrollment_token_revoked` | info | `token_id`, `tenant_id`, `actor` | An operator revoked an enrollment token. |
| `agent_enrolled` | info | `agent_id`, `tenant_id`, `token_id`, `serial`, `again` | An installation enrolled with a token and was issued a certificate; `again` when it was answered again with the one issued before. |
| `agent_certificate_renewed` | info | `agent_id`, `serial`, `authority` | An agent replaced its certificate with one the authority signed. |
| `agent_certificate_renewal_refused` | warn | `agent_id`, `reason` | An agent asked to renew a certificate the registry had replaced, and was refused; the certificate it presented is not written down. |
| `agent_certificate_refused` | warn | `agent_id`, `route`, `reason` | The agent listener refused a request presented with a certificate the registry replaced. |
| `agent_replaced_certificate_unrecorded` | warn | `agent_id`, `error` | A replaced certificate presented again could not be recorded against its agent, so no finding comes of this use; the request is refused all the same. |
| `agent_finding_decided` | info | `agent_id`, `kind`, `state`, `finding_id` | The findings log took a decision about a replaced certificate presented to the agent listener: where the finding stands. |
| `agent_findings_not_decided_again` | warn | `error` | The findings still open could not be decided again for the day, as the store's retention needs; they are decided again at the next sweep. |
| `agent_findings_unreadable` | warn | `error` | The decisions the findings log has not taken could not be read. |
| `agent_findings_not_published` | warn | `decisions`, `error` | The findings log did not take the decisions about agents; they are published again at the next sweep. |
| `agent_findings_unrecorded` | warn | `agent_id`, `error` | The findings log took a decision the registry could not then record as carried; it is published again at the next sweep. |
| `agent_liveness_unavailable` | warn | `error` | An agent, or a page of agents, was answered without when each was last seen, because the store holding it did not answer. |
| `agent_status_unavailable` | warn | `error` | An agent, or a page of agents, was answered without its newest status report, because the store holding it did not answer. |
| `agent_findings_unavailable` | warn | `error` | An agent was answered without its open findings, because the store holding them did not answer. |
| `agent_posture_unavailable` | warn | `error` | An agent was answered without its assessments, because the store holding them did not answer. |
| `agent_fleet_unread` | warn | `error` | The whole fleet could not be read; its gauges keep what they last read. |
| `agent_policy_published` | info | `tenant_id`, `revision`, `policy_id`, `targets`, `digest_sha256`, `signed_by`, `published_by`, `expires_at` | An operator published a signed agent policy: for which tenant, at which revision, naming how many agents, signed by whom, until when. |
| `agent_update_root_published` | info | `version`, `digest_sha256`, `signed_by`, `published_by`, `expires_at` | An operator published an update root, under which an agent verifies the catalogs it is offered. |
| `agent_package_published` | info | `sha256`, `size`, `published_by` | An operator published the package of a release, by its digest. |
| `agent_update_catalog_published` | info | `version`, `releases`, `digest_sha256`, `signed_by`, `published_by`, `expires_at` | An operator published a signed catalog of releases. |
| `agent_release_assigned` | info | `tenant_id`, `version`, `agents`, `assigned_by` | An operator assigned a release to agents of a tenant. |
| `agent_rollout_started` | info | `rollout_id`, `tenant_id`, `version`, `agents`, `waves`, `failures`, `started_by` | An operator started a rollout of a release: to how many agents, in how many waves, pausing at how many failures. |
| `agent_rollout_changed` | info | `rollout_id`, `tenant_id`, `action`, `state`, `wave`, `changed_by` | An operator paused, resumed, advanced or aborted a rollout, and the state and wave it reached. |
| `agent_rollout_wave_opened` | info | `rollout_id`, `tenant_id`, `version`, `wave`, `reached`, `running`, `failed`, `reason` | The platform opened the next wave of a rollout on what it read of the agents it reached. |
| `agent_rollout_paused` | warn | `rollout_id`, `tenant_id`, `version`, `wave`, `reached`, `running`, `failed`, `reason` | The platform paused a rollout on what it read of the agents it reached, and why. |
| `agent_rollouts_unreadable` | warn | `error` | The rollouts in force could not be read; none is gated until they can be. |
| `agent_rollout_catalog_unread` | warn | `error` | The newest catalog could not be read and verified: rollouts are read without it, and an agent that cannot take its release is not foreseen. |
| `agent_rollout_unread` | warn | `rollout_id`, `tenant_id`, `error` | How far a rollout went could not be read or recorded; it is read again at the next sweep. |
| `vulnerability_disposition_recorded` | info | `disposition_id`, `tenant_id`, `vulnerability_id`, `agent_id`, `kind`, `expires_at`, `actor` | A person recorded a disposition of a vulnerability, on one agent or on the whole tenant, until when. |
| `vulnerability_disposition_withdrawn` | info | `disposition_id`, `tenant_id`, `vulnerability_id`, `actor` | A person withdrew a disposition. |

### query-api

The read plane: hunts, listings and the audit trail, each question recorded on
the audit topic before it is answered.

Carries [every service](#every-service) and [every backbone client](#every-backbone-client).

Readiness: `backbone`, `backbone-access`, `store`.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_hunt_queries_total` | counter | `dataset`, `outcome` | Questions asked of the store, by dataset and how they ended. |
| `seagull_hunt_refusals_total` | counter | `reason` | Questions the query plane would not put to the store, by why. |
| `seagull_hunt_page_records` | histogram | `dataset` | Records carried by one page of an answer. |
| `seagull_hunt_answer_duration_seconds` | histogram | `dataset` | Time the store spent answering one question. |
| `seagull_hunt_audit_records_total` | counter | `outcome` | Audit records of questions and refusals published to the audit topic, by whether the backbone took them. |

How it fails, and what says so:

- The audit topic does not take a question's record: the caller is answered
  `503 question_not_recorded` in place of the answer, and
  `seagull_hunt_audit_records_total` counts the record by its outcome.
- The store is slow or down: `seagull_hunt_answer_duration_seconds` by dataset,
  `503 store_unavailable`, and `store` fails its readiness.

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `query_api_configured` | info | `address`, `store_database`, `audit_topic`, `window`, `page`, `page_max`, `read_budget`, `max_inflight`, `rate_limited`, `rate_per_second`, `rate_burst`, `cursor_key_configured`, `audit_key_id` | The listener, store and audit topic the read plane started with, and the bounds it holds questions to: pages, the widest window, the read budget, the questions in flight and each caller's rate. |
| `policy_pinned` | info | `policy`, `roles`, `bindings` | The policy the read plane decides by, read once at startup: its digest, roles and bindings. |
| `rate_limit_off` | warn | `setting` | The listener limits no caller's rate, because the setting it names turned it off. |
| `hunt_answered` | info | `dataset`, `records`, `window`, `elapsed` | The store answered a hunt: the records on the page, over how wide a window, in how long. |
| `listing_answered` | info | `dataset`, `records`, `elapsed` | The store answered a listing: the records on the page, in how long. |
| `audit_chain_verified` | info | `chain`, `verdict`, `through`, `more` | A verification of an audit chain was answered: the verdict, through which entry, and whether more of the chain is left to verify. |
| `hunt_refused` | warn | `dataset`, `code`, `field` | A question the read plane would not put to the store, by the code the caller is answered with and the field it is about. |
| `hunt_unanswered` | error | `dataset`, `error` | The store did not answer a question, or not in time: the caller is answered `503` or `504`. |
| `question_not_recorded` | error | `dataset`, `error` | The audit topic did not take the record of a question, so it is not answered: the caller is answered `503`. |

### analysis-engine

Reads `security.events.raw`, decides every event against the ruleset in force,
and publishes what it decided to `security.detections`.

Carries [every service](#every-service), [every backbone client](#every-backbone-client) and [every backbone reader](#every-backbone-reader).

Readiness: `backbone`, `backbone-access`, `detections`.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_analysis_events_total` | counter | `outcome` | Records by what the engine could do with them. |
| `seagull_analysis_refusals_total` | counter | `reason` | Records the engine could not turn into an event, by why. |
| `seagull_analysis_routed_total` | counter | `route` | Events by the route their class sends them down. |
| `seagull_analysis_unrouted_total` | counter | `class` | Events this build has no route for, by the class they carry. |
| `seagull_analysis_normalized_total` | counter | `route` | Events the engine had to rewrite into canonical form, by route. |
| `seagull_analysis_batch_events` | histogram | — | Records carried by a batch handed to the engine. |
| `seagull_analysis_event_delay_seconds` | histogram | — | Distance between the platform accepting an event and the engine analysing it. |
| `seagull_detection_evaluations_total` | counter | `route` | Rules decided against an event, by the route they are registered on. |
| `seagull_detection_matches_total` | counter | `route`, `severity` | Rules that matched an event, by route and by how much the rule says it matters. |
| `seagull_detection_seconds` | histogram | `route` | Time spent deciding one event against every rule on its route. |
| `seagull_detection_published_total` | counter | — | Detections the backbone made durable. |
| `seagull_detection_batches_total` | counter | `outcome` | Batches of detections by whether the backbone took them; a retry is counted apart from the batch it belongs to. |
| `seagull_detection_state_observations_total` | counter | `outcome` | Events a counting rule matched, by what its window did with them. |
| `seagull_detection_state_saturated_total` | counter | — | Observations folded into a key that was already full, whose count is therefore a floor. |
| `seagull_detection_sequences_unordered_total` | counter | — | Sequences whose events were timed by clocks disagreeing by more than the sequence itself lasted, so the order is reported and not vouched for. |
| `seagull_detection_state_keys` | gauge | — | Keys the detection state store is holding. |
| `seagull_detection_state_key_ceiling` | gauge | — | Keys the detection state store was bounded to and refuses to go past. |
| `seagull_detection_state_fullest_tenant_keys` | gauge | — | Keys held by the tenant holding the most, whichever it is. |
| `seagull_detection_state_tenant_key_ceiling` | gauge | — | Keys one tenant may hold of the detection state store. |
| `seagull_detection_state_fullest_rule_keys` | gauge | — | Keys held by the rule of a tenant holding the most, whichever it is. |
| `seagull_detection_state_rule_key_ceiling` | gauge | — | Keys one rule of a tenant may hold of the detection state store. |
| `seagull_ruleset_info` | gauge | `ruleset` | Identity of the ruleset the process is pinned to. |
| `seagull_ruleset_rules` | gauge | `state` | Rules the current ruleset holds, by whether they are evaluated. |
| `seagull_ruleset_loaded_timestamp_seconds` | gauge | — | When the process last changed the ruleset it is pinned to. |
| `seagull_ruleset_reloads_total` | counter | `outcome` | Attempts to read the source again, by what came of them. |
| `seagull_ruleset_activations_total` | counter | `outcome` | Rulesets this process was asked to run, by whether it could. |

How it fails, and what says so:

- The backbone does not take what it decided: the batch is published again,
  `seagull_detection_batches_total{outcome="retried"}` grows, `detections` fails
  its readiness while the backbone cannot be reached, and nothing is committed
  until it is taken.
- The state store refuses a new key: `SeagullDetectionStateRefusingKeys` or
  `SeagullDetectionStateRuleRefusingKeys` fires, and the
  `detection_state_at_capacity` log line names the tenant and the rule.
- A rebuild could not reach the start of its window:
  `seagull_backbone_state_rebuild_incomplete_total`, and a counting rule counts
  from where the topic begins.
- A ruleset it was asked to run cannot run: `seagull_ruleset_activations_total`
  by its outcome, and `seagull_ruleset_info` still names the one in force.

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `analysis_engine_configured` | info | `topic`, `detections_topic`, `group`, `rules`, `rulesets_topic`, `ruleset`, `batch_events`, `state_window`, `state_observations_per_key`, `state_keys`, `state_keys_per_tenant`, `state_keys_per_rule`, `stream_keyed_by`, `sole_reader`, `state_recovery` | The topics, group and rule source the engine started with, the ruleset in force, whether it reads the stream alone, and the bounds of its detection state. |
| `partitions_assigned` | info | `held`, `partitions`, `ruleset`, `rebuilding` | The engine was handed partitions: how many it holds of how many, the ruleset in force, and how far back it reads to rebuild what its rules remember. |
| `ruleset_pinned` | info | `ruleset`, `replaced`, `rules`, `running` | The engine runs a ruleset now: the rules it holds, those it runs, and the one it replaced. |
| `ruleset_runs_nothing` | warn | `ruleset` | The ruleset in force runs no rule: expected on a fresh deployment, and anywhere else a failure nothing else shows. |
| `ruleset_not_reloaded` | warn | `error` | The rule source could not be read again, or did not compile whole; the engine runs what it ran. |
| `ruleset_not_executable` | error | `ruleset`, `running`, `error` | A ruleset put in force on the log cannot run here whole, on the partitions this engine holds; the one named `running` stays in force here. |
| `ruleset_record_refused` | warn | `offset`, `key`, `error` | A record of the ruleset log could not be read, and was stepped over. |
| `detection` | info | `detection`, `rule`, `revision`, `severity`, `ruleset`, `event`, `tenant`, `agent`, `fields`, `partition`, `offset`, `count`, `threshold`, `window`, `stages`, `span`, `clock_spread`, `ordered` | A rule matched: what decided it and what it was about, the fields it read and never their values, and what a counting rule counted or a sequence spanned. The detection carries the evidence. |
| `event_not_routed` | warn | `class`, `partition`, `offset` | An event of a class this build has no route for, stepped over. |
| `event_not_analysable` | warn | `reason`, `detail`, `partition`, `offset` | A record the engine could not turn into an event, by why and by its position, stepped over. |
| `detection_state_at_capacity` | warn | `outcome`, `tenant`, `rule` | The state store refused a key of a rule of a tenant, because the store, the tenant or the rule is full; said once for each tenant, rule and outcome. |
| `detections_not_durable` | error | `attempt`, `detections`, `retry_in`, `error` | The backbone did not take a batch's detections: they are published again after `retry_in`, and nothing is committed until they are taken. |

### event-writer

Stores `security.events.raw` in the telemetry store, quarantining what it cannot
store.

Carries [every service](#every-service), [every backbone client](#every-backbone-client) and [every backbone reader](#every-backbone-reader).

Readiness: `backbone`, `backbone-access`, `event-store`.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_eventstore_events_total` | counter | `outcome` | Records by what the writer did with them: `stored` or `quarantined`. |
| `seagull_eventstore_refusals_total` | counter | `reason` | Quarantined records by why they were refused. |
| `seagull_eventstore_batches_total` | counter | `outcome` | Batches by whether they became durable or had to be retried. |
| `seagull_eventstore_batch_events` | histogram | — | Records carried by a batch handed to the writer. |
| `seagull_eventstore_write_duration_seconds` | histogram | — | Time spent making a batch durable in the store. |

How it fails, and what says so: the store does not take a batch, so
`seagull_eventstore_batches_total{outcome="retried"}` and the lag grow and
`event-store` fails its readiness; a record it cannot store is quarantined alone,
counted by reason. The backbone does not take what the writer quarantines,
because a broker refuses it or is gone: the batch is written again,
`seagull_eventstore_batches_total{outcome="retried"}` and the lag grow,
`event_batch_not_durable` names the quarantine, `backbone` fails its readiness
while the backbone cannot be reached, and nothing is committed until the
quarantine takes the records.

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `event_writer_configured` | info | `topic`, `quarantine_topic`, `group`, `batch_events`, `store_database` | The topic, group, quarantine, store and batch size the event writer started with. |
| `event_quarantined` | warn | `reason`, `detail`, `partition`, `offset` | A record the event writer could not store, once the quarantine topic took it, by why and by the position it was read from; its payload is not logged. |
| `event_batch_not_durable` | error | `attempt`, `events`, `refused`, `retry_in`, `error` | The store or the quarantine did not take a batch: it is written again after `retry_in`, which doubles up to its bound, and nothing is committed until it is durable. |

### detection-writer

Stores `security.detections` in the analytical store.

Carries [every service](#every-service), [every backbone client](#every-backbone-client) and [every backbone reader](#every-backbone-reader).

Readiness: `backbone`, `backbone-access`, `detection-store`.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_detectionstore_detections_total` | counter | `outcome` | Records by what the detection writer did with them. |
| `seagull_detectionstore_refusals_total` | counter | `reason` | Records that were not detections this build could store, by why. |
| `seagull_detectionstore_batches_total` | counter | `outcome` | Batches of detections by whether they became durable or had to be retried. |
| `seagull_detectionstore_batch_detections` | histogram | — | Records carried by a batch handed to the detection writer. |
| `seagull_detectionstore_write_duration_seconds` | histogram | — | Time spent making a batch of detections durable in the store. |

How it fails, and what says so: as the event writer, with `detection-store`.

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `detection_writer_configured` | info | `topic`, `quarantine_topic`, `group`, `batch_detections`, `store_database` | The topic, group, quarantine, store and batch size the detection writer started with. |
| `detection_quarantined` | warn | `reason`, `detail`, `partition`, `offset` | A record the detection writer could not store, once the quarantine topic took it, by why and by the position it was read from; its payload is not logged. |
| `detection_batch_not_durable` | error | `attempt`, `detections`, `refused`, `retry_in`, `error` | The store or the quarantine did not take a batch: it is written again after `retry_in`, which doubles up to its bound, and nothing is committed until it is durable. |

### alert-writer

Turns `security.detections` into alerts and incidents in PostgreSQL, by the
estate's alerting file.

Carries [every service](#every-service), [every backbone client](#every-backbone-client) and [every backbone reader](#every-backbone-reader).

Readiness: `backbone`, `backbone-access`, `alert-store`.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_alertstore_alerts_total` | counter | `outcome` | Detections by what became of them: raised, folded, repeated or cooled down. |
| `seagull_alertstore_incidents_total` | counter | `outcome` | Correlations by what became of them: opened, or recognised as one already open. |
| `seagull_alertstore_skipped_total` | counter | `reason` | Records that did not become an alert, by why. |
| `seagull_alertstore_suppressed_total` | counter | `rule`, `reason` | Detections the estate declared it does not want as work, by rule and by the reason written down. |
| `seagull_alertstore_unspoken_key_parts_total` | counter | `part` | Detections folded on a key part they say nothing about, by part: the part keeps no two detections of their rule apart. |
| `seagull_alertstore_batches_total` | counter | `outcome` | Batches of detections by whether they became durable or had to be retried. |
| `seagull_alertstore_batch_detections` | histogram | — | Records carried by a batch handed to the alert writer. |
| `seagull_alertstore_write_duration_seconds` | histogram | — | Time spent making a batch of alerts durable in the store. |

How it fails, and what says so: PostgreSQL does not take a batch, so
`seagull_alertstore_batches_total{outcome="retried"}` and the lag grow and
`alert-store` fails its readiness; a key part no detection speaks of shows in
`seagull_alertstore_unspoken_key_parts_total`, which is an alerting file to
correct, not an outage.

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `alert_writer_configured` | info | `topic`, `group`, `batch_detections`, `severity_floor`, `alerting_document`, `tuning`, `folds`, `suppressions`, `store_database` | The topic, group, store and batch size the writer started with, and what the estate's alerting file holds: its tuning, folds, suppressions and the lowest severity it raises. |
| `detection_not_raised` | warn | `reason`, `detail`, `partition`, `offset` | A record that did not become an alert, by why and by its position, stepped over; the detection writer quarantines the same records. |
| `alert_key_part_unspoken` | warn | `rule`, `part`, `tuning` | A key part the alerting file folds a rule's detections on says nothing about them, so it keeps no two apart; said once for each rule and part. |
| `alert_batch_not_durable` | error | `attempt`, `candidates`, `stories`, `retry_in`, `error` | PostgreSQL did not take a batch's alerts and incidents: it is written again after `retry_in`, which doubles up to its bound, and nothing is committed until it is durable. |

### inventory-projector

Folds `security.inventory.raw` into the current state of every asset.

Carries [every service](#every-service), [every backbone client](#every-backbone-client) and [every backbone reader](#every-backbone-reader).

Readiness: `backbone`, `backbone-access`, `inventory-store`.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_inventorystore_records_total` | counter | `outcome` | Records by what the inventory projector did with them. |
| `seagull_inventorystore_items_total` | counter | `kind` | Items folded into the current state of an asset, by the kind of thing they are. |
| `seagull_inventorystore_scans_total` | counter | — | Full enumerations that moved the line absence is measured against. |
| `seagull_inventorystore_refusals_total` | counter | `reason` | Records that were not inventory this build could store, by why. |
| `seagull_inventorystore_batches_total` | counter | `outcome` | Batches of records by whether they became durable or had to be retried. |
| `seagull_inventorystore_batch_records` | histogram | — | Records carried by a batch handed to the inventory projector. |
| `seagull_inventorystore_write_duration_seconds` | histogram | — | Time spent making a batch of inventory durable in the store. |

How it fails, and what says so: as the event writer, with `inventory-store`.

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `inventory_projector_configured` | info | `topic`, `quarantine_topic`, `group`, `batch_records`, `store_database` | The topic, group, quarantine, store and batch size the inventory projector started with. |
| `inventory_quarantined` | warn | `reason`, `detail`, `partition`, `offset` | A record the inventory projector could not store, once the quarantine topic took it, by why and by the position it was read from; its payload is not logged. |
| `inventory_batch_not_durable` | error | `attempt`, `items`, `scans`, `refused`, `retry_in`, `error` | The store or the quarantine did not take a batch: it is written again after `retry_in`, which doubles up to its bound, and nothing is committed until it is durable. |

### status-projector

Keeps the newest status report of every agent.

Carries [every service](#every-service), [every backbone client](#every-backbone-client) and [every backbone reader](#every-backbone-reader).

Readiness: `backbone`, `backbone-access`, `status-store`.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_statusstore_reports_total` | counter | `outcome` | Status reports by what the status projector did with them. |
| `seagull_statusstore_report_conditions_total` | counter | `condition` | Status reports folded into the newest of their agent, by the condition the agent said it was in. |
| `seagull_statusstore_refusals_total` | counter | `reason` | Records that were not status reports this build could store, by why. |
| `seagull_statusstore_batches_total` | counter | `outcome` | Batches of status reports by whether they became durable or had to be retried. |
| `seagull_statusstore_batch_records` | histogram | — | Records carried by a batch handed to the status projector. |
| `seagull_statusstore_write_duration_seconds` | histogram | — | Time spent making a batch of status reports durable in the store. |

How it fails, and what says so: as the event writer, with `status-store`; while
it is behind, how fresh an agent's liveness reads is behind by as much.

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `status_projector_configured` | info | `topic`, `quarantine_topic`, `group`, `batch_records`, `store_database` | The topic, group, quarantine, store and batch size the status projector started with. |
| `status_quarantined` | warn | `reason`, `detail`, `partition`, `offset` | A record the status projector could not store, once the quarantine topic took it, by why and by the position it was read from; its payload is not logged. |
| `status_batch_not_durable` | error | `attempt`, `reports`, `refused`, `retry_in`, `error` | The store or the quarantine did not take a batch: it is written again after `retry_in`, which doubles up to its bound, and nothing is committed until it is durable. |

### assessment-projector

Keeps the newest assessment of every check an agent runs.

Carries [every service](#every-service), [every backbone client](#every-backbone-client) and [every backbone reader](#every-backbone-reader).

Readiness: `backbone`, `backbone-access`, `assessment-store`.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_assessmentstore_assessments_total` | counter | `outcome` | Assessments by what the assessment projector did with them. |
| `seagull_assessmentstore_results_total` | counter | `outcome` | Results of stored assessments, by what the check found. |
| `seagull_assessmentstore_refusals_total` | counter | `reason` | Records that were not assessments this build could store, by why. |
| `seagull_assessmentstore_batches_total` | counter | `outcome` | Batches of assessments by whether they became durable or had to be retried. |
| `seagull_assessmentstore_batch_records` | histogram | — | Records carried by a batch handed to the assessment projector. |
| `seagull_assessmentstore_write_duration_seconds` | histogram | — | Time spent making a batch of assessments durable in the store. |

How it fails, and what says so: as the event writer, with `assessment-store`.

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `assessment_projector_configured` | info | `topic`, `quarantine_topic`, `group`, `batch_records`, `store_database` | The topic, group, quarantine, store and batch size the assessment projector started with. |
| `assessment_quarantined` | warn | `reason`, `detail`, `partition`, `offset` | A record the assessment projector could not store, once the quarantine topic took it, by why and by the position it was read from; its payload is not logged. |
| `assessment_batch_not_durable` | error | `attempt`, `assessments`, `refused`, `retry_in`, `error` | The store or the quarantine did not take a batch: it is written again after `retry_in`, which doubles up to its bound, and nothing is committed until it is durable. |

### fleet-judge

Judges the fleet from the status log, the agent log and the gateways' beacons:
silence, copied installations, shared identities and replaced certificates.

Carries [every service](#every-service) and [every backbone client](#every-backbone-client).

Readiness: `backbone`, `backbone-access`.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_fleetjudge_agents` | gauge | — | Agents the judge holds the newest report of. |
| `seagull_fleetjudge_listening` | gauge | — | Whether the judge confirmed it reads the end of the status log while a gateway admits, which is when it judges silence. |
| `seagull_fleetjudge_serving_gateways` | gauge | — | Gateways whose newest beacon said they admit, within three of their intervals. |
| `seagull_fleetjudge_status_behind_records` | gauge | — | Records of the status log the judge had not read when it last asked. |
| `seagull_fleetjudge_unpublished_decisions` | gauge | — | Decisions the backbone has not taken yet, published again at every sweep. |
| `seagull_fleetjudge_open_findings` | gauge | `kind` | Findings this judge holds open, by kind. |
| `seagull_fleetjudge_decisions_total` | counter | `kind`, `state` | Decisions the backbone took, by the kind of finding and where it stood. |
| `seagull_fleetjudge_refused_records_total` | counter | `log` | Records the judge could not read, by the log they came from. |
| `seagull_fleetjudge_agents_refused_total` | counter | — | Reports of agents beyond the judge's ceiling, which stops it judging silence until it is raised. |
| `seagull_fleetjudge_findings_not_opened_total` | counter | `kind` | Episodes not opened because their agent already held four open findings of their kind, all answered at once by the operator answering the agent. |
| `seagull_fleetjudge_refusals_total` | counter | `outcome` | Refusals of a replaced certificate the gateways published, by whether they were evidence of the certificate in force or of an episode already over. |

How it fails, and what says so: while `seagull_fleetjudge_listening` is `0` the
judge judges no silence, because no gateway admits or it is behind the status
log by `seagull_fleetjudge_status_behind_records`; a fleet past its ceiling stops
it too, counted by `seagull_fleetjudge_agents_refused_total`; what the backbone
did not take waits in `seagull_fleetjudge_unpublished_decisions`.

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `fleet_judge_configured` | info | `status_topic`, `agents_topic`, `gateways_topic`, `findings_topic`, `refusals_topic`, `interval`, `stale_after`, `max_agents` | The logs the judge reads and writes, how often it sweeps, when an agent counts as silent, and how many agents it holds. |
| `fleet_judge_listening` | info | `serving_gateways` | The judge reads the end of the status log while a gateway admits, so it judges silence again. |
| `fleet_judge_not_listening` | warn | `reason`, `behind` | The judge stopped judging silence: no gateway admits (`no_gateway_admits`), the fleet is past its ceiling (`over_capacity`), or it cannot read the status log (`status_unreadable`) or is `behind` it (`status_behind`). |
| `agent_finding_decided` | info | `agent_id`, `kind`, `state`, `finding_id` | The backbone took a decision about an agent: the kind of finding and where it stands. |
| `agent_findings_unpublished` | warn | `decisions`, `error` | The backbone did not take the judge's decisions; they wait and are published again at the next sweep, or, once the judge is stopping, until three quarters of `SEAGULL_SHUTDOWN_TIMEOUT` have passed. |

### agent-finding-writer

Stores the findings about agents the fleet judge and the control plane decide.

Carries [every service](#every-service), [every backbone client](#every-backbone-client) and [every backbone reader](#every-backbone-reader).

Readiness: `backbone`, `backbone-access`, `agent-finding-store`.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_agentfindingstore_decisions_total` | counter | `outcome` | Decisions about agent findings by what the writer did with them. |
| `seagull_agentfindingstore_stored_decisions_total` | counter | `kind`, `state` | Decisions about agent findings the writer stored, by the kind of finding and where it stood. |
| `seagull_agentfindingstore_refusals_total` | counter | `reason` | Records that were not agent finding decisions this build could store, by why. |
| `seagull_agentfindingstore_batches_total` | counter | `outcome` | Batches of agent finding decisions by whether they became durable or had to be retried. |
| `seagull_agentfindingstore_batch_records` | histogram | — | Records carried by a batch handed to the agent finding writer. |
| `seagull_agentfindingstore_write_duration_seconds` | histogram | — | Time spent making a batch of agent finding decisions durable in the store. |

How it fails, and what says so: as the event writer, with `agent-finding-store`.

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `agent_finding_writer_configured` | info | `topic`, `quarantine_topic`, `group`, `batch_records`, `store_database` | The topic, group, quarantine, store and batch size the agent finding writer started with. |
| `agent_finding_quarantined` | warn | `reason`, `detail`, `partition`, `offset` | A record the agent finding writer could not store, once the quarantine topic took it, by why and by the position it was read from; its payload is not logged. |
| `agent_finding_batch_not_durable` | error | `attempt`, `decisions`, `refused`, `retry_in`, `error` | The store or the quarantine did not take a batch: it is written again after `retry_in`, which doubles up to its bound, and nothing is committed until it is durable. |

### audit-writer

Chains `security.audit` into one trail per tenant, seals checkpoints, verifies
the chains and prunes what is past retention
([ADR 62](decisions/0062-the-audit-trail-is-a-chain-per-tenant-made-from-a-topic-by-its-one-writer.md)).

Carries [every service](#every-service), [every backbone client](#every-backbone-client) and [every backbone reader](#every-backbone-reader).

Readiness: `backbone`, `backbone-access`, `audit-store`.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_auditstore_events_total` | counter | `outcome` | Audit records by what the writer did with them: chained, replayed or duplicate (already on their chain), or quarantined. |
| `seagull_auditstore_refusals_total` | counter | `reason` | Audit records the writer could not chain, by why. |
| `seagull_auditstore_batches_total` | counter | `outcome` | Batches of audit records by whether they became durable or had to be retried. |
| `seagull_auditstore_checkpoints_total` | counter | — | Checkpoints the writer sealed, one for each chain a batch moved. |
| `seagull_auditstore_verifications_total` | counter | `outcome` | Audit chains the keeper verified, by verdict: intact, broken, or failed when the store could not be read. |
| `seagull_auditstore_broken_chains` | gauge | — | Audit chains the keeper's last pass found broken. Anything above zero is evidence the trail was altered. |
| `seagull_auditstore_pruned_ranges_total` | counter | — | Checkpoints the keeper sealed to prune a verified chain through a range past its retention. |
| `seagull_auditstore_pruned_entries_total` | counter | — | Audit entries the keeper removed past their retention, each range sealed as pruned before it was removed. |
| `seagull_auditstore_batch_records` | histogram | — | Records carried by a batch handed to the audit writer. |
| `seagull_auditstore_write_duration_seconds` | histogram | — | Time spent appending a batch of audit entries to the store. |

How it fails, and what says so: `seagull_auditstore_broken_chains` above zero is
evidence the trail was altered; a chain the store holds behind or apart from its
newest checkpoint lost entries the writer signed for and is never extended, so
its batch is retried, counted as `seagull_auditstore_batches_total{outcome="diverged"}`,
and the lag grows; otherwise as the event writer, with `audit-store`.

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `audit_writer_configured` | info | `topic`, `quarantine_topic`, `group`, `batch_records`, `store_database`, `signing_key_id`, `retention`, `verify_interval` | The topic, group, quarantine, store and batch size the writer started with, the key it signs checkpoints with, how often it verifies the chains, and how long it keeps them. |
| `audit_record_quarantined` | warn | `reason`, `detail`, `partition`, `offset` | An audit record the writer could not chain, once the quarantine topic took it, by why and by the position it was read from. |
| `audit_batch_not_durable` | error | `attempt`, `events`, `refused`, `retry_in`, `error` | The store did not take a batch, or a chain stands apart from its newest checkpoint: the batch is decided again from what the store holds after `retry_in`, and nothing is committed until it is durable. |
| `audit_chain_broken` | error | `chain`, `broken_at`, `cause`, `pruned_through` | A chain failed verification at `broken_at`, for `cause`: evidence the trail was altered. |
| `audit_chain_unverified` | error | `chain`, `error` | A chain could not be verified on this pass: the store could not be read through it, or it was pruned under every attempt. |
| `audit_chains_unread` | error | `error` | The keeper could not list the chains, so it verified none on this pass. |
| `audit_range_sealed` | info | `chain`, `pruned_through`, `sequence` | The keeper sealed a verified chain as pruned through an entry past its retention; the entries are removed at a later pass. |
| `audit_chain_pruned` | info | `chain`, `through`, `entries` | The keeper removed the entries of a chain through a range sealed as pruned. |
| `audit_chain_not_pruned` | error | `chain`, `error` | A verified chain could not be sealed or pruned past its retention; it is tried again at the next pass. |

### advisory-importer

Follows the vulnerability feeds a deployment names and publishes what they list
to `security.advisories`: the one process that reaches the internet, holding no
store.

Carries [every service](#every-service) and [every backbone client](#every-backbone-client).

Readiness: `backbone`, `backbone-access`.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_advisoryfeed_syncs_total` | counter | `feed`, `outcome` | Attempts to follow a feed, by whether they read everything it listed. |
| `seagull_advisoryfeed_advisories_total` | counter | `feed`, `outcome` | Records a feed listed as changed, by what the importer made of them. |
| `seagull_advisoryfeed_checked_timestamp_seconds` | gauge | `feed` | When the importer last asked a feed what it lists. |
| `seagull_advisoryfeed_synced_timestamp_seconds` | gauge | `feed` | When the platform last held everything a feed listed: how old its copy of the feed is. |
| `seagull_advisoryfeed_newest_listed_timestamp_seconds` | gauge | `feed` | The newest change a feed itself lists: how current the feed is. |
| `seagull_advisoryfeed_held_advisories` | gauge | `feed` | Advisories the platform holds from a feed. |
| `seagull_advisoryfeed_owed_advisories` | gauge | `feed` | Records the attempt in progress still has to read from a feed, and none once it is over. |
| `seagull_advisoryfeed_sync_duration_seconds` | histogram | `feed` | Time one attempt to follow a feed took. |

How it fails, and what says so: a feed that cannot be reached leaves
`seagull_advisoryfeed_synced_timestamp_seconds` where it was while
`seagull_advisoryfeed_checked_timestamp_seconds` moves on, and the platform's
copy of that feed stays exactly as fresh as it was; the matcher refuses to close
anything on intelligence older than `SEAGULL_VULNERABILITY_MATCHER_FRESHNESS`.

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `advisory_importer_configured` | info | `topic`, `export`, `feeds`, `interval`, `concurrency` | The feeds the importer follows, where it reads them, how often and with how many readers, and the topic it publishes to. |
| `advisory_record_unreadable` | warn | `offset`, `error` | A record the importer published before could not be read back at startup; the advisory it held is asked for again. |
| `advisory_feed_reading` | info | `feed`, `read`, `owed`, `published`, `refused` | How far the importer is through a feed, every thousand records: read, owed, published and refused so far. |
| `advisory_feed_followed` | info | `feed`, `outcome`, `listed`, `held`, `published`, `refused`, `failure` | An attempt to follow a feed ended: whether it read everything listed, what it published and refused, how many advisories the platform holds from the feed, and why it stopped when it did not finish. |
| `advisory_refused` | warn | `feed`, `advisory`, `reason` | An advisory the importer would not publish, and why. |
| `advisory_feed_sync_not_published` | error | `feed`, `error` | The backbone did not take the record of an attempt to follow a feed, which is how the stores learn how fresh the feed is. |

### advisory-writer

Stores `security.advisories` in the vulnerability intelligence store.

Carries [every service](#every-service), [every backbone client](#every-backbone-client) and [every backbone reader](#every-backbone-reader).

Readiness: `backbone`, `backbone-access`, `advisory-store`.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_advisorystore_records_total` | counter | `outcome` | Advisory records by what the writer did with them. |
| `seagull_advisorystore_rows_total` | counter | `table` | Rows written, by the table they were written to. |
| `seagull_advisorystore_refusals_total` | counter | `reason` | Records that were not advisories this build could store, by why. |
| `seagull_advisorystore_batches_total` | counter | `outcome` | Batches of records by whether they became durable or had to be retried. |
| `seagull_advisorystore_batch_records` | histogram | — | Records carried by a batch handed to the advisory writer. |
| `seagull_advisorystore_write_duration_seconds` | histogram | — | Time spent making a batch of advisories durable in the store. |

How it fails, and what says so: as the event writer, with `advisory-store`; the
first reading of a large feed is a burst its lag shows and works off.

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `advisory_writer_configured` | info | `topic`, `quarantine_topic`, `group`, `batch_records`, `store_database` | The topic, group, quarantine, store and batch size the advisory writer started with. |
| `advisory_quarantined` | warn | `reason`, `detail`, `partition`, `offset` | A record the advisory writer could not store, once the quarantine topic took it, by why and by the position it was read from; its payload is not logged. |
| `advisory_batch_not_durable` | error | `attempt`, `advisories`, `affected`, `syncs`, `refused`, `retry_in`, `error` | The store or the quarantine did not take a batch: it is written again after `retry_in`, which doubles up to its bound, and nothing is committed until it is durable. |

### vulnerability-matcher

Decides which assets are vulnerable from the inventory and the advisories, and
publishes its decisions about findings.

Carries [every service](#every-service), [every backbone client](#every-backbone-client) and [every backbone reader](#every-backbone-reader).

Readiness: `backbone`, `backbone-access`, `matching-store`.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_matching_triggers_total` | counter | `kind`, `outcome` | Records read from the inventory and advisory streams, by what the matcher did with them. |
| `seagull_matching_assessments_total` | counter | `scope`, `outcome` | Evaluations of an asset, by what they covered and what came of them. |
| `seagull_matching_decisions_total` | counter | `state` | Decisions about findings published, by the state they decided. |
| `seagull_matching_batches_total` | counter | `outcome` | Batches of triggers by whether their decisions were published or had to be decided again. |
| `seagull_matching_batch_records` | histogram | — | Records carried by a batch handed to the matcher. |
| `seagull_matching_settle_seconds` | histogram | `owner` | Time the matcher waited for the owner of a store to have stored what a batch is about. |

How it fails, and what says so: a store owner that is behind makes the matcher
wait, shown by `seagull_matching_settle_seconds` by owner; a batch whose decisions
the backbone did not take is decided again.

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `vulnerability_matcher_configured` | info | `inventory_topic`, `advisory_topic`, `finding_topic`, `group`, `batch_records`, `freshness`, `store_database` | The streams the matcher reads, the topic it publishes to, the store it decides from, and the oldest intelligence it closes a finding on. |
| `owner_not_settled` | warn | `group`, `topic`, `waited` | The matcher has waited more than thirty seconds for the owner of a store to have stored what a batch is about, and goes on waiting. |
| `finding_batch_not_published` | error | `attempt`, `records`, `retry_in`, `error` | A batch's decisions could not be made or published: the batch is decided again after `retry_in`, and nothing is committed until they are. |

### finding-writer

Stores the matcher's decisions about findings.

Carries [every service](#every-service), [every backbone client](#every-backbone-client) and [every backbone reader](#every-backbone-reader).

Readiness: `backbone`, `backbone-access`, `finding-store`.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_findingstore_records_total` | counter | `outcome` | Finding records by what the finding writer did with them. |
| `seagull_findingstore_findings_total` | counter | `state` | Decisions about findings made durable, by the state they decided. |
| `seagull_findingstore_assessments_total` | counter | `scope` | Evaluations of an asset made durable, by what they covered. |
| `seagull_findingstore_refusals_total` | counter | `reason` | Records that were not findings this build could store, by why. |
| `seagull_findingstore_batches_total` | counter | `outcome` | Batches of finding records by whether they became durable or had to be retried. |
| `seagull_findingstore_batch_records` | histogram | — | Records carried by a batch handed to the finding writer. |
| `seagull_findingstore_write_duration_seconds` | histogram | — | Time spent making a batch of findings durable in the store. |

How it fails, and what says so: as the event writer, with `finding-store`.

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `finding_writer_configured` | info | `topic`, `quarantine_topic`, `group`, `batch_records`, `store_database` | The topic, group, quarantine, store and batch size the finding writer started with. |
| `finding_quarantined` | warn | `reason`, `detail`, `partition`, `offset` | A record the finding writer could not store, once the quarantine topic took it, by why and by the position it was read from; its payload is not logged. |
| `finding_batch_not_durable` | error | `attempt`, `findings`, `assessments`, `refused`, `retry_in`, `error` | The store or the quarantine did not take a batch: it is written again after `retry_in`, which doubles up to its bound, and nothing is committed until it is durable. |

## Jobs

A job runs once, applies what it owns and exits. It exports nothing and reports
no readiness: its exit status says whether it finished, and its log lines say
what it changed.

### backbone-migrator

Applies the backbone's topology and its principals and grants
([ADR 60](decisions/0060-a-component-reaches-the-backbone-as-itself-and-is-held-to-its-grant.md)).

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `backbone_topology_changed` | info | `change` | A change the job made to a topic, one line each, written even when a later one fails. |
| `backbone_topology_current` | info | `events_topic`, `quarantine_topic`, `detections_topic`, `changes` | The backbone holds the topology, after the changes counted. |
| `backbone_durability` | info, warn | `durability`, `replicas`, `min_in_sync_replicas`, `acknowledged_by` | What an acknowledgement of the backbone is worth on the weakest topic of the topology, as declared: `warn` when the topology is declared for development or fewer than two replicas hold a record once it is acknowledged. |
| `backbone_principals_not_applied` | warn | `reason` | The backbone authenticates nobody, so no principal and no grant was applied. |
| `backbone_principals_changed` | info | `change` | A change the job made to a principal or a grant, one line each, written even when a later one fails. |
| `backbone_principals_current` | info | `components`, `changes` | Every component's principal and grant is in place, after the changes counted. |

### store-migrator

Applies the telemetry store's schema and makes the store's users
([ADR 61](decisions/0061-a-component-reaches-the-store-as-itself-and-is-held-to-its-grant.md)).

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `migration_applied` | info | `migration` | A migration the job applied and recorded, one line each, written even when a later one fails. |
| `table_rebuild_started` | info | `table`, `engine`, `sorting_key` | A table is rebuilt to the engine and sorting key a migration declares, copied partition by partition beside it. |
| `table_rebuild_partition_copied` | info | `table`, `partition` | A partition of the table was copied into its rebuild. |
| `table_rebuild_exchanged` | info | `table` | The rebuild took the table's name, and the old table the rebuild's. |
| `table_rebuild_finished` | info | `table`, `copied_again_after_block` | What reached the old table during the copy, past the block named, was copied into the rebuild, and the old table was dropped. |
| `store_schema_current` | info | `database`, `applied` | The store holds the schema, after the migrations counted. |
| `store_principals_changed` | info | `change` | A change the job made to a user or a grant, one line each, written even when a later one fails. |
| `store_principals_current` | info | `database`, `components`, `changes` | Every component's user and grant is in place, after the changes counted. |

### control-migrator

Applies the control plane's PostgreSQL schema.

Logs:

| Event | Level | Fields | Says |
| --- | --- | --- | --- |
| `migration_applied` | info | `migration` | A migration the job applied and recorded, one line each, written even when a later one fails. |
| `control_store_schema_current` | info | `database`, `applied` | PostgreSQL holds the schema, after the migrations counted. |

## Objectives

What the platform holds itself to over 28 days, read from the signals above by
the rules in `deploy/prometheus/objectives.yml`, each of which fires in a test
there.

An objective that is a share alerts on how fast it spends its budget, the part
of what it measures allowed to miss: `critical` once the last hour and the last
five minutes both spend it more than 14.4 times as fast as 28 days allow, which
empties it in under two days, and `warning` once the last six hours and the last
thirty minutes both spend it more than six times as fast, which empties it in
under five. The short window ends the alert soon after what caused it ends. An
objective that is a bound alerts once its gauge has stayed past it for a quarter
of an hour, the roster's for a minute.

| Objective | Held to | Read from | Alert |
| --- | --- | --- | --- |
| Ingest acknowledgement | 99.9% of the event batches a gateway tries to make durable are acknowledged within 1 s | `seagull_ingest_publish_duration_seconds` within 1 s, of the batches `seagull_ingest_batches_total` counts `accepted` or `unavailable` | `SeagullIngestAcknowledgementLate` |
| Event to detection | 99% of events are decided, and what was decided is durable on `security.detections`, within 30 s of the gateway publishing them | `seagull_backbone_record_delay_seconds` of `analysis-engine` on `security.events.raw` | `SeagullDetectionLate` |
| Detection to alert | 99% of detections are taken by the alert writer, what they raised durable in PostgreSQL, within 30 s of the engine publishing them | `seagull_backbone_record_delay_seconds` of `alert-writer` on `security.detections` | `SeagullAlertLate` |
| Quarantine | 99.9% of the records a reader reads are processed, not quarantined | `seagull_backbone_records_quarantined_total` of `seagull_backbone_records_fetched_total`, by reader and topic | `SeagullRecordsQuarantined` |
| Reader lag | No reader holds a record it has not committed for longer than 5 min (`warning`) or 30 min (`critical`) | `seagull_backbone_consumer_lag_seconds`, by reader and topic, so a partition moving between replicas is one alert; a topic no replica of a reader holds a partition of has no lag, and is reported once none has for 5 min or 30 min, by `seagull_backbone_partitions_held` | `SeagullBackboneReaderBehind`, `SeagullBackboneTopicUnread` |
| Roster | No gateway goes longer than its bound without confirming its roster | `seagull_ingest_roster_confirmed_age_seconds` past `seagull_ingest_roster_stale_after_seconds`, for a minute | `SeagullAgentRosterStale` |
| Feed freshness | The platform's copy of every feed is younger than 6 h (`warning`) and 24 h (`critical`); the matcher refuses to close anything on one older than 48 h | `seagull_advisoryfeed_synced_timestamp_seconds`; a feed never held whole has no age, and is reported once it has been asked for 6 h or 24 h | `SeagullAdvisoryFeedStale`, `SeagullAdvisoryFeedNeverSynced` |

A batch the backbone did not take counts against the acknowledgement: its agent
was answered `503` and sends it again, so it is acknowledged late, and a backbone
that takes nothing would otherwise leave the objective nothing to time and
nothing to say.

The rules hold three things a deployment keeps to, and an estate that changes
one edits the rules with it:

- each service is scraped under a `job` named after it, as its section above is;
- each topic carries the name [the topology](configuration.md#the-backbone-topology)
  gives it by default;
- a threshold on a histogram is one of its bucket bounds, written as Prometheus 3
  stores it: `le="1.0"`, since `le="1"` selects nothing, and a histogram knows
  nothing between two bounds.

`tests/architecture` refuses a rule that reads a signal this document does not
declare, a label the signal does not carry, a service or a topic that does not
exist, or a bound the histogram does not have; a rate recorded under the name
of one window that reads another; and an alert no test sees fire or this
document does not name.

## Scraping and dashboards

`deploy/prometheus/prometheus.yml` scrapes every service under a `job` named
after it, at its operational listener, and loads every rule file beside it. The
scraper adds `up` to each target, and Prometheus records the alerts in force as
`ALERTS`; the rules and the dashboards read both beside the signals above.

Grafana reads that Prometheus and is provisioned from `deploy/grafana` with two
kinds of dashboard. `Objectives`, written by hand, shows how fast each objective
spends its budget, the processes up, the alerts firing and what flows through
the pipeline. Every service has a dashboard of its own, drawn from this document
by `make record-dashboards`: what its section says, then a panel for every
signal it carries, under the set the signal belongs to. `tests/architecture`
refuses a dashboard that reads what a rule could not, and a service's dashboard
that is not what this document draws.

In the development stack both run under the `observability` profile, which
`make up` leaves out: `make observability` starts them beside the stack, with
Prometheus on `127.0.0.1:9090` and Grafana on `127.0.0.1:3000`
(`SEAGULL_PROMETHEUS_PUBLISH` and `SEAGULL_GRAFANA_PUBLISH` move them), where
`admin` signs in with the password `make observability` writes into
`.local/observability/grafana-admin`. Prometheus scrapes on `operations`, the one
network it shares with the services, which no store and no broker joins, and
keeps 30 days so an objective can be read over its 28; Grafana reaches
Prometheus alone and keeps nothing between starts, everything it shows being
provisioned from the repository.

## Tracing

No process starts or carries a trace. An objective measures from an instant a
record already carries, its publication, to the moment its reader made durable
what it did with it, read as a histogram, and a request is followed from its log
lines to the audit record of what it changed or asked by its `request_id`. A
trace context in every record's headers would be paid by every record to answer
what those instants answer. When that is asked again is in
[ADR 64](decisions/0064-every-process-owes-the-signals-and-the-log-lines-its-contract-declares.md).
