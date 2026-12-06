# Operational signals

Every long-running process answers three questions on its operational listener
(`SEAGULL_OPS_ADDRESS`, loopback unless a deployment says otherwise, see
[the configuration](configuration.md#shared-by-every-process)): `/healthz`, which
answers while the process runs and probes nothing; `/readyz`, which answers `ok`
only while every check named below passes, and `draining` once the process is
stopping; and `/metrics`, the signals named below, in the Prometheus exposition
format.

This document is the contract for the last two. `tests/architecture` reads from
the source what every executable exports and which readiness checks it reports,
and refuses this document when the two differ either way. A signal is added,
renamed or relabelled here in the change that does it in the code.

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
| `movement` | whether a partition was assigned to the reader or revoked from it |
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

## Shared signals

### Every service

The skeleton every long-running process is built on
([ADR 4](decisions/0004-one-process-skeleton.md)). A process that is down is
`up == 0` to the scraper, and `SeagullProcessDown` fires once it has been for
five minutes; one that restarts in a loop shows a `process_start_time_seconds`
that keeps moving, and `SeagullProcessRestarting` fires once it has moved three
times in a quarter of an hour.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_build_info` | gauge | `service`, `version`, `revision`, `modified`, `go_version` | Identity of the running binary. |
| `seagull_http_requests_total` | counter | `route`, `method`, `status_class` | HTTP requests served, by route and status class, the operational listener's among them. |
| `seagull_http_request_duration_seconds` | histogram | `route` | Time spent serving an HTTP request, by route. |
| `seagull_http_handler_panics_total` | counter | `route` | Handlers that terminated with a panic; the request was answered 500 and the process went on. |
| `go_*` | collector | — | The Go runtime: goroutines, heap, garbage collection, scheduler. |
| `process_*` | collector | — | The process: CPU, resident memory, open and maximum descriptors, start time. |

### Every backbone client

Every process that reaches the backbone, as itself and held to its grant
([ADR 60](decisions/0060-a-component-reaches-the-backbone-as-itself-and-is-held-to-its-grant.md)).
While the backbone refuses it, `backbone-access` fails its readiness and the
denials say whether the backbone refused who the process is or what it asked for.
Refusals that go on for five minutes fire `SeagullBackboneAccessDenied`: a
reader refused its group or its topic fetches nothing, so nothing else says so.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_backbone_denials_total` | counter | `reason` | Connections, requests and records the backbone refused this process, by whether it refused who the process is (`authentication`) or what it asked for (`authorization`). |
| `seagull_backbone_acknowledging_replicas` | gauge | — | Fewest replicas that hold a record once the backbone acknowledges it, as declared and verified at startup. |

### Every backbone reader

Every process that reads a topic in a consumer group and commits its position
only once what it did with a batch is durable. A reader that cannot make a batch
durable retries it and does not commit, so its lag in records grows; one the
backbone cannot serve counts fetch errors and fails its `backbone` readiness; a
refused commit means the batch is delivered again, which every reader is built
to take. A reader is handed partitions and gives them back as replicas come and
go.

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
partition says the reader caught up; a reader that cannot fetch at all says so
by its fetch errors and its lag in records.

| Signal | Type | Labels | Says |
| --- | --- | --- | --- |
| `seagull_backbone_records_fetched_total` | counter | `topic` | Records fetched from the backbone; a record delivered again is counted again. |
| `seagull_backbone_records_quarantined_total` | counter | `topic` | Records this reader could not process and the quarantine took, by the topic they were read from; a record delivered again and refused again is counted again. |
| `seagull_backbone_record_delay_seconds` | histogram | `topic` | Time from a record's publication to this reader committing what it did with it, by topic; records read back to rebuild state are not timed. |
| `seagull_backbone_fetch_errors_total` | counter | `topic`, `partition` | Failed fetches, by topic and partition. |
| `seagull_backbone_commit_errors_total` | counter | — | Refused attempts to advance the group position. |
| `seagull_backbone_consumer_lag_records` | gauge | `topic`, `partition` | Records between the committed processing position and the end of the partition. |
| `seagull_backbone_consumer_lag_seconds` | gauge | `topic`, `partition` | Age of the oldest record this reader fetched and has not committed, by topic and partition; zero once it reached the end of the partition. |
| `seagull_backbone_consumer_lag_refresh_errors_total` | counter | `topic` | Failed attempts to refresh partition end offsets. |
| `seagull_backbone_partitions_held` | gauge | `topic` | Partitions of the topic this reader is currently assigned. |
| `seagull_backbone_partitions_moved_total` | counter | `topic`, `movement` | Partitions this reader took from its group or gave back to it. |
| `seagull_backbone_state_rebuild_partitions_total` | counter | `topic` | Partitions read back from an earlier position so what a rule remembers could be rebuilt. |
| `seagull_backbone_state_rebuild_records_total` | counter | `topic` | Records a rebuild put back in front of the reader. |
| `seagull_backbone_state_rebuild_incomplete_total` | counter | `topic`, `partition` | Partitions whose rebuild could not reach the start of their window, because the topic no longer holds it. |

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

- The backbone does not take a batch: the agent is answered
  `503 backbone_unavailable` and keeps its copy,
  `seagull_ingest_batches_total{outcome="unavailable"}` (and its inventory, status
  and assessment twins) grows, the `batch_not_durable` log line names the batch,
  and `backbone` fails its readiness while the backbone cannot be reached.
- The roster cannot be confirmed: every batch is answered `503 roster_stale` once
  `seagull_ingest_roster_confirmed_age_seconds` passes
  `seagull_ingest_roster_stale_after_seconds`, counted among the rejections by
  that reason; `SeagullAgentRosterStale` fires.
- The gateway is full: `503 gateway_at_capacity`, counted among the rejections by
  that reason, with the in-flight bytes or requests at their ceiling.
- Agents send what cannot be admitted: the rejections by reason.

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
counted by reason.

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

## Jobs

A job runs once, applies what it owns and exits. It exports nothing and reports
no readiness: its exit status says whether it finished, and its log lines say
what it changed.

### backbone-migrator

Applies the backbone's topology and its principals and grants
([ADR 60](decisions/0060-a-component-reaches-the-backbone-as-itself-and-is-held-to-its-grant.md)).

### store-migrator

Applies the telemetry store's schema and makes the store's users
([ADR 61](decisions/0061-a-component-reaches-the-store-as-itself-and-is-held-to-its-grant.md)).

### control-migrator

Applies the control plane's PostgreSQL schema.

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
| Reader lag | No reader holds a record it has not committed for longer than 5 min (`warning`) or 30 min (`critical`) | `seagull_backbone_consumer_lag_seconds`, by reader and topic, so a partition moving between replicas is one alert | `SeagullBackboneReaderBehind` |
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
