# Configuration and operational reference

Every setting each process reads, the acknowledgement contract an agent depends
on, the topic topology, and the shape of the telemetry store. The reasoning
behind these choices lives in [the decision records](decisions); this file is
what to reach for when running the platform.

## Configuration

Every setting is an environment variable. An empty value counts as unset,
because Compose renders unset variables as empty strings. Any variable can be
read from a file instead by adding the `_FILE` suffix, which is how secrets
reach a container without going through the environment.

Startup reports every configuration problem at once and then exits:

```text
ingest-gateway: invalid configuration: SEAGULL_BACKBONE_BROKERS: is required
SEAGULL_GATEWAY_AGENT_CA: is required
SEAGULL_GATEWAY_TLS_CERT: is required
SEAGULL_GATEWAY_TLS_KEY: is required
```

### Shared by every process

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |
| `SEAGULL_LOG_FORMAT` | `json` | `json` or `text` |
| `SEAGULL_OPS_ADDRESS` | `127.0.0.1:9100` | where `/healthz`, `/readyz` and `/metrics` listen |
| `SEAGULL_SHUTDOWN_TIMEOUT` | `20s` | how long a graceful stop may take |
| `SEAGULL_READINESS_CACHE` | `5s` | how long a readiness verdict is reused |
| `SEAGULL_READINESS_TIMEOUT` | `2s` | budget for a single readiness check |

The operational listener binds to loopback unless a deployment says otherwise.
A container that needs to be scraped sets `SEAGULL_OPS_ADDRESS` explicitly, so
exposing metrics and readiness is always a visible decision.

What each process reports ready on and exports there, the lines it writes at
each level, and the objectives the platform is held to are in
[the signal contract](observability.md).

### ingest-gateway

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_GATEWAY_ADDRESS` | `0.0.0.0:8443` | the mutual TLS listener agents connect to |
| `SEAGULL_GATEWAY_TLS_CERT` | required | server certificate |
| `SEAGULL_GATEWAY_TLS_KEY` | required | server private key |
| `SEAGULL_GATEWAY_AGENT_CA` | required | authority that agent certificates must chain to |
| `SEAGULL_GATEWAY_MAX_BODY` | `8MiB` | ceiling on a batch body, counted as it is read |
| `SEAGULL_GATEWAY_MAX_INFLIGHT_BYTES` | `128MiB` | what the requests in flight hold at once across every caller: each body and what decoding it allocates, weighed before it is decoded; it also bounds what each stream's backbone client holds of what agents sent, since a batch answered `503` at the publish budget outlives its request |
| `SEAGULL_GATEWAY_MAX_INFLIGHT_REQUESTS` | `512` | requests held at once across every caller |
| `SEAGULL_GATEWAY_MAX_EVENTS_PER_BATCH` | `1000` | ceiling on events in one batch |
| `SEAGULL_GATEWAY_MAX_RECORDS_PER_BATCH` | `64` | ceiling on inventory records in one batch, alongside the contract's 20,000 items |
| `SEAGULL_GATEWAY_MAX_REPORTS_PER_BATCH` | `16` | ceiling on status reports in one batch, at most the contract's 16 |
| `SEAGULL_GATEWAY_MAX_ASSESSMENTS_PER_BATCH` | `16` | ceiling on assessments in one batch, at most the contract's 16 |
| `SEAGULL_GATEWAY_PUBLISH_TIMEOUT` | `10s` | budget for making a batch durable, kept whether a broker refuses it, holds it unanswered or is gone: a batch answered `503` at the budget may still land, and the agent's resend lands it again |
| `SEAGULL_GATEWAY_RATE_PER_SECOND` | `200` | per-agent batch budget, at least 1; `unlimited` turns the limiter off and is logged as a warning |
| `SEAGULL_GATEWAY_RATE_BURST` | `400` | per-agent burst |
| `SEAGULL_GATEWAY_RATE_TRACKED_AGENTS` | `10000` | how many agents the limiter remembers |
| `SEAGULL_GATEWAY_ID` | `ingest-gateway` | recorded on every admitted event, so at most the 64 bytes the event contract lets it be; a longer one refuses to start |
| `SEAGULL_GATEWAY_START_TIMEOUT` | `30s` | how long it will spend reading the agent roster before it gives up |
| `SEAGULL_GATEWAY_ROSTER_RECORDS` | `500` | admission records read per fetch |
| `SEAGULL_GATEWAY_ROSTER_CHECK_INTERVAL` | `5s` | how often the gateway confirms it holds every decision the agent log holds |
| `SEAGULL_GATEWAY_ROSTER_STALE_AFTER` | `30s` | how long it may go unconfirmed before it answers every batch `503 roster_stale`; at least two check intervals |
| `SEAGULL_GATEWAY_BEACON_INTERVAL` | `5s` | how often it says on `security.gateways` that it serves, and whether it admits (not while its roster is stale); `1s` to `1m`. Its last beacon, as it stops, says it no longer admits ([ADR 56](decisions/0056-a-finding-about-an-agent-is-a-record-of-its-own-judged-only-while-the-platform-listens.md)) |
| `SEAGULL_GATEWAY_REPLACED_CERTIFICATE_TOLERANCE` | `1m` | how long after it learns of a renewal it still admits the certificate the renewal replaced, so a request in flight and a connection busy at that instant finish; `5s` to `10m` ([ADR 58](decisions/0058-a-listener-admits-an-agent-only-on-the-certificate-in-force.md)) |
| `SEAGULL_EVENT_MAX_CLOCK_SKEW` | `5m` | how far ahead of the platform clock an event may be |
| `SEAGULL_EVENT_MAX_AGE` | `168h` | how old an event may be and still be admitted |
| `SEAGULL_INVENTORY_MAX_CLOCK_SKEW` | `5m` | how far ahead of the platform clock a scan may be |
| `SEAGULL_INVENTORY_MAX_AGE` | `720h` | how old a scan may be and still be admitted |
| `SEAGULL_STATUS_MAX_CLOCK_SKEW` | `5m` | how far ahead of the platform clock a status report may be |
| `SEAGULL_STATUS_MAX_AGE` | `168h` | how old a status report may be and still be admitted |
| `SEAGULL_GATEWAY_STATUS_INTERVAL` | `1m` | how often the gateway asks an agent to report its status, between the `10s` and `1h` a report may announce; asked for and never imposed |
| `SEAGULL_ASSESSMENT_MAX_CLOCK_SKEW` | `5m` | how far ahead of the platform clock an assessment may be |
| `SEAGULL_ASSESSMENT_MAX_AGE` | `720h` | how old an assessment may be and still be admitted |

What bounds a batch or a record above — the body, the records a batch carries,
and how old and how far ahead a record may be, per stream — is served to agents as
it is in force, at `GET /v1/descriptor` on this listener, with the contract's own
bounds on a record and its items ([ADR 45](decisions/0045-a-listener-tells-an-agent-what-it-serves-and-decides-nothing-by-it.md)).
The status stream's description also names the interval the gateway asks agents
to report at. A report is still judged against the interval it announces, so an
agent that keeps another one within the bounds is admitted and is not taken for
one gone quiet ([ADR 54](decisions/0054-a-gateway-asks-how-often-to-report-and-the-fleet-is-counted-as-it-is-read.md)).

An agent is admitted only on the certificate its admission record names, and on
the one that certificate replaced for the tolerance above; any other is refused
`403 agent_certificate_replaced`. A certificate valid from no earlier than the one
in force is one the gateway has not heard of yet, because the agent renewed while
the record was on its way, and is answered `503 roster_behind` with `Retry-After`,
so the agent sends again. Every answer to a certificate other than the one in force
closes its connection. A record without a fingerprint, written by a platform older
than the field, admits any certificate of the agent, as before. What it refused it
gathers per agent and publishes every second on `security.agents.refusals`, for the
fleet judge:

```text
seagull_ingest_certificates_total{standing="tolerated|unheard|replaced"}
seagull_ingest_refusals_total{outcome="published|dropped"}
```

The batch ceiling is measured, not chosen. No event in a batch is published until
every event in it has been decoded and validated, so a larger batch is a larger
body that must be fully materialised before one byte reaches the backbone. At a
thousand the gateway sustains 727k events/s with a p99 of 139ms; at ten thousand
it sustains 300k with a p99 of three seconds. `make test-load` is where those
numbers come from.

The gateway serves four streams on one listener: `POST /v1/events`,
`POST /v1/inventory`, `POST /v1/status` and `POST /v1/assessments`, and
`GET /v1/descriptor`, which describes them. They stand behind the same
certificate, the same registry answer, the same rate limiter and the same
capacity bound, so a collector cannot buy a second budget by sending
inventory, a status report or an assessment. Each record is weighed as the
gateway publishes it, once its identity, tenant and reception are stamped: an
inventory record may encode to 4 MiB, and an event, a status report or an
assessment to 960 KiB, which no field bound reaches and only undeclared fields
can. A heavier record is refused by its position with the route's `invalid_*`
code and the field `record`, `event`, `report` or `assessment`, rather than
admitted and then answered `503` for as long as it is sent. A scan may be older than an event
may be, because an asset that was offline for a fortnight sends what it saw while
it was, and so may an assessment, which an agent keeps until the platform holds
it. A status report is admitted on the event window: liveness is measured from
when the platform received a report, never from when the agent says it wrote it.

A body is weighed before it is decoded, for what decoding it would allocate — a
message the struct it becomes, a text its copy, a list element its slot, a field
the contract does not declare its bytes — and the capacity holds the body and
that weight. Decoding allocates 4.8 times an event batch as an agent sends it,
2.7 times a scan of packages, 5.8 times a batch of status reports and 3.7 times
one of assessments, and over a hundred times a body of empty messages, which no
count ceiling above can bound because each is applied once the batch is decoded.
An honest batch is weighed at up to about twice what decoding it allocates. A
body whose weight would not fit in everything the gateway holds is refused as
`413 batch_too_large`, which an agent splits; one that fits, but not beside what
is in flight, is `503 gateway_at_capacity` with `Retry-After`. Publishing holds
an encoded copy of the records until the backbone acknowledges them — 2.85 times
the body of an event batch, about the body for large records — which the
capacity does not count, so a host is sized for it beside this setting. See
[ADR 41](decisions/0041-production-is-the-default-and-development-is-declared.md).

### The backbone, shared by both halves of the data plane and the migrator

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_BACKBONE_BROKERS` | required | comma separated broker addresses |
| `SEAGULL_BACKBONE_EVENTS_TOPIC` | `security.events.raw` | admitted telemetry |
| `SEAGULL_BACKBONE_EVENTS_PARTITIONS` | `12` | how far per-agent ordering spreads |
| `SEAGULL_BACKBONE_EVENTS_RETENTION` | `168h` | how far back a replay can reach |
| `SEAGULL_BACKBONE_QUARANTINE_TOPIC` | `security.events.quarantine` | refused records |
| `SEAGULL_BACKBONE_DETECTIONS_TOPIC` | `security.detections` | what the rules decided |
| `SEAGULL_BACKBONE_DETECTIONS_QUARANTINE_TOPIC` | `security.detections.quarantine` | records the detection writer refused |
| `SEAGULL_BACKBONE_INVENTORY_TOPIC` | `security.inventory.raw` | what an asset was observed to have |
| `SEAGULL_BACKBONE_INVENTORY_PARTITIONS` | `6` | how far per-asset ordering spreads |
| `SEAGULL_BACKBONE_INVENTORY_RETENTION` | `720h` | how far back the projection can be rebuilt |
| `SEAGULL_BACKBONE_INVENTORY_QUARANTINE_TOPIC` | `security.inventory.quarantine` | records the projector refused |
| `SEAGULL_BACKBONE_ADVISORIES_TOPIC` | `security.advisories` | every advisory the platform holds, and the freshness of each feed |
| `SEAGULL_BACKBONE_ADVISORIES_QUARANTINE_TOPIC` | `security.advisories.quarantine` | records the advisory writer refused |
| `SEAGULL_BACKBONE_ADVISORIES_QUARANTINE_PARTITIONS` | `1` | |
| `SEAGULL_BACKBONE_ADVISORIES_QUARANTINE_RETENTION` | `720h` | |
| `SEAGULL_BACKBONE_RULESETS_TOPIC` | `security.rulesets` | published rulesets and the pointer at the one to run |
| `SEAGULL_BACKBONE_STATUS_TOPIC` | `security.agents.status` | the newest status report of every agent |
| `SEAGULL_BACKBONE_STATUS_PARTITIONS` | `3` | how far per-agent ordering spreads |
| `SEAGULL_BACKBONE_STATUS_QUARANTINE_TOPIC` | `security.agents.status.quarantine` | reports the status projector refused |
| `SEAGULL_BACKBONE_STATUS_QUARANTINE_PARTITIONS` | `1` | |
| `SEAGULL_BACKBONE_STATUS_QUARANTINE_RETENTION` | `720h` | |
| `SEAGULL_BACKBONE_ASSESSMENTS_TOPIC` | `security.assessments` | every assessment agents made of their hosts |
| `SEAGULL_BACKBONE_ASSESSMENTS_PARTITIONS` | `3` | how far per-agent ordering spreads |
| `SEAGULL_BACKBONE_ASSESSMENTS_RETENTION` | `720h` | how far back the assessments can be read again |
| `SEAGULL_BACKBONE_ASSESSMENTS_QUARANTINE_TOPIC` | `security.assessments.quarantine` | assessments the assessment projector refused |
| `SEAGULL_BACKBONE_ASSESSMENTS_QUARANTINE_PARTITIONS` | `1` | |
| `SEAGULL_BACKBONE_ASSESSMENTS_QUARANTINE_RETENTION` | `720h` | |
| `SEAGULL_BACKBONE_FINDINGS_TOPIC` | `security.findings` | every decision the vulnerability matcher made, and the assessments it made them in |
| `SEAGULL_BACKBONE_FINDINGS_PARTITIONS` | `6` | how far per-agent ordering spreads |
| `SEAGULL_BACKBONE_FINDINGS_RETENTION` | `720h` | how far back the decisions can be read again |
| `SEAGULL_BACKBONE_FINDINGS_QUARANTINE_TOPIC` | `security.findings.quarantine` | finding records the finding writer refused |
| `SEAGULL_BACKBONE_FINDINGS_QUARANTINE_PARTITIONS` | `1` | |
| `SEAGULL_BACKBONE_FINDINGS_QUARANTINE_RETENTION` | `720h` | |
| `SEAGULL_BACKBONE_AGENT_FINDINGS_TOPIC` | `security.agents.findings` | every decision about a finding the platform made about an agent |
| `SEAGULL_BACKBONE_AGENT_FINDINGS_PARTITIONS` | `3` | how far per-agent ordering spreads |
| `SEAGULL_BACKBONE_AGENT_FINDINGS_RETENTION` | `720h` | at least `48h`: an open finding is decided again every day, so its newest decision is always on the log |
| `SEAGULL_BACKBONE_AGENT_FINDINGS_QUARANTINE_TOPIC` | `security.agents.findings.quarantine` | decisions the agent finding writer refused |
| `SEAGULL_BACKBONE_AGENT_FINDINGS_QUARANTINE_PARTITIONS` | `1` | |
| `SEAGULL_BACKBONE_AGENT_FINDINGS_QUARANTINE_RETENTION` | `720h` | |
| `SEAGULL_BACKBONE_GATEWAYS_TOPIC` | `security.gateways` | the newest beacon of every gateway |
| `SEAGULL_BACKBONE_REFUSALS_TOPIC` | `security.agents.refusals` | what every gateway refused of an agent's certificate, for the fleet judge |
| `SEAGULL_BACKBONE_REFUSALS_PARTITIONS` | `3` | how far per-agent ordering spreads |
| `SEAGULL_BACKBONE_REFUSALS_RETENTION` | `168h` | at least `48h`: the judge reads it whole whenever it starts, so it is kept longer than a judge is away |
| `SEAGULL_BACKBONE_AUDIT_TOPIC` | `security.audit` | every audit event, keyed by the chain it belongs to: its tenant, or nothing for the platform's |
| `SEAGULL_BACKBONE_AUDIT_PARTITIONS` | `3` | how far the chains spread; each chain is read from one partition |
| `SEAGULL_BACKBONE_AUDIT_RETENTION` | `720h` | at least `168h`: an audit writer away for a week chains what it missed when it returns |
| `SEAGULL_BACKBONE_AUDIT_QUARANTINE_TOPIC` | `security.audit.quarantine` | records the audit writer could not chain |
| `SEAGULL_BACKBONE_AUDIT_QUARANTINE_PARTITIONS` | `1` | |
| `SEAGULL_BACKBONE_AUDIT_QUARANTINE_RETENTION` | `720h` | |
| `SEAGULL_BACKBONE_QUARANTINE_PARTITIONS` | `3` | |
| `SEAGULL_BACKBONE_QUARANTINE_RETENTION` | `720h` | |
| `SEAGULL_BACKBONE_DURABILITY` | `production` | `production` refuses a topic that keeps fewer than 3 replicas or acknowledges a write fewer than 2 hold; `development`, which the development Compose file sets beside one replica, admits one broker and is reported as a warning |
| `SEAGULL_BACKBONE_REPLICAS` | `3` | replication factor of every topic; fewer only under a `development` durability |
| `SEAGULL_BACKBONE_MIN_INSYNC_REPLICAS` | `replicas/2 + 1` | replicas that must hold a write before it is acknowledged; fewer than 2 only under a `development` durability |
| `SEAGULL_BACKBONE_TLS` | `true` | encrypt the connection to the brokers; `false` is refused unless `SEAGULL_BACKBONE_DURABILITY=development`, which the development Compose file declares beside it |
| `SEAGULL_BACKBONE_TLS_CA` | unset | authority the brokers must chain to; the system pool when unset |
| `SEAGULL_BACKBONE_TLS_CERT`, `SEAGULL_BACKBONE_TLS_KEY` | unset | client certificate for mutual TLS to the brokers |
| `SEAGULL_BACKBONE_TLS_SERVER_NAME` | unset | name the broker certificate must carry |
| `SEAGULL_BACKBONE_SASL_MECHANISM` | required | `scram-sha-256` / `scram-sha-512`, or `none`, which is refused unless `SEAGULL_BACKBONE_DURABILITY=development`: a client certificate alone does not authenticate a process, because one certificate given to every process makes them one principal |
| `SEAGULL_BACKBONE_SASL_USER` | the component's name | the principal a process authenticates as; a component is granted under its own name, so only `backbone-migrator`, which authenticates as the backbone's superuser, sets it |
| `SEAGULL_BACKBONE_SASL_PASSWORD` | unset | the process's own password, through `SEAGULL_BACKBONE_SASL_PASSWORD_FILE` in a deployment |

Every process reads the same declaration: `backbone-migrator` applies it, and
the gateway and the writer verify it before they serve.

Plaintext, unauthenticated and on one broker is a development posture, written
down rather than inherited. A deployment turns encryption and authentication on
together: authenticating without TLS is refused, because a password on a
plaintext connection is a password given away, and a backbone reached without
either is refused unless the deployment declares a `development` durability
([ADR 60](decisions/0060-a-component-reaches-the-backbone-as-itself-and-is-held-to-its-grant.md)). A production backbone keeps three
replicas of every record and acknowledges one once two hold it, so losing a
broker loses nothing it acknowledged; a topology that keeps or waits for fewer is
refused by every process and by the migrator unless the deployment declares a
`development` durability. Once its topics are verified, every process logs
`backbone_durability` and exports `seagull_backbone_acknowledging_replicas`, the
fewest replicas that hold a record once it is acknowledged: the fewer of the
in-sync minimum and a majority of the replicas, because Kafka acknowledges a
write once every in-sync replica holds it and Redpanda once a Raft majority does.
Redpanda accepts `min.insync.replicas` and does not report it back, so the
migrator declares it on every run and reports drift only for settings a broker
answers for. An acknowledgement is a replication guarantee and not that a disk
holds the record: Redpanda's `write.caching`, which the default configuration
of its container image turns on, acknowledges from memory, and the developer mode
that configuration also turns on starts the broker without fsync. See [ADR 41](decisions/0041-production-is-the-default-and-development-is-declared.md).

### analysis-engine

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_DETECTION_RULES` | `/etc/seagull/rules` | the rule tree it starts on and falls back to; it does not start without one |
| `SEAGULL_ANALYSIS_RULESET_RECORDS` | `256` | ruleset records read per fetch |
| `SEAGULL_ANALYSIS_BATCH_EVENTS` | `5000` | records per poll |
| `SEAGULL_ANALYSIS_FETCH_MAX_WAIT` | `1s` | how long the broker holds a fetch that finds nothing new; a poll returns as soon as anything arrives |
| `SEAGULL_ANALYSIS_START_TIMEOUT` | `30s` | budget for verifying the topology before serving |
| `SEAGULL_DETECTION_PUBLISH_TIMEOUT` | `30s` | budget for making one batch of detections durable |
| `SEAGULL_DETECTION_RETRY_DELAY` | `1s` | first wait after the backbone refuses a batch of detections |
| `SEAGULL_DETECTION_RETRY_DELAY_MAX` | `30s` | ceiling that wait doubles towards |
| `SEAGULL_DETECTION_STATE_WINDOW` | `1h` | the longest window a counting rule may ask for, and what a restart costs to rebuild |
| `SEAGULL_DETECTION_STATE_OBSERVATIONS` | `128` | events one key holds; past it the count is a floor and says so |
| `SEAGULL_DETECTION_STATE_KEYS` | `4096` | keys held at once; at the ceiling a new key is refused rather than an old one evicted |
| `SEAGULL_DETECTION_STATE_KEYS_PER_TENANT` | a quarter of `SEAGULL_DETECTION_STATE_KEYS` | keys one tenant may hold, at most `SEAGULL_DETECTION_STATE_KEYS`; past it that tenant alone is refused new keys |
| `SEAGULL_DETECTION_STATE_KEYS_PER_RULE` | half of `SEAGULL_DETECTION_STATE_KEYS_PER_TENANT` | keys one rule of a tenant may hold, at most `SEAGULL_DETECTION_STATE_KEYS_PER_TENANT`; past it that rule alone is refused new keys |
| `SEAGULL_DETECTION_STATE_SOLE_READER` | `false` | declares that this engine reads the whole stream, which is what makes a rule counting across agents answerable |

The store is one bound carved into two quotas, so what one tenant sends cannot
spend what another tenant's rules depend on. A key is one group a rule is
watching inside its window: under the shipped rules, one source address against
one agent. A key already held goes on counting whatever is refused, none is ever
evicted to make room, and one is taken back only once the partition that fed it
has moved past its window and somebody needs the room. Size the store from the
top down:

- **`SEAGULL_DETECTION_STATE_KEYS_PER_RULE`** is the most groups one rule should
  see inside its window. A failed password from an address nobody saw before
  opens a key under each of the two stateful rules shipped.
- **`SEAGULL_DETECTION_STATE_KEYS_PER_TENANT`** is that, times the stateful rules
  that can be busy at once. A flood of invented group values reaches all of a
  tenant's rules together, so a quota of one rule only protects the others while
  it is well below the tenant's.
- **`SEAGULL_DETECTION_STATE_KEYS`** is what the tenants hold together on an
  ordinary day, plus `SEAGULL_DETECTION_STATE_KEYS_PER_TENANT` for each tenant
  that may flood at once: everyone else shares what those leave. At the defaults
  it takes four tenants flooding together to fill the store.
- **A deployment with one tenant** gives it the store,
  `SEAGULL_DETECTION_STATE_KEYS_PER_TENANT` equal to
  `SEAGULL_DETECTION_STATE_KEYS`, and reads `tenant_at_capacity` as the store
  being full.
- **Memory** is bounded by the keys times the observations each holds, about 280
  bytes an observation: 140 MiB for a default store with every key full. Keys a
  flood opens hold one observation, about 830 bytes each, so a million of them
  hold about 830 MiB.

`detection_state_keys` against `detection_state_key_ceiling`,
`detection_state_fullest_tenant_keys` against
`detection_state_tenant_key_ceiling`, and `detection_state_fullest_rule_keys`
against `detection_state_rule_key_ceiling` are the headroom, read before anything
is refused. `detection_state_observations_total` counts a refusal as what
overflowed: `at_capacity`, `tenant_at_capacity` or `rule_at_capacity`. No metric
says whose, so `detection_state_at_capacity` names the tenant and the rule in the
log, once for each pair and outcome. `deploy/prometheus/detection-state.yml` holds
the alerts on refusals that last ten minutes, for a Prometheus reading the
engine's operational listener; `make test-alerts` evaluates them. A flood of
invented group values is a producer to go and find, and an estate that grew is a
store to size. Refusals cost next to nothing, so a flood no longer slows the
engine for anyone else; the one pause is the first time a store runs out of room
with most of its keys moved since it last had to look, which files them again:
half a millisecond at the default size, about 300 milliseconds at a million keys,
once. See
[ADR 42](decisions/0042-a-tenants-detection-state-is-carved-out-of-the-store-and-timed-by-its-own-partitions.md).

State held in a process does not move with a partition, so whenever the group
hands the engine one — at startup and at every rebalance — the engine is put back
to the first record inside the window its running rules need and reads forward
from there. The window is measured back from the last record the engine
committed on that partition, never from the clock, so an engine that was stopped
or behind for longer than the window still rebuilds the one it was in (ADR 36).
That is what `SEAGULL_DETECTION_STATE_WINDOW` costs on a restart,
widened by `SEAGULL_EVENT_MAX_CLOCK_SKEW` because a window is event time and the
stream is ordered by arrival. A deployment running no stateful rule reads
nothing back, and a reader further behind than the window keeps its position
rather than being moved forward onto telemetry nobody has decided.
`backbone_state_rebuild_partitions_total` and
`backbone_state_rebuild_records_total` say how often that happened and how much
it cost; `backbone_state_rebuild_incomplete_total` counts, by partition, a window
the topic no longer held because retention passed it, which is also logged as
`state_rebuild_incomplete` with the reason — records nothing decided were
removed, or the last record committed was; `backbone_partitions_held` and
`backbone_partitions_moved_total` say what the group is doing.

`security.events.raw` is keyed by the agent. A rule whose `group_by` includes
the agent is exact at any number of replicas; one that groups across agents is
exact only where a single reader holds the whole stream, which is what
`SEAGULL_DETECTION_STATE_SOLE_READER` declares. The claim is checked against the
assignment on every rebalance, and a reader that loses the stream it claimed
stops rather than reporting a share of what such a rule was written to find. See
[ADR 23](decisions/0023-state-is-owned-by-the-partition-and-rebuilt-by-reading-it-back.md).
Even a sole reader meets its partitions in the order it fetches them, which a
read back does not reproduce: a story with one event per stage is named the same
whatever that order was, while a count across agents names the event that took
it over its threshold, so a read back can decide it again under other names. Key
such a rule in the alerting document by what it groups by, and the alert plane
folds those into the alert already raised; under the built-in key, the rule and
the agent, they split by whichever agent's event reached the threshold. See
[ADR 39](decisions/0039-a-detection-is-named-by-the-agent-and-identifier-of-every-event-that-decided-it.md).

The rule tree is the bootstrap, not the source of truth. The engine runs it
until `security.rulesets` names a published ruleset to run, and from then on the
log wins — which is what lets an engine keep detecting when no control plane is
reachable. ADR 15. The control plane is given the same tree and publishes it as
the installation's first ruleset, so what the engine starts on is what the log
holds; see [control-api](#control-api) and
[ADR 51](decisions/0051-the-rules-an-installation-starts-from-are-its-first-publication.md).

A rule may count what it matches, which turns the same match into a threshold:

```yaml
count:
  at_least: 20                # at least 2, and never more than one key holds
  within: 1m                  # event time, never the clock
  group_by:                   # what makes two matching events the same thing
    - authentication.network.source.ip
    - origin.agent_id
```

The tenant is always part of the grouping and is never written; grouping by the
class, the tenant or the event identifier is refused. A count above what
`SEAGULL_DETECTION_STATE_OBSERVATIONS` holds, or a window longer than
`SEAGULL_DETECTION_STATE_WINDOW`, stops the process at startup rather than
running a rule that could never fire, and the same check runs again on every
ruleset the log names active: a published ruleset this deployment cannot answer
is refused whole and counted as
`ruleset_activations_total{outcome="refused"}`, leaving the last one it could
answer running. Rules that do not run are not held to it, so a translated Sigma
catalogue of drafts still ships. Past its threshold a rule decides once per
matching event and never more — nothing resets when a rule fires — so folding
those into one piece of work is the alerting document's job.
`detection_state_observations_total` says what became of every event a counting
rule matched, and `detection_state_keys` against `detection_state_key_ceiling`
is the headroom. See
[ADR 19](decisions/0019-a-rule-that-counts-decides-on-a-window.md).

A rule may instead order what it matches, which turns a set of matches into a
story. A rule carries a `sequence` or a `match` and never both, because the
stages are what it matches with:

```yaml
sequence:
  within: 5m                  # event time, never the clock
  group_by:                   # what makes two events part of the same story
    - authentication.network.source.ip
    - origin.agent_id
  stages:                     # between 2 and 8, satisfied in this order
    - name: a failed password
      match:
        field: authentication.outcome
        equals: failure
    - name: one that was accepted
      match:
        field: authentication.outcome
        equals: success
```

The window is bounded by `SEAGULL_DETECTION_STATE_WINDOW` and a story of more
stages than `SEAGULL_DETECTION_STATE_OBSERVATIONS` holds stops the process at
startup, exactly as an unreachable threshold does. Ordering is event time, so an
event that arrives after a later stage still lands where it happened and still
completes the story, and one older than the window is refused rather than folded
into a window reaching further back than the rule asked for. A story is decided
once per window that holds it rather than once per event that keeps it true.
`detection_sequences_unordered_total` counts the stories whose events were timed
by clocks disagreeing by more than the story itself lasted; the detection carries
that spread, so an analyst can see the order was not established by the data. See
[ADR 20](decisions/0020-a-sequence-is-decided-by-the-window-that-holds-it.md).

### event-writer

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_WRITER_BATCH_EVENTS` | `5000` | records per poll, and per store batch |
| `SEAGULL_WRITER_FETCH_MAX_WAIT` | `1s` | how long a poll waits for `SEAGULL_WRITER_FETCH_MIN_BYTES` before returning short |
| `SEAGULL_WRITER_FETCH_MIN_BYTES` | `1048576` | bytes a poll waits for, so the store takes them as one batch; `1` answers as soon as anything arrives |
| `SEAGULL_WRITER_RETRY_DELAY` | `1s` | first delay before a batch is retried |
| `SEAGULL_WRITER_RETRY_DELAY_MAX` | `30s` | ceiling the delay backs off to |

The broker holds a writer's poll until `SEAGULL_WRITER_FETCH_MIN_BYTES` have
arrived or `SEAGULL_WRITER_FETCH_MAX_WAIT` has passed, so a writer that keeps up
inserts about once a second for each broker while traffic is light, and about a
mebibyte at a time under load, rather than whatever arrived during its last
insert: ClickHouse makes a part of every insert and keeps each part it merged
away for eight minutes, so a part for every handful of rows fills its disk. A
batch is still committed only once the store holds it. Every writer of the store
holds its poll the same way, under its own `..._FETCH_MIN_BYTES`; it costs up to
the wait between the backbone and the store, a path no objective is measured on.
A floor above what one broker's partitions can answer with, a mebibyte each,
holds every poll for the whole wait.

### event-writer and store-migrator

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_EVENT_STORE_ADDRESS` | required | the store's native protocol address, `clickhouse:9000` |
| `SEAGULL_EVENT_STORE_DATABASE` | `seagull` | the database holding `security_events` |
| `SEAGULL_EVENT_STORE_USER` | `event-writer`; `seagull` for `store-migrator` | the writer's own user; `store-migrator` reaches the store as its administrator, which manages access |
| `SEAGULL_EVENT_STORE_PASSWORD` | empty | read from `..._FILE`: the writer's own password, the administrator's for `store-migrator` |
| `SEAGULL_EVENT_STORE_TIMEOUT` | `30s` | budget for one write attempt, and to dial |
| `SEAGULL_EVENT_STORE_TLS` | `true` | verify and encrypt the native connection; development Compose explicitly sets `false` |
| `SEAGULL_EVENT_STORE_TLS_CA` | unset | authority the store must chain to; the system pool when unset |
| `SEAGULL_EVENT_STORE_TLS_SERVER_NAME` | unset | name the store certificate must carry; the dialled host when unset |
| `SEAGULL_MIGRATOR_WAIT` | `1m` | how long `store-migrator` asks the store to answer before it gives up; up to an hour, and `0s` asks once |
| `SEAGULL_STORE_PRINCIPALS_DIR` | required | `store-migrator` only: a file named after each component that reaches the store, holding its password |

Every ClickHouse connection uses verified TLS by default. The local Compose
topology disables it explicitly because its ClickHouse listener is confined to
the development network and has no certificate. Every component reaches the store
as its own user, which `store-migrator` makes once the schema is current; see
"The store's users".

### detection-writer

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_DETECTION_WRITER_BATCH_DETECTIONS` | `500` | records per poll, and per store batch |
| `SEAGULL_DETECTION_WRITER_FETCH_MAX_WAIT` | `1s` | how long a poll waits for `SEAGULL_DETECTION_WRITER_FETCH_MIN_BYTES` before returning short |
| `SEAGULL_DETECTION_WRITER_FETCH_MIN_BYTES` | `1048576` | bytes a poll waits for, so the store takes them as one batch; `1` answers as soon as anything arrives |
| `SEAGULL_DETECTION_WRITER_RETRY_DELAY` | `1s` | first delay before a batch is retried |
| `SEAGULL_DETECTION_WRITER_RETRY_DELAY_MAX` | `30s` | ceiling the delay backs off to |
| `SEAGULL_DETECTION_STORE_ADDRESS` | required | the store's native protocol address, `clickhouse:9000` |
| `SEAGULL_DETECTION_STORE_DATABASE` | `seagull` | the database holding `security_detections` |
| `SEAGULL_DETECTION_STORE_USER` | `detection-writer` | its own user, which `store-migrator` makes (see "The store's users") |
| `SEAGULL_DETECTION_STORE_PASSWORD` | empty | its own password, read from `..._FILE` |
| `SEAGULL_DETECTION_STORE_TIMEOUT` | `30s` | budget for one write attempt, and to dial |
| `SEAGULL_DETECTION_STORE_TLS` | `true` | verify and encrypt the native connection; development Compose explicitly sets `false` |
| `SEAGULL_DETECTION_STORE_TLS_CA` | unset | authority the store must chain to; the system pool when unset |
| `SEAGULL_DETECTION_STORE_TLS_SERVER_NAME` | unset | name the store certificate must carry; the dialled host when unset |

A batch is smaller than the event writer's because detections are rarer than the
telemetry they are made from, and waiting to fill five thousand of them would
keep the first one out of the store for longer than anyone would accept. The
store settings are the writer's own and point at the same server by default: two
processes choosing the same adapter is not the same as sharing one.

### inventory-projector

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_INVENTORY_PROJECTOR_BATCH_RECORDS` | `64` | records per poll, and per store batch |
| `SEAGULL_INVENTORY_PROJECTOR_FETCH_MAX_WAIT` | `1s` | how long a poll waits for `SEAGULL_INVENTORY_PROJECTOR_FETCH_MIN_BYTES` before returning short |
| `SEAGULL_INVENTORY_PROJECTOR_FETCH_MIN_BYTES` | `1048576` | bytes a poll waits for, so the store takes them as one batch; `1` answers as soon as anything arrives |
| `SEAGULL_INVENTORY_PROJECTOR_RETRY_DELAY` | `1s` | first delay before a batch is retried |
| `SEAGULL_INVENTORY_PROJECTOR_RETRY_DELAY_MAX` | `30s` | ceiling the delay backs off to |
| `SEAGULL_INVENTORY_STORE_ADDRESS` | required | the store's native protocol address, `clickhouse:9000` |
| `SEAGULL_INVENTORY_STORE_DATABASE` | `seagull` | the database holding `asset_inventory` |
| `SEAGULL_INVENTORY_STORE_USER` | `inventory-projector` | its own user, which `store-migrator` makes (see "The store's users") |
| `SEAGULL_INVENTORY_STORE_PASSWORD` | empty | its own password, read from `..._FILE` |
| `SEAGULL_INVENTORY_STORE_TIMEOUT` | `30s` | budget for one write attempt, and to dial |
| `SEAGULL_INVENTORY_STORE_TLS` | `true` | verify and encrypt the native connection; development Compose explicitly sets `false` |
| `SEAGULL_INVENTORY_STORE_TLS_CA` | unset | authority the store must chain to; the system pool when unset |
| `SEAGULL_INVENTORY_STORE_TLS_SERVER_NAME` | unset | name the store certificate must carry; the dialled host when unset |

A batch is counted in records and not in items, and it is small because each
record is a whole scan: sixty-four of them can be half a million packages. A
record is folded whole or refused whole — one item the store cannot hold takes
its scan with it, because a scan whose items never landed would retire
everything the record was about to confirm.

### status-projector

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_STATUS_PROJECTOR_BATCH_RECORDS` | `512` | reports per poll, and per store batch |
| `SEAGULL_STATUS_PROJECTOR_FETCH_MAX_WAIT` | `1s` | how long a poll waits for `SEAGULL_STATUS_PROJECTOR_FETCH_MIN_BYTES` before returning short |
| `SEAGULL_STATUS_PROJECTOR_FETCH_MIN_BYTES` | `1048576` | bytes a poll waits for, so the store takes them as one batch; `1` answers as soon as anything arrives |
| `SEAGULL_STATUS_PROJECTOR_RETRY_DELAY` | `1s` | first delay before a batch is retried |
| `SEAGULL_STATUS_PROJECTOR_RETRY_DELAY_MAX` | `30s` | ceiling the delay backs off to |
| `SEAGULL_STATUS_STORE_ADDRESS` | required | the store's native protocol address, `clickhouse:9000` |
| `SEAGULL_STATUS_STORE_DATABASE` | `seagull` | the database holding `agent_status`, which `control-api` reads through `SEAGULL_CONTROL_TELEMETRY_STORE_*` |
| `SEAGULL_STATUS_STORE_USER` | `status-projector` | its own user, which `store-migrator` makes (see "The store's users") |
| `SEAGULL_STATUS_STORE_PASSWORD` | empty | its own password, read from `..._FILE` |
| `SEAGULL_STATUS_STORE_TIMEOUT` | `30s` | budget for one write attempt, and to dial |
| `SEAGULL_STATUS_STORE_TLS` | `true` | verify and encrypt the native connection; development Compose explicitly sets `false` |
| `SEAGULL_STATUS_STORE_TLS_CA` | unset | authority the store must chain to; the system pool when unset |
| `SEAGULL_STATUS_STORE_TLS_SERVER_NAME` | unset | name the store certificate must carry; the dialled host when unset |

A report is a few kilobytes and a fleet sends one per agent every interval, so a
batch is counted generously. A store outage costs how fresh liveness is and is
retried until the batch is durable; a report is never skipped to make progress.

### fleet-judge

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_FLEET_JUDGE_INTERVAL` | `5s` | how often it confirms it reads the end of the status log and judges; `1s` to `1m` |
| `SEAGULL_FLEET_JUDGE_STALE_AFTER` | `30s` | how long a confirmation lasts; at least two intervals |
| `SEAGULL_FLEET_JUDGE_MAX_AGENTS` | `200000` | the most agents it holds the newest report of; past it, it judges no silence until it is raised |
| `SEAGULL_FLEET_JUDGE_LOG_RECORDS` | `1000` | records per poll of each log it reads |
| `SEAGULL_FLEET_JUDGE_START_TIMEOUT` | `30s` | budget to verify its topics before it reads them |

It reads `security.agents.status`, `security.agents`, `security.gateways`,
`security.agents.refusals` and its own decisions on `security.agents.findings`
whole, as a gateway reads the agent log, and writes nothing but decisions. It
judges an agent's silence only while it confirmed it reads the end of the status
log and a gateway said it admits, and only once that has lasted five of the
agent's intervals without a break: an
outage of the backbone, of the gateways or of the judge itself never reads as a
silent fleet. Every replica judges every agent and names the same findings, so a
second replica doubles decisions the store collapses. It holds a few hundred bytes
for an agent heard from one place.

It tells the places an agent reports from apart by run — the installation, the
boot and when the run started — and finds a copied installation when a run
reports a sequence another run of its installation already holds and did not
account for, and a shared identity when two installations write new reports in
turn. Both are decided from live reports only, and close once a single place was
heard for five of its intervals while the platform listened, or once the registry
stops admitting the agent; see
[ADR 57](decisions/0057-a-place-is-a-run-and-a-renewal-is-refused-before-it-is-signed.md).
An agent holds at most four places, four open findings of each kind and four
closed shared identities, so an agent reported from many places costs at most
some tens of kilobytes, never what the holder of its key chooses. An episode found while its
agent holds four open findings of its kind is counted and not opened:

```text
seagull_fleetjudge_findings_not_opened_total{kind="copied_installation|shared_identity"}
```

The refusals of a replaced certificate the gateways publish are its too: those of
one agent while one certificate is in force are one `replaced_certificate`
finding, named by that certificate and the gateway listener, decided again a
minute after new refusals, closed as `REBOUND` when the admission log binds
another certificate and as `NOT_ADMITTED` when the agent is no longer admitted. A
refusal under a certificate since replaced, or older than the admission in force,
opens nothing; see [ADR 58](decisions/0058-a-listener-admits-an-agent-only-on-the-certificate-in-force.md):

```text
seagull_fleetjudge_refusals_total{outcome="counted|outdated"}
```

### agent-finding-writer

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_AGENT_FINDING_WRITER_BATCH_RECORDS` | `256` | decisions per poll, and per store batch |
| `SEAGULL_AGENT_FINDING_WRITER_FETCH_MAX_WAIT` | `1s` | how long a poll waits for `SEAGULL_AGENT_FINDING_WRITER_FETCH_MIN_BYTES` before returning short |
| `SEAGULL_AGENT_FINDING_WRITER_FETCH_MIN_BYTES` | `1048576` | bytes a poll waits for, so the store takes them as one batch; `1` answers as soon as anything arrives |
| `SEAGULL_AGENT_FINDING_WRITER_RETRY_DELAY` | `1s` | first delay before a batch is retried |
| `SEAGULL_AGENT_FINDING_WRITER_RETRY_DELAY_MAX` | `30s` | ceiling the delay backs off to |
| `SEAGULL_AGENT_FINDING_STORE_ADDRESS` | required | the store's native protocol address, `clickhouse:9000` |
| `SEAGULL_AGENT_FINDING_STORE_DATABASE` | `seagull` | the database holding `agent_findings`, which `control-api` reads through `SEAGULL_CONTROL_TELEMETRY_STORE_*` |
| `SEAGULL_AGENT_FINDING_STORE_USER` | `agent-finding-writer` | its own user, which `store-migrator` makes (see "The store's users") |
| `SEAGULL_AGENT_FINDING_STORE_PASSWORD` | empty | its own password, read from `..._FILE` |
| `SEAGULL_AGENT_FINDING_STORE_TIMEOUT` | `30s` | budget for one write attempt, and to dial |
| `SEAGULL_AGENT_FINDING_STORE_TLS` | `true` | verify and encrypt the native connection; development Compose explicitly sets `false` |
| `SEAGULL_AGENT_FINDING_STORE_TLS_CA` | unset | authority the store must chain to; the system pool when unset |
| `SEAGULL_AGENT_FINDING_STORE_TLS_SERVER_NAME` | unset | name the store certificate must carry; the dialled host when unset |

A decision is a few hundred bytes and a fleet makes few of them. A store outage
costs how current the findings an operator reads are and is retried until the
batch is durable; a decision is never skipped to make progress.

### audit-writer

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_AUDIT_WRITER_BATCH_RECORDS` | `256` | audit records per poll, and per store batch |
| `SEAGULL_AUDIT_WRITER_FETCH_MAX_WAIT` | `1s` | how long a poll waits for `SEAGULL_AUDIT_WRITER_FETCH_MIN_BYTES` before returning short |
| `SEAGULL_AUDIT_WRITER_FETCH_MIN_BYTES` | `1048576` | bytes a poll waits for, so the store takes them as one batch; `1` answers as soon as anything arrives |
| `SEAGULL_AUDIT_WRITER_RETRY_DELAY` | `1s` | first delay before a batch is retried |
| `SEAGULL_AUDIT_WRITER_RETRY_DELAY_MAX` | `30s` | ceiling the delay backs off to |
| `SEAGULL_AUDIT_WRITER_SIGNING_KEY` | required | the Ed25519 private key the checkpoints are sealed with, one PKCS#8 PEM block as `openssl genpkey -algorithm ed25519` writes it; held by this process alone |
| `SEAGULL_AUDIT_WRITER_RETENTION` | `9600h` | how long an entry is kept after the checkpoint that sealed it was signed: 400 days, at least `720h` |
| `SEAGULL_AUDIT_WRITER_VERIFY_INTERVAL` | `24h` | how often every chain is verified, and pruned when it verified; the first pass runs a minute after start; between `1m` and `7d` |
| `SEAGULL_AUDIT_STORE_ADDRESS` | required | the store's native protocol address, `clickhouse:9000` |
| `SEAGULL_AUDIT_STORE_DATABASE` | `seagull` | the database holding `audit_entries` and `audit_checkpoints` |
| `SEAGULL_AUDIT_STORE_USER` | `audit-writer` | its own user, which `store-migrator` makes (see "The store's users") |
| `SEAGULL_AUDIT_STORE_PASSWORD` | empty | its own password, read from `..._FILE` |
| `SEAGULL_AUDIT_STORE_TIMEOUT` | `30s` | budget for one attempt, its three reads and its two inserts, and to dial |
| `SEAGULL_AUDIT_STORE_TLS` | `true` | verify and encrypt the native connection; development Compose explicitly sets `false` |
| `SEAGULL_AUDIT_STORE_TLS_CA` | unset | authority the store must chain to; the system pool when unset |
| `SEAGULL_AUDIT_STORE_TLS_SERVER_NAME` | unset | name the store certificate must carry; the dialled host when unset |

The only consumer of `security.audit`, the only process that writes
`audit_entries` and `audit_checkpoints`, and the only one that holds the key the
trail is sealed with. A store outage costs how current the trail is and is
retried until the batch is durable; an event is never skipped to make progress,
and the components it audits never wait on it. It logs the identifier of its key
when it starts (`signing_key_id`, the SHA-256 of the public key, which every
checkpoint names). What it did with each record is counted:

```text
seagull_auditstore_events_total{outcome="chained|replayed|duplicate|quarantined"}
seagull_auditstore_refusals_total{reason="undecodable|contract_violation|misplaced"}
seagull_auditstore_batches_total{outcome="stored|retried|unordered|diverged"}
seagull_auditstore_checkpoints_total
seagull_auditstore_verifications_total{outcome="intact|broken|failed"}
seagull_auditstore_broken_chains
seagull_auditstore_pruned_ranges_total
seagull_auditstore_pruned_entries_total
```

`seagull_auditstore_broken_chains` above zero is evidence the trail was altered:
the chain, where it breaks and why are logged (`audit_chain_broken`).

A batch counted `diverged` is one the writer refuses to decide on, see "The
audit trail": it is retried, and the writer stops there, every partition it
reads with it, until the store's chain is made whole again. Nothing is skipped:
what arrives meanwhile waits in the topic.

### assessment-projector

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_ASSESSMENT_PROJECTOR_BATCH_RECORDS` | `128` | assessments per poll, and per store batch |
| `SEAGULL_ASSESSMENT_PROJECTOR_FETCH_MAX_WAIT` | `1s` | how long a poll waits for `SEAGULL_ASSESSMENT_PROJECTOR_FETCH_MIN_BYTES` before returning short |
| `SEAGULL_ASSESSMENT_PROJECTOR_FETCH_MIN_BYTES` | `1048576` | bytes a poll waits for, so the store takes them as one batch; `1` answers as soon as anything arrives |
| `SEAGULL_ASSESSMENT_PROJECTOR_RETRY_DELAY` | `1s` | first delay before a batch is retried |
| `SEAGULL_ASSESSMENT_PROJECTOR_RETRY_DELAY_MAX` | `30s` | ceiling the delay backs off to |
| `SEAGULL_ASSESSMENT_STORE_ADDRESS` | required | the store's native protocol address, `clickhouse:9000` |
| `SEAGULL_ASSESSMENT_STORE_DATABASE` | `seagull` | the database holding `agent_assessments`, which `control-api` reads through `SEAGULL_CONTROL_TELEMETRY_STORE_*` |
| `SEAGULL_ASSESSMENT_STORE_USER` | `assessment-projector` | its own user, which `store-migrator` makes (see "The store's users") |
| `SEAGULL_ASSESSMENT_STORE_PASSWORD` | empty | its own password, read from `..._FILE` |
| `SEAGULL_ASSESSMENT_STORE_TIMEOUT` | `30s` | budget for one write attempt, and to dial |
| `SEAGULL_ASSESSMENT_STORE_TLS` | `true` | verify and encrypt the native connection; development Compose explicitly sets `false` |
| `SEAGULL_ASSESSMENT_STORE_TLS_CA` | unset | authority the store must chain to; the system pool when unset |
| `SEAGULL_ASSESSMENT_STORE_TLS_SERVER_NAME` | unset | name the store certificate must carry; the dialled host when unset |

An assessment is at most a few hundred kilobytes and an agent sends one when its
posture changed and once a day otherwise, so a batch is counted in fewer records
than a status batch is. A store outage costs how fresh a posture is and is
retried until the batch is durable; an assessment is never skipped to make
progress.

### vulnerability-matcher

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_VULNERABILITY_MATCHER_BATCH_RECORDS` | `64` | records per poll; an inventory record is a whole scan |
| `SEAGULL_VULNERABILITY_MATCHER_FETCH_MAX_WAIT` | `1s` | how long the broker holds a fetch that finds nothing new; a poll returns as soon as anything arrives |
| `SEAGULL_VULNERABILITY_MATCHER_SETTLE_DELAY` | `250ms` | how often an owner's position is asked again while the matcher waits for it |
| `SEAGULL_VULNERABILITY_MATCHER_RETRY_DELAY` | `1s` | first delay before a batch is decided again |
| `SEAGULL_VULNERABILITY_MATCHER_RETRY_DELAY_MAX` | `30s` | ceiling the delay backs off to |
| `SEAGULL_VULNERABILITY_MATCHER_FRESHNESS` | `48h` | how old a feed's last complete reading may be, measured from the inventory read; older intelligence raises what it finds and closes nothing |
| `SEAGULL_VULNERABILITY_MATCHER_STORE_ADDRESS` | required | the analytical store's native protocol address, `clickhouse:9000` |
| `SEAGULL_VULNERABILITY_MATCHER_STORE_DATABASE` | `seagull` | the database holding the inventory, advisory and findings tables |
| `SEAGULL_VULNERABILITY_MATCHER_STORE_USER` | `vulnerability-matcher` | its own user, which reads those tables and writes nothing, made by `store-migrator` |
| `SEAGULL_VULNERABILITY_MATCHER_STORE_PASSWORD` | empty | its own password, read from `..._FILE` |
| `SEAGULL_VULNERABILITY_MATCHER_STORE_TIMEOUT` | `30s` | budget for one read, and to dial |
| `SEAGULL_VULNERABILITY_MATCHER_STORE_TLS` | `true` | verify and encrypt the native connection; development Compose explicitly sets `false` |
| `SEAGULL_VULNERABILITY_MATCHER_STORE_TLS_CA` | unset | authority the store must chain to; the system pool when unset |
| `SEAGULL_VULNERABILITY_MATCHER_STORE_TLS_SERVER_NAME` | unset | name the store certificate must carry; the dialled host when unset |

Before a batch is decided, the matcher waits until the inventory and advisory
owners have committed past every record in it and the finding writer has
committed up to where `security.findings` ends, so it reads what those records
are about and labels against every decision made before. An owner that stops is
lag the matcher waits out, logged once a wait passes 30 seconds; nothing is
decided from a store its owner has not finished. A store or backbone that fails
makes the batch be decided again with a widening delay, and the group position
moves only once the batch is published.

### finding-writer

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_FINDING_WRITER_BATCH_RECORDS` | `1000` | finding records per poll, and per store batch |
| `SEAGULL_FINDING_WRITER_FETCH_MAX_WAIT` | `1s` | how long a poll waits for `SEAGULL_FINDING_WRITER_FETCH_MIN_BYTES` before returning short |
| `SEAGULL_FINDING_WRITER_FETCH_MIN_BYTES` | `1048576` | bytes a poll waits for, so the store takes them as one batch; `1` answers as soon as anything arrives |
| `SEAGULL_FINDING_WRITER_RETRY_DELAY` | `1s` | first delay before a batch is retried |
| `SEAGULL_FINDING_WRITER_RETRY_DELAY_MAX` | `30s` | ceiling the delay backs off to |
| `SEAGULL_FINDING_STORE_ADDRESS` | required | the store's native protocol address, `clickhouse:9000` |
| `SEAGULL_FINDING_STORE_DATABASE` | `seagull` | the database holding `vulnerability_findings` and `vulnerability_assessments` |
| `SEAGULL_FINDING_STORE_USER` | `finding-writer` | its own user, which `store-migrator` makes (see "The store's users") |
| `SEAGULL_FINDING_STORE_PASSWORD` | empty | its own password, read from `..._FILE` |
| `SEAGULL_FINDING_STORE_TIMEOUT` | `30s` | budget for one write attempt, and to dial |
| `SEAGULL_FINDING_STORE_TLS` | `true` | verify and encrypt the native connection; development Compose explicitly sets `false` |
| `SEAGULL_FINDING_STORE_TLS_CA` | unset | authority the store must chain to; the system pool when unset |
| `SEAGULL_FINDING_STORE_TLS_SERVER_NAME` | unset | name the store certificate must carry; the dialled host when unset |

A decision is under a few kilobytes, and a whole assessment decides every open
finding of its asset again, so a batch is counted in many records. A store outage
costs how current findings are and is retried until the batch is durable; a
decision is never skipped to make progress.

### advisory-importer

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_ADVISORY_FEEDS` | required | the distributions whose advisories are read: any of `Debian`, `Ubuntu`, `Alpine`, `Rocky Linux`, `AlmaLinux` |
| `SEAGULL_ADVISORY_OSV_EXPORT` | `https://osv-vulnerabilities.storage.googleapis.com` | OSV's export, or a mirror laid out the same way; https only |
| `SEAGULL_ADVISORY_OSV_CA` | unset | the authority a mirror is signed by; the system pool when unset |
| `SEAGULL_ADVISORY_SYNC_INTERVAL` | `1h` | how often a feed is asked what changed |
| `SEAGULL_ADVISORY_SYNC_RETRY_DELAY` | `1m` | first delay before a feed that did not complete is asked again, backing off to the interval |
| `SEAGULL_ADVISORY_FETCH_ATTEMPTS` | `3` | times one request to an unreachable or busy origin is made before the attempt stops |
| `SEAGULL_ADVISORY_FETCH_BACKOFF` | `1s` | first delay between those requests |
| `SEAGULL_ADVISORY_FETCH_TIMEOUT` | `30s` | budget for one request |
| `SEAGULL_ADVISORY_FETCH_CONCURRENCY` | `8` | records fetched at once, across every feed |
| `SEAGULL_ADVISORY_PUBLISH_BATCH` | `64` | advisories published to the backbone at once |
| `SEAGULL_ADVISORY_MAX_INDEX_BYTES` | `64MiB` | ceiling on one feed's index |
| `SEAGULL_ADVISORY_MAX_RECORD_BYTES` | `4MiB` | ceiling on one record as the feed serves it |
| `SEAGULL_ADVISORY_REPLAY_RECORDS` | `1000` | records read at once when the log is read back at startup |
| `SEAGULL_ADVISORY_START_TIMEOUT` | `30s` | budget for verifying the topic before anything else |

The one process that reaches the internet, and it holds no store: what a feed
says reaches the platform as a validated advisory on `security.advisories` and by
no other way. It reads the whole topic back before it asks a feed anything, so it
knows what it holds without a disk, then asks each feed's index what changed with
`If-None-Match` and fetches only the records listed as newer than what it holds.
An origin that cannot be reached is asked again a few times and then the attempt
stops, publishing what it read and saying what it still owes; the platform's copy
of that feed stays exactly as fresh as it was. A record that is not an advisory is
refused alone, counted, and asked for again only once the feed changes it.

Every feed is followed on its own. The first read of one is its whole index —
Alpine's 4,657 records take a few minutes and Debian's, fourteen times as many,
close to forty at the default concurrency — which is why no feed is followed
unless a deployment names it.

### advisory-writer

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_ADVISORY_WRITER_BATCH_RECORDS` | `512` | records per poll, and per store batch |
| `SEAGULL_ADVISORY_WRITER_FETCH_MAX_WAIT` | `1s` | how long a poll waits for `SEAGULL_ADVISORY_WRITER_FETCH_MIN_BYTES` before returning short |
| `SEAGULL_ADVISORY_WRITER_FETCH_MIN_BYTES` | `1048576` | bytes a poll waits for, so the store takes them as one batch; `1` answers as soon as anything arrives |
| `SEAGULL_ADVISORY_WRITER_RETRY_DELAY` | `1s` | first delay before a batch is retried |
| `SEAGULL_ADVISORY_WRITER_RETRY_DELAY_MAX` | `30s` | ceiling the delay backs off to |
| `SEAGULL_ADVISORY_STORE_ADDRESS` | required | the store's native protocol address, `clickhouse:9000` |
| `SEAGULL_ADVISORY_STORE_DATABASE` | `seagull` | the database holding `vulnerability_advisories` |
| `SEAGULL_ADVISORY_STORE_USER` | `advisory-writer` | its own user, which `store-migrator` makes (see "The store's users") |
| `SEAGULL_ADVISORY_STORE_PASSWORD` | empty | its own password, read from `..._FILE` |
| `SEAGULL_ADVISORY_STORE_TIMEOUT` | `30s` | budget for one write attempt, and to dial |
| `SEAGULL_ADVISORY_STORE_TLS` | `true` | verify and encrypt the native connection; development Compose explicitly sets `false` |
| `SEAGULL_ADVISORY_STORE_TLS_CA` | unset | authority the store must chain to; the system pool when unset |
| `SEAGULL_ADVISORY_STORE_TLS_SERVER_NAME` | unset | name the store certificate must carry; the dialled host when unset |

An advisory is stored whole or refused whole: a version whose packages never
landed would read as affecting nothing, which is the one wrong answer a matcher
cannot tell from a right one.

### alert-writer

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_ALERT_WRITER_BATCH_DETECTIONS` | `500` | records per poll, and per store batch |
| `SEAGULL_ALERT_WRITER_FETCH_MAX_WAIT` | `1s` | how long the broker holds a fetch that finds nothing new; a poll returns as soon as anything arrives |
| `SEAGULL_ALERT_WRITER_RETRY_DELAY` | `1s` | first delay before a batch is retried |
| `SEAGULL_ALERT_WRITER_RETRY_DELAY_MAX` | `30s` | ceiling the delay backs off to |
| `SEAGULL_ALERT_SEVERITY_FLOOR` | `medium` | how much a detection has to matter before it becomes somebody's work |
| `SEAGULL_ALERTING_DOCUMENT` | empty | how alerts fold and which never become work; the built-in fold is used when unset |

It reads `security.detections` in a group of its own, beside `detection-writer`
and never through it: a relational store nobody can reach stops alerts being
opened and does not stop detections being stored. A detection below the floor is
still stored, still queryable and still part of a hunt; it just does not become
work. It quarantines nothing — `detection-writer` already writes exactly the
records this cannot use to the detection quarantine, verbatim — and instead
steps over them, counted by reason in `alertstore_skipped_total`.

The alerting document says what an alert is keyed by, how long one absorbs what
shares its key, how long a closed one silences what follows it, and which
detections never become work at all. Without one the built-in fold applies:
`[rule, agent]` over fifteen minutes, and no cooldown, because a cooldown is the
only one of the three that can keep an operator from hearing about activity they
have not decided about.

```yaml
schema_version: 1

defaults:
  key: [rule, agent]     # a key must always name the rule
  window: 15m            # how long an open alert absorbs what shares its key
  cooldown: 0s           # how long a closed one silences what follows it

rules:
  - id: ssh.failed_password_from_outside
    key: [rule, agent, "evidence:authentication.network.source.ip"]
    window: 1h
    cooldown: 30m

suppressions:
  - rule: ssh.failed_password_from_outside
    when:
      agent: [scanner-01]
    reason: our own credentialed scanner   # required
    until: 2026-12-31T00:00:00Z            # optional, and worth writing
```

A key is a list of parts: `rule`, `agent`, `class`, `severity`, or
`evidence:<contract field path>`. The tenant is always in the key and is never
written. The same vocabulary is the suppression selector. Every window is
measured in **event time**, so replaying a batch decides what it decided the
first time. `alertstore_alerts_total` counts what became of every detection —
`raised`, `folded`, `repeated`, `cooled_down` — and `alertstore_suppressed_total`
is labelled by rule and by the reason written down. See
[ADR 17](decisions/0017-noise-is-removed-from-the-alert-and-never-from-the-detection.md).

An `evidence:` part names a field of `seagull.event.v1.Event` the way a rule
does — `authentication.network.source.ip` — and a field the contract does not
declare is refused with its line and column, so `alert-writer` does not start.
It reads what the detection holds of the field: what the rule compared, or what
a counting or ordered rule grouped by, as the event carried it — a selector is
written `203.0.113.10`, never quoted. A part a detection holds nothing of keeps
no two detections of its rule apart; the first such detection of each rule is
logged as `alert_key_part_unspoken`, and every one is counted in
`alertstore_unspoken_key_parts_total`, by part. See
[ADR 35](decisions/0035-an-alert-key-names-a-field-the-contract-declares.md).

### alert-writer, control-api and control-migrator

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_ALERT_STORE_ADDRESS` | required | PostgreSQL address, `postgres:5432` |
| `SEAGULL_ALERT_STORE_DATABASE` | `seagull` | the database holding alerts, incidents and agents with their trails, and the audit outbox |
| `SEAGULL_ALERT_STORE_USER` | `seagull` | |
| `SEAGULL_ALERT_STORE_PASSWORD` | empty | read from `..._FILE` in a deployment |
| `SEAGULL_ALERT_STORE_SSLMODE` | `verify-full` | certificate and hostname verification; development Compose explicitly sets `disable` |
| `SEAGULL_ALERT_STORE_TLS_CA` | unset | authority the store must chain to; the system pool when unset |
| `SEAGULL_ALERT_STORE_MAX_CONNECTIONS` | `8` | connections one process will hold |
| `SEAGULL_ALERT_STORE_TIMEOUT` | `30s` | budget for one statement |
| `SEAGULL_ALERT_STORE_CONNECT_TIMEOUT` | `10s` | budget to dial |
| `SEAGULL_MIGRATOR_WAIT` | `1m` | how long `control-migrator` asks the store to answer before it gives up; up to an hour, and `0s` asks once |

`control-migrator` applies the schema and exits, as `store-migrator` does for
ClickHouse. The variables keep the `SEAGULL_ALERT_STORE_` prefix they were named
under; the store now holds three kinds of record and the migrator is named for
the plane rather than for one of them. Both processes that read the store verify the schema before they
serve and refuse to run against one behind what they ship. The writer only ever
inserts and the control plane only ever updates, which is what keeps a replayed
detection away from somebody's triage.

### control-api

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_CONTROL_API_ADDRESS` | `127.0.0.1:8445` | the API listener |
| `SEAGULL_CONTROL_API_TLS_CERT` | required | server certificate |
| `SEAGULL_CONTROL_API_TLS_KEY` | required | server private key |
| `SEAGULL_CONTROL_API_CALLER_CA` | required | authority that issues caller certificates |
| `SEAGULL_CONTROL_API_POLICY` | required | the policy document to pin to; see [the access policy](#the-access-policy) |
| `SEAGULL_CONTROL_API_SESSION_KEY` | empty | key sessions are signed with; drawn at random when unset |
| `SEAGULL_CONTROL_API_SESSION_LIFETIME` | `15m` | how long a session lasts |
| `SEAGULL_CONTROL_API_SESSIONS_PER_CALLER` | `8` | sessions one subject may hold at once |
| `SEAGULL_CONTROL_API_SESSIONS_MAX` | `4096` | sessions the process will hold |
| `SEAGULL_CONTROL_API_RATE_PER_SECOND` | `20` | per-caller request budget, at least 1; `unlimited` turns the limiter off and is logged as a warning |
| `SEAGULL_CONTROL_API_RATE_BURST` | `40` | burst above that budget |
| `SEAGULL_CONTROL_API_START_TIMEOUT` | `30s` | how long it will spend reading the ruleset log, and then publishing the rules it starts from, before it gives up |
| `SEAGULL_CONTROL_API_RULESET_RECORDS` | `256` | ruleset records read per fetch |
| `SEAGULL_DETECTION_RULES` | `/etc/seagull/rules` | the rule tree the engine starts on, published as the installation's first ruleset; it does not start without one |
| `SEAGULL_CONTROL_API_ANNOUNCE_INTERVAL` | `5s` | how often it republishes agent decisions, findings and audit records the backbone has not taken, and records what the ruleset log holds |
| `SEAGULL_CONTROL_API_ANNOUNCE_BATCH` | `100` | outstanding decisions carried per sweep, outstanding findings, and audit records |
| `SEAGULL_CONTROL_API_LIVENESS_HORIZON` | `720h` | how far back it looks for when an agent was last heard from |
| `SEAGULL_CONTROL_TELEMETRY_STORE_ADDRESS` | required | ClickHouse address, read only, for those questions |
| `SEAGULL_CONTROL_TELEMETRY_STORE_DATABASE` | `seagull` | |
| `SEAGULL_CONTROL_TELEMETRY_STORE_USER` | `control-api` | its own user, which `store-migrator` makes (see "The store's users") |
| `SEAGULL_CONTROL_TELEMETRY_STORE_PASSWORD` | empty | its own password, read from `..._FILE` |
| `SEAGULL_CONTROL_TELEMETRY_STORE_TLS` | `true` | verify and encrypt the native connection; development Compose explicitly sets `false` |
| `SEAGULL_CONTROL_TELEMETRY_STORE_TLS_CA` | unset | authority the store must chain to; the system pool when unset |
| `SEAGULL_CONTROL_TELEMETRY_STORE_TLS_SERVER_NAME` | unset | name the store certificate must carry; the dialled host when unset |
| `SEAGULL_CONTROL_API_AGENT_POLICY_SIGNERS` | unset | PEM public keys, ECDSA over P-256, an agent policy is accepted under; read again for every publication. Unset publishes no agent policy |
| `SEAGULL_CONTROL_API_AGENT_POLICY_INTERVAL` | `30s` | how often one agent may ask for its policy |
| `SEAGULL_CONTROL_API_AGENT_POLICY_BURST` | `4` | requests for a policy one agent may make at once above that |
| `SEAGULL_CONTROL_API_TRACKED_POLICY_AGENTS` | `8192` | agents whose requests for a policy are counted at once |
| `SEAGULL_CONTROL_API_AGENT_UPDATE_ROOT` | unset | the update root every agent is provisioned with, as the signed envelope `tools/updatesign root -envelope` writes; read again whenever it is needed. Unset takes and hands out no update |
| `SEAGULL_CONTROL_API_AGENT_UPDATE_INTERVAL` | `30s` | how often one agent may ask whether to update or for a package |
| `SEAGULL_CONTROL_API_AGENT_UPDATE_BURST` | `4` | such requests one agent may make at once above that |
| `SEAGULL_CONTROL_API_TRACKED_UPDATE_AGENTS` | `8192` | agents whose requests about updates are counted at once |
| `SEAGULL_CONTROL_API_AGENT_DESCRIPTOR_INTERVAL` | `30s` | how often one agent may ask the agent listener what it serves; only a registered agent the registry still admits is answered |
| `SEAGULL_CONTROL_API_AGENT_DESCRIPTOR_BURST` | `4` | such requests one agent may make at once above that |
| `SEAGULL_CONTROL_API_TRACKED_DESCRIBED_AGENTS` | `8192` | agents whose requests for the descriptor are counted at once |
| `SEAGULL_CONTROL_API_AGENT_ROLLOUT_INTERVAL` | `30s` | how often the control plane reads how far every rollout in force went, and opens a wave or pauses one on what it read; between 5 seconds and 10 minutes. Read only where an update root is configured |
| `SEAGULL_CONTROL_API_FLEET_INTERVAL` | `30s` | how often the control plane counts the agents the registry admits by liveness; between 5 seconds and 10 minutes, and a reading that takes longer is abandoned |
| `SEAGULL_CONTROL_API_REPLACED_CERTIFICATE_TOLERANCE` | `1m` | how long after the registry bound a renewal the agent listener still serves the certificate it replaced; `5s` to `10m` ([ADR 58](decisions/0058-a-listener-admits-an-agent-only-on-the-certificate-in-force.md)) |
| `SEAGULL_CONTROL_API_ENROLLMENT_ADDRESS` | `127.0.0.1:8447` | the enrollment listener; it presents the renewal listener's certificate and asks for none |
| `SEAGULL_CONTROL_API_ENROLLMENT_INTERVAL` | `10s` | how often one source address may enroll; `100ms` to `1h` |
| `SEAGULL_CONTROL_API_ENROLLMENT_BURST` | `4` | enrollments one source address may ask for at once above that |
| `SEAGULL_CONTROL_API_TRACKED_ENROLLING_SOURCES` | `8192` | source addresses whose enrollments are counted at once |

The control plane authenticates a caller by certificate, so it has no plaintext
mode and no mode without a caller authority: without one there is nobody to be
authorised as. An unset session key is drawn at random, which means sessions stop
being spendable when the process stops.

It also reads `SEAGULL_BACKBONE_BROKERS` and the ruleset topic, and reads that
topic whole before it serves: a control plane that had seen half the log would
report an estate nobody has. It holds the only mutating connection to the
relational store and takes the `SEAGULL_ALERT_STORE_*` settings above.

Between reading the log and serving, it publishes the rule tree it is given as
the installation's first ruleset, under the name `the installation`, which no
caller can carry. A deployment mounts the tree the engine starts on, so the two
name one ruleset and a rule the engine already ran cannot be published again at
its revision asking something else. It activates that ruleset while nothing is
active or what is active is the installation's own — an upgrade whose tree
changed — and never moves a pointer a person wrote. What it did is logged:

| Event | Level | Meaning |
|---|---|---|
| `starting_ruleset_published` | info | the tree was not in the log and is now a version |
| `starting_ruleset_activated` | info | the pointer was moved to the tree, with what it replaced |
| `starting_ruleset_empty` | warning | the tree holds no rules; nothing was published and the pointer was left |
| `starting_ruleset_refused` | error | the log already holds one of the tree's rules at its revision asking something else; nothing was written, with the rule and the revision |

A start that found the tree published and the pointer settled logs none of
them. A tree that cannot be read, does not compile, contradicts its own cases
or is heavier than the topic carries keeps the control plane from starting. See
[ADR 51](decisions/0051-the-rules-an-installation-starts-from-are-its-first-publication.md).

It writes the agent topic rather than reading it: what it decided about an agent
is published there for the gateway, and a decision the backbone did not take is
carried again on the next sweep. Its connection to the telemetry store answers
two questions — when an agent was last heard from, and what its newest status
report and assessment said — and writes nothing.

It writes `security.agents.findings` too, and never reads it. A renewal is asked
of the registry, under the agent's row lock, before the authority signs it, so
one the registry refuses spends no signature. One presented with a certificate a
renewal had replaced is refused that way and kept in `agent_replaced_certificates`
beside the certificate trail, one row for each agent and certificate in force,
until another certificate is bound or the agent is no longer admitted. Every
`SEAGULL_CONTROL_API_ANNOUNCE_INTERVAL` it publishes what the registry decided and
the log has not taken as `replaced_certificate` findings, which say where the
certificate was used and never which one it was, and it decides an open one again
every day; see
[ADR 57](decisions/0057-a-place-is-a-run-and-a-renewal-is-refused-before-it-is-signed.md).

```text
seagull_control_agent_certificates_renewed_total{outcome="renewed|replaced|refused|rate_limited|unidentified"}
seagull_control_agent_findings_published_total{outcome="published|refused|unrecorded"}
seagull_control_agent_findings_outstanding
```

The agent listener serves the policy, the update offer, a package and its
descriptor only on the certificate the registry binds the agent to, or on the one
it replaced for the tolerance above. Any other is refused
`403 agent_certificate_replaced`, counted, and kept in the same episode as a
refused renewal, with the route it was last refused on, which the finding's `use`
names. An agent the registry no longer admits is still told so first. Every
admission it publishes names the certificate in force and the one it replaced, by
fingerprint, renewals and issuances included, and every sweep it also writes
again, a batch at a time, the agents whose record the log holds from before the
fields existed, which are not counted as outstanding:

```text
seagull_control_agent_certificates_total{standing="tolerated|replaced"}
```

Every decision it makes is recorded in the audit trail where it is made, and the
records leave through the outbox, see [the audit trail](#the-audit-trail); the
records it wrote, by action and whether the outbox took them, the ones carried to
`security.audit`, and the ones waiting:

```text
seagull_control_audit_records_total{action,outcome="recorded|unwritten"}
seagull_control_audit_announced_total{outcome="published|refused|unrecorded"}
seagull_control_audit_outstanding
```

An installation enrolls with a token an operator minted, on a listener that
asks it for no certificate, and becomes the agent the token names: the one it
was minted for, or its prefix and the first twelve bytes of the SHA-256 of the
key it asked with. The token's secret is shown once and kept as a digest; the
token and the key are answered again with the certificate they were issued
while it is still the agent's. See
[ADR 63](decisions/0063-an-installation-enrolls-with-a-token-that-names-what-it-becomes.md).
The tokens operators minted and revoked, and the enrollments, by outcome:

```text
seagull_control_enrollment_tokens_total{outcome="minted|revoked|refused"}
seagull_control_agent_enrollments_total{outcome="enrolled|answered_again|unknown|expired|revoked|used_up|superseded|refused|rate_limited|failed"}
```

It holds the agent policies operators publish and never signs one: the signers
setting names the public keys a publication must verify under, and an agent asks
for the newest revision of its tenant that names it on the listener it renews
on. See [ADR 29](decisions/0029-an-agent-policy-is-signed-off-the-platform.md).
A policy may carry the checklist its agents assess their hosts against, and every
check is held to the contract before the policy is accepted; see
[ADR 33](decisions/0033-a-posture-is-the-newest-assessment-of-checks-an-operator-signed.md).

### query-api

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_QUERY_API_ADDRESS` | `127.0.0.1:8444` | the query listener |
| `SEAGULL_QUERY_API_TLS_CERT` | required | server certificate |
| `SEAGULL_QUERY_API_TLS_KEY` | required | server private key |
| `SEAGULL_QUERY_API_CALLER_CA` | required | the authority that signs a caller's certificate |
| `SEAGULL_QUERY_API_POLICY` | required | the policy `control-api` decides by, which decides every hunt and every listing: the subject of the caller's certificate, `events:read` or `detections:read` for a hunt, `inventory:read` or `vulnerabilities:read` for a listing, `audit:read` for the audit trail, and the tenants it may read; read at startup |
| `SEAGULL_QUERY_API_WINDOW` | `720h` | the widest stretch of time a hunt may ask about; a listing asks about what is held now and has no window |
| `SEAGULL_QUERY_API_PAGE` | `50` | records in a page when the caller asks for no limit |
| `SEAGULL_QUERY_API_PAGE_MAX` | `500` | ceiling on the page a caller may ask for |
| `SEAGULL_QUERY_API_READ_BUDGET` | `15s` | how long one read may run in the store |
| `SEAGULL_QUERY_API_MAX_ROWS_READ` | `50000000` | how much of the store one read may examine |
| `SEAGULL_QUERY_API_CURSOR_KEY` | generated | signs a page token; set it when more than one replica serves one address |
| `SEAGULL_QUERY_API_AUDIT_PUBLIC_KEY` | required | the public half of `audit-writer`'s signing key, one PEM block as `openssl pkey -pubout` writes it, that the audit trail is verified with; its identifier is logged at start (`audit_key_id`) |
| `SEAGULL_QUERY_API_MAX_BODY` | `256KiB` | ceiling on a query body |
| `SEAGULL_QUERY_API_MAX_INFLIGHT` | `32` | queries answered at once |
| `SEAGULL_QUERY_API_RATE_PER_SECOND` | `10` | per-caller query budget, at least 1; `unlimited` turns the limiter off and is logged as a warning |
| `SEAGULL_QUERY_API_RATE_BURST` | `20` | burst above that budget |
| `SEAGULL_QUERY_API_TRACKED_CALLERS` | `4096` | how many callers the limiter remembers |
| `SEAGULL_QUERY_STORE_ADDRESS` | required | ClickHouse address, read only |
| `SEAGULL_QUERY_STORE_DATABASE` | `seagull` | the database `store-migrator` migrates |
| `SEAGULL_QUERY_STORE_USER` | `query-api` | its own user, which reads and writes nothing, made by `store-migrator` |
| `SEAGULL_QUERY_STORE_PASSWORD` | empty | its own password, read from `..._FILE` |
| `SEAGULL_QUERY_STORE_TLS` | `true` | verify and encrypt the native connection; development Compose explicitly sets `false` |
| `SEAGULL_QUERY_STORE_TLS_CA` | unset | authority the store must chain to; the system pool when unset |
| `SEAGULL_QUERY_STORE_TLS_SERVER_NAME` | unset | name the store certificate must carry; the dialled host when unset |
| `SEAGULL_QUERY_API_START_TIMEOUT` | `30s` | how long it waits for the backbone to describe the audit topic before it refuses to start |

and the backbone's own settings (`SEAGULL_BACKBONE_*`, above), as `query-api` on
its principal: the audit topic is the one topic it writes.

There is no plaintext mode and no mode without a caller authority: the scope a
query is answered within comes from the caller's certificate, so without one
there is nobody to be authorised as. The write timeout has to outlast the read
budget or a query is cut off after the store has already paid for it, and the
process refuses to start when it does not.

Every question it answers is recorded on `security.audit` before the answer
leaves: one event on the chain of each tenant the question was asked within, with
the dataset and the window (a listing's is the instant it was asked) and never
the values it was asked with or what it found. An answer whose record the backbone
did not acknowledge is not given: the caller is answered
`503 question_not_recorded` with `Retry-After`. A caller the policy refuses is
recorded as refused, on the platform's chain, and refused whether or not the
record could be written:

```text
seagull_hunt_audit_records_total{outcome="published|refused"}
```

The audit trail is read on the same listener, by a caller the policy grants
`audit:read`: the chains of the tenants it holds, and the platform's chain only
when its binding is of the platform. `POST /v1/audit/entries` lists entries newest
first within a window no wider than `SEAGULL_QUERY_API_WINDOW`, by chain, action,
actor or target; `POST /v1/audit/checkpoints` lists one chain's checkpoints newest
first; an export pages through either with its cursor. `POST
/v1/audit/verification` verifies one chain a page at a time, `limit` records a
page (at most 4096), its cursor carrying where it stands, signed with the chain
it was asked for: a chain pruned past where it stood answers `422
pruned_while_verified`, and the verification starts again. Each of them is a
question of the read plane and recorded as one on the chains it read.

## The acknowledgement contract

An agent may drop its local copy of a batch only when the gateway answers `200`
with `accepted`, `durable` and a `received` count equal to what it sent. Every
other answer means the agent keeps the batch and retries:

| Status | Meaning for the agent |
|---|---|
| `200` | the backbone owns the batch; drop the local copy |
| `400` | the payload is not a valid batch; do not retry unchanged |
| `403` | the platform takes nothing from this connection: no usable agent identity, no registration placing the agent in a tenant (`agent_not_registered`), or a registration it stopped honouring (`agent_not_admitted`); keep the batch |
| `413` | the body is above the gateway ceiling (`batch_body_too_large`), or decoding it would hold more than the gateway holds at once (`batch_too_large`); send smaller batches |
| `415` | the batch was not sent as protobuf |
| `422` | a record failed admission, or weighs more than its topic carries; the answer names the index and the field, and the record is refused for good |
| `426` | the protocol version is not supported by this gateway |
| `429` | the agent is above its budget; back off |
| `503` | the batch was not made durable (`backbone_unavailable`), the gateway has no room for it now (`gateway_at_capacity`), or it cannot confirm it holds every decision about agents (`roster_stale`); retry after `Retry-After` |

A `durable` answer means every in-sync replica holds the batch: a production
backbone keeps three replicas and acknowledges nothing fewer than two of them
hold.
Delivery is at least once. Duplicate suppression belongs to the consumers,
keyed on `event_id`, which the producer derives deterministically. The gateway
holds no deduplication state, which is what keeps it stateless and horizontally
scalable.

## Event time

Three timestamps are distinct and never collapsed:

- `time.event_time` — when it happened on the endpoint, written by the producer.
- `time.observed_time` — when the collector saw it, written by the producer.
- `reception.ingest_time` — when the platform accepted it, written by the gateway.

The gateway replaces the whole `reception` message and the identity fields in
`origin`, so a producer cannot choose its own identity, tenant, or place in the
platform's timeline. `origin.agent_id` is the common name of the verified client
certificate and `origin.tenant_id` is the tenant the registry recorded that agent
in, read from the admission record on `security.agents` rather than from the
gateway's configuration; an agent with no registration is refused with `403`
before its body is read.

## The backbone topology

Twenty-two topics, declared once in `internal/broker` and applied by
`backbone-migrator`:

| Topic | Partitions | Retention | Largest batch | Why |
|---|---|---|---|---|
| `security.events.raw` | 12 | 7 days | 1 MiB | admitted telemetry, keyed by agent |
| `security.events.quarantine` | 3 | 30 days | 1 MiB + 64 KiB | refused records, kept longer because they are the ones still waiting to be read |
| `security.detections` | 6 | 30 days | 1 MiB | what the rules decided, keyed by the agent it is about; narrower than the stream it is made from and kept as long as a refused record, for the same reason |
| `security.detections.quarantine` | 3 | 30 days | 1 MiB + 64 KiB | records the detection writer could not store; one quarantine per stream, because a refused record's partition and offset only mean something alongside the topic they came from |
| `security.inventory.raw` | 6 | 30 days | 4 MiB + 64 KiB | what an asset was observed to have, keyed by the asset so its scans are read in the order they were written, which is what decides whether an item is still installed; kept long enough that the projection can be rebuilt by replaying it |
| `security.inventory.quarantine` | 3 | 30 days | 4 MiB + 128 KiB | records the inventory projector could not store, for the same reason the other two quarantines are apart |
| `security.rulesets` | 1 | compacted, kept | 1 MiB | every published ruleset under its own content id, plus one `active` key naming the one to run; one partition because a version and the record activating it are only meaningful in the order they were written |
| `security.agents` | 1 | compacted, kept | 1 MiB | the last thing the control plane decided about each agent, keyed by the agent; one partition because the last record about an agent has to be the last one every gateway sees |
| `security.advisories` | 1 | compacted, kept | 1 MiB | the newest version of every advisory the platform holds, keyed by its source and id, and the newest attempt to follow each feed, keyed by the feed; one partition so the advisories an attempt published are read before the record accounting for them |
| `security.advisories.quarantine` | 1 | 30 days | 1 MiB + 64 KiB | records the advisory writer could not store |
| `security.agents.status` | 3 | compacted, kept | 1 MiB | what every agent last said of itself, keyed by the agent, so the newest report of each one is there for a reader that starts long after it was written, and one agent's reports are read in the order they arrived |
| `security.agents.status.quarantine` | 1 | 30 days | 1 MiB + 64 KiB | reports the status projector could not store |
| `security.assessments` | 3 | 30 days | 1 MiB | every assessment agents made of their hosts, keyed by the agent so its assessments are read in the order they arrived; not compacted, because the ones before the newest are what a posture was |
| `security.assessments.quarantine` | 1 | 30 days | 1 MiB + 64 KiB | assessments the assessment projector could not store |
| `security.findings` | 6 | 30 days | 1 MiB | every decision the vulnerability matcher made and the assessment it made it in, keyed by the agent so one asset's decisions are read in the order they were made, an assessment after the findings it covered |
| `security.findings.quarantine` | 1 | 30 days | 1 MiB + 64 KiB | finding records the finding writer could not store |
| `security.agents.findings` | 3 | 30 days | 1 MiB | every decision about what the platform found about an agent, keyed by the agent, written by the fleet judge and by the control plane, each for its own kinds; not compacted, because the judge reads its own decisions back to learn which findings it left open |
| `security.agents.findings.quarantine` | 1 | 30 days | 1 MiB + 64 KiB | decisions the agent finding writer could not store |
| `security.gateways` | 1 | compacted, kept | 1 MiB | the newest beacon of every gateway, keyed by it: whether it admits what agents send, which is how the fleet judge tells a silent agent from a platform that stopped listening |
| `security.agents.refusals` | 3 | 7 days | 1 MiB | what the gateways refused of a certificate a renewal had replaced, gathered per agent and keyed by it, for the fleet judge to make findings of; not compacted, because every record is a count the judge adds |
| `security.audit` | 3 | 30 days | 1 MiB | what people, agents and the platform did that a review has to reconstruct, keyed by the chain the event belongs to so each chain is read in one order; kept at least a week, longer than its writer is away |
| `security.audit.quarantine` | 1 | 30 days | 1 MiB + 64 KiB | audit records the audit writer could not chain |

**Partitions and replication are refused, never converged.** Records are keyed
by `agent_id`, so growing the partition count moves an agent to a different
partition and silently ends the per-agent ordering that stateful detection will
depend on. The migrator reports the divergence and stops; changing the shape of
a live topic stays an operator's decision.

**Retention, cleanup and compression do converge.** They describe how long the
backbone keeps what it already ordered, so a run brings them back to the
declaration and reports what it changed.

**The largest batch converges too, and is verified as a promise.** Each topic
carries the largest record its producers may write plus 64 KiB for the key, the
headers and the framing, never less than the 1 MiB a broker takes by default, and
a quarantine 64 KiB more than its stream, because a refused record is copied
whole with its reason beside it. Every producer builds batches no larger than its
topic declares. A topic carrying less than the declaration would refuse a record
the platform already admitted, so a process facing one refuses to serve, as it
does for a cleanup policy that disagrees; the declaration is derived from the
record ceilings and is not a setting
([ADR 37](decisions/0037-a-record-is-bounded-by-what-its-topic-carries.md)).

**Startup verifies rather than assumes.** Readiness reaches the brokers, not the
topics, so a gateway whose topic is missing starts, reports itself healthy, and
then fails every batch an agent sends. A topic with the wrong shape is worse:
one partition instead of twelve works perfectly and only collapses the per-agent
ordering. The gateway and the writer describe their topics first and refuse to
serve when one is missing or reshaped:

```bash
docker compose -f deploy/compose.yaml run --rm backbone-migrator
```

Retention drift is logged as `backbone_topology_drift` and does not stop a
process: refusing to admit telemetry over a setting the process cannot fix would
trade the stream for the window.

## The backbone's principals

On a backbone that authenticates, every component reaches it as itself: its
principal and its consumer group are its name, and what it may do there is the
grant `broker.Topology.Grants` names. A component may write the topics it
produces, read the ones it consumes or follows, read the configuration of every
topic it touches, use its own group if it consumes in one, and describe the
groups whose positions it waits on; nothing administrative, and nothing else.

| Component | Writes | Consumes in its group | Follows whole | Observes |
|---|---|---|---|---|
| `ingest-gateway` | events, inventory, status, assessments, gateways, refusals | | agents | |
| `control-api` | agents, agent findings, rulesets, audit | | rulesets | |
| `analysis-engine` | detections | events | rulesets | |
| `event-writer` | events quarantine | events | | |
| `detection-writer` | detections quarantine | detections | | |
| `alert-writer` | | detections | | |
| `inventory-projector` | inventory quarantine | inventory | | |
| `status-projector` | status quarantine | status | | |
| `fleet-judge` | agent findings | | status, agents, gateways, agent findings, refusals | |
| `agent-finding-writer` | agent findings quarantine | agent findings | | |
| `assessment-projector` | assessments quarantine | assessments | | |
| `advisory-importer` | advisories | | advisories | |
| `advisory-writer` | advisories quarantine | advisories | | |
| `finding-writer` | findings quarantine | findings | | |
| `vulnerability-matcher` | findings | inventory, advisories | | `inventory-projector`, `advisory-writer`, `finding-writer` |
| `audit-writer` | audit quarantine | audit | | |
| `query-api` | audit | | | |

`backbone-migrator` makes them. On a backbone that authenticates it reads
`SEAGULL_BACKBONE_PRINCIPALS_DIR`, a directory holding one file named after each
component with that component's password — the shape of a Kubernetes Secret
mounted as a volume — sets each component's SCRAM credential, grants what is
missing and revokes whatever else a component's principal holds, and leaves every
other principal alone. It then asks as each component and refuses to finish while
one can see a topic, read a topic's configuration or describe a group its grant
does not name: a broker that enforces no ACL, an ACL granted to every principal and
a component made a superuser all fail the run. Each process reads its own password
through `SEAGULL_BACKBONE_SASL_PASSWORD_FILE`.

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_BACKBONE_PRINCIPALS_DIR` | unset | `backbone-migrator` only: required when the backbone authenticates, refused when it does not |

What the backbone refuses a process is named and counted rather than reported as
a generic error: `seagull_backbone_denials_total{reason}` counts the connections,
group sessions, records and reads refused, `reason` being `authentication` or
`authorization`, and the readiness check `backbone-access` fails while new
refusals arrive, naming the newest, and holds again once a look finds none. A
consumer's group can no longer be renamed: a replay moves the group's offsets with
the broker's own tools.

## The store's users

Every component reaches ClickHouse as itself: its user is its name, and what it
may do there is the grant `clickhouse.Grants` names, `SELECT` on what it reads and
`INSERT` on what it adds to. No component alters, updates, deletes, truncates,
optimizes, drops or creates anything, and none manages access: the schema, its
rebuilds and the users are `store-migrator`'s. Only `audit-writer` adds to the
audit trail. `schema_migrations` is read by every component that verifies its
schema before it serves.

| Component | Reads | Adds to |
|---|---|---|
| `event-writer` | `schema_migrations` | `security_events` |
| `detection-writer` | `schema_migrations` | `security_detections` |
| `inventory-projector` | `schema_migrations` | `asset_inventory`, `asset_package_holders`, `asset_inventory_scans` |
| `status-projector` | `schema_migrations` | `agent_status` |
| `assessment-projector` | `schema_migrations` | `agent_assessments` |
| `agent-finding-writer` | `schema_migrations` | `agent_findings` |
| `advisory-writer` | `schema_migrations` | `vulnerability_advisories`, `vulnerability_affected`, `vulnerability_feed_syncs` |
| `finding-writer` | `schema_migrations` | `vulnerability_findings`, `vulnerability_assessments` |
| `vulnerability-matcher` | `schema_migrations`, `asset_inventory`, `asset_inventory_scans`, `asset_package_holders`, `vulnerability_affected`, `vulnerability_advisories`, `vulnerability_feed_syncs`, `vulnerability_findings` | |
| `audit-writer` | `schema_migrations`, `audit_entries`, `audit_checkpoints` | `audit_entries`, `audit_checkpoints` |
| `query-api` | `schema_migrations`, `security_events`, `security_detections`, `asset_inventory`, `asset_inventory_scans`, `vulnerability_findings`, `vulnerability_assessments`, `vulnerability_advisories`, `vulnerability_affected` | |
| `control-api` | `security_events`, `agent_status`, `agent_assessments`, `agent_findings` | |

`store-migrator` makes them once the schema is current, as the store's
administrator, which must manage access: `CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1`
in the reference image, and an administrator that may not is refused by name. It
reads `SEAGULL_STORE_PRINCIPALS_DIR`, a directory holding one file named after each
component with that component's password — the shape of a Kubernetes Secret
mounted as a volume — and on every run sets each component's credential again,
which replaces any other way its user had to authenticate; replaces whatever the
user holds directly with exactly its grant, in one statement; revokes every role
granted to it; and leaves every other user alone. Each change is logged as
`store_principals_changed`, and the run ends with `store_principals_current`. It
then asks as each component and refuses to finish while one cannot reach the store
with its password, or sees a table its grant does not name or misses one it does:
the store accepts a grant on a table it does not keep, so a grant the schema has
not caught up with fails here and not at a component's first read. A host restriction an operator adds to a component's
user must admit the migrator, which logs in as each component to verify.

Each process reads its own password through `SEAGULL_*_STORE_PASSWORD_FILE` and
reaches the database the migrator migrates. `make up` makes the passwords under
`.local/store-principals/`, kept once made, and Compose mounts the directory into
`store-migrator` alone and each component's file into that component alone; no
component is given the administrator's password. A password changed in the
directory is set on the migrator's next run, and a process picks it up when it
restarts.

| Variable | Default | Meaning |
|---|---|---|
| `SEAGULL_STORE_PRINCIPALS_DIR` | required | `store-migrator` only: one file per component that reaches the store, named after it, holding its password |

## The telemetry store

One table, `security_events`, holding one row per admitted event, projected from
the contract by `internal/eventstore`. A field exists there because the contract
carries it, and a test walks the protobuf descriptor to make sure the contract
cannot grow a field the store quietly stops keeping. Two columns are not the
contract's: `log_partition` and `log_offset` say where the backbone held the
record a row was written from, so a partition's events can be read back in the
order the analysis engine read them
([ADR 53](decisions/0053-a-stored-event-keeps-the-position-it-was-read-from.md)).
A row stored before positions were kept holds -1 in both, which is no record's
position; offset zero is the first record of a partition.

No column is `Nullable`: absence is the zero value, which is exactly what proto3
means by an unset field. Enums are stored under their own name with the
contract's prefix removed and lowercased, so a value added to the contract needs
no migration. A new event class does need one, which is the friction intended.

**Duplicates.** Delivery is at least once, so a crash between the write and the
commit replays a batch. The table is a `ReplacingMergeTree` ordered by
`(tenant_id, event_time, agent_id, event_id)`, so the replay collapses back to
one row, while two agents that name an event alike keep two — the agent is the
one the certificate proved, never one the payload chose. Collapsing happens
**on merge**, not on insert. A query that must not see a duplicate has to ask
for it:

```sql
SELECT count() FROM security_events FINAL WHERE tenant_id = 'acme';
```

An agent whose acknowledgement is lost sends its batch again, and the topic then
holds two records of each event. The row kept is the first arrival, the one the
engine decided from: the table's version, `arrival_precedence`, is the offset
negated, and a row without a position precedes every row with one. Its
`reception` is the first arrival's too.

**Reading in position order.** The events of a window, each partition's in the
order the topic held them, are read by the sorting key and a sort; no other
structure keeps them:

```sql
SELECT event_id, agent_id, log_partition, log_offset
FROM security_events FINAL
WHERE tenant_id = 'acme'
  AND event_time >= '2026-11-01 12:00:00' AND event_time < '2026-11-01 13:00:00'
ORDER BY log_partition, log_offset;
```

The sort holds the window in memory, about 470 bytes for each row of it: on the
development host a day of nine million events took 5 seconds and 4.1 GiB.

**Retention.** `TTL event_time + INTERVAL 365 DAY`. A security store without
retention fills disks; changing the window is a later migration.

**Schema changes** are versioned SQL embedded in the binary and applied by
`store-migrator`, never at process startup. `event-writer` verifies at startup
that every migration it ships is applied, and refuses to run otherwise:

```bash
docker compose -f deploy/compose.yaml run --rm store-migrator
```

Neither a sorting key nor an engine can change in place, so a migration that
changes either rebuilds the table ([ADR 34](decisions/0034-a-stored-event-is-named-by-the-agent-that-sent-it.md)):
`store-migrator` copies it into a table ordered the new way while the writers
keep writing, exchanges the two names, waits for the inserts already on their
way to the old table, copies what reached it after the first copy began, and
drops it. It logs `table_rebuild_started`, one
`table_rebuild_partition_copied` per partition, `table_rebuild_exchanged` and
`table_rebuild_finished`, and a run stopped anywhere carries on from the state
the store was left in. The store needs room for two copies of the table while
it runs, and the migrator's account must be able to create, exchange, detach,
attach and drop tables in its database. Migration 9 rebuilds `security_events`
to its sorting key and migration 13 to the version that keeps the first arrival;
on the development host twenty million events took under a minute for the first,
and ten million 22 seconds for the second.

**Scaling** is horizontal. One `event-writer` is a single sequential loop —
poll, write, commit — with no worker pool and no buffering, because at 5000-row
batches there is nothing for concurrency to win. More throughput means more
instances of the process, and the topic's partitions divide between them.

**Quarantine.** A refused record is published to `security.events.quarantine` as
the bytes that arrived, with `quarantine-reason`, `quarantine-detail`,
`source-partition` and `source-offset` as record headers. It is replayable by
construction, and wrapping an unparseable payload in a second schema — which
would itself have to parse — is avoided. Payloads are never logged: a refused
record can carry an attacker's input, and the position is enough to fetch it.

## The inventory projection

Three tables hold what an asset currently has, projected from the contract by
`internal/inventorystore` and written by `inventory-projector`. The same rule
holds as for telemetry: a field exists there because the contract carries it, and
a test walks the protobuf descriptor so the contract cannot grow a field the
store quietly stops keeping. Items are walked into rather than treated as a leaf,
because the projection is one row per item.

- **`asset_inventory`** — one row per `(tenant_id, agent_id, kind, item_id)`,
  carrying the item's own fields and `last_seen`. The identity is derived by the
  platform as a digest over the kind and the length of every identifying part,
  never read off the wire, so a replay lands on the row it wrote the first time.
- **`asset_inventory_scans`** — one row per `(tenant_id, agent_id, kind)`, holding
  the `scanned_at` of the newest full enumeration.
- **`asset_package_holders`** — one row per `(package, tenant_id, agent_id,
  item_id)`, where `package` is a name a distribution's advisories may give the
  package (`vulnerability.PackageNames`): the source it was built from for Debian,
  Ubuntu, Alpine and Rocky Linux, the binary for AlmaLinux. It is ordered for
  "which assets hold package X", which `asset_inventory` is not, and is written in
  the same batch as the package rows it names. It says where to look and never
  what is there: whether the asset still has the package, and at which version, is
  read from `asset_inventory` against the newest scan.

**What is current.** The items of a kind on an asset are those whose `last_seen`
is at or after that asset's `scanned_at` for that kind:

```sql
SELECT item.package_name, item.package_version
FROM asset_inventory AS item FINAL
INNER JOIN (
    SELECT tenant_id, agent_id, kind, max(scanned_at) AS scanned_at
    FROM asset_inventory_scans
    WHERE tenant_id = 'acme'
    GROUP BY tenant_id, agent_id, kind
) AS scan
ON item.tenant_id = scan.tenant_id AND item.agent_id = scan.agent_id AND item.kind = scan.kind
WHERE item.tenant_id = 'acme' AND item.last_seen >= scan.scanned_at;
```

A snapshot moves that line and a delta never does, so a delta refreshes what it
names without retiring what it omits. An empty snapshot moves it too, which is
how a collector says the asset has none of that kind left. **Nothing is deleted
and nothing is tombstoned**: an item that went away leaves the row saying when it
was last seen, and it is out of the answer because the line moved past it. Read
the other way round, the same line is the staleness of the answer.

**Out of order.** All three tables are `ReplacingMergeTree` versioned by the
collector's clock — `last_seen` and `scanned_at` — so a record that reaches the
store late loses to the newer one it arrived behind rather than overwriting it.
As with telemetry, that collapse happens on merge, so a query that must not see a
replaced row asks for `FINAL`.

**No `PARTITION BY`.** A `ReplacingMergeTree` collapses rows of one key only
within a partition, and every candidate to partition by here is a time that moves
as the item is observed again, so partitioning would leave one installed package
as a row per month that no merge ever reconciles. The tables are bounded by
`TTL last_seen + INTERVAL 365 DAY` instead, which drops an item nobody has seen
for a year.

**Quarantine.** `security.inventory.quarantine`, on the same terms as the other
two. A record is folded whole or refused whole: one item the store cannot hold
takes its scan with it, because a scan whose items never landed would retire
everything the record was about to confirm.

## The agent status projection

One table, `agent_status`, holds the newest status report of every agent, written
by `status-projector` from `security.agents.status`. It is one row per
`(tenant_id, agent_id)`, a `ReplacingMergeTree` versioned by `ingest_time`, the
platform's clock, so a report that says it was written later never stands in for
one the platform received after it. `report` holds the report exactly as the
gateway published it, which is what reading one agent hands back; the columns
beside it are what a fleet is asked about without decoding every report. Like the
inventory tables it has no `PARTITION BY` and is bounded by a TTL of a year on
`ingest_time`.

`control-api` reads it for the agents of the page it answers, within the tenants
the caller holds, beside `last_seen`. An agent's liveness is judged when it is
read, against the interval its newest report announced:

| Liveness | When |
|---|---|
| `LIVENESS_ACTIVE` | the newest report arrived within twice its interval |
| `LIVENESS_LATE` | within five times its interval |
| `LIVENESS_SILENT` | later than that |
| `LIVENESS_STOPPED` | the newest report said the agent was stopping, however long ago |

An agent that never reported has no liveness, and silence decides nothing: no
agent is disabled or revoked because it went quiet. A page carries liveness and
`last_reported`; the report itself is carried when one agent is read.

Every `SEAGULL_CONTROL_API_FLEET_INTERVAL`, `control-api` counts the whole fleet
the same way: the agents the registry admits, pending or active, and what was
last heard of each — when its newest report arrived, the interval it announced
and whether it said it was stopping, read from the columns beside the report, a
thousand agents at a time within their tenants — judged at one instant. A
disabled, revoked or decommissioned agent is refused, so it is not counted. A
reading that fails keeps the count it last read. Each replica counts the whole
fleet and reports the same numbers. A hundred thousand registered agents are
read in 1.0 to 1.6 seconds on the development host
([ADR 54](decisions/0054-a-gateway-asks-how-often-to-report-and-the-fleet-is-counted-as-it-is-read.md)).

| Metric | Labels |
|---|---|
| `seagull_control_fleet_agents` | `liveness`: `active`, `late`, `silent`, `stopped`, and `unspecified` for an agent that never reported or whose newest report the store no longer holds |
| `seagull_control_fleet_readings_total` | `outcome`: `read`, `unreadable` |

The count is what every listing would have shown at that instant, so while
`status-projector` falls behind, agents grow late and silent in both; its
consumer lag is what tells the two apart.

**Quarantine.** `security.agents.status.quarantine`, on the same terms as the
other quarantines.

## The assessment projection

One table, `agent_assessments`, holds every assessment agents made of their
hosts, written by `assessment-projector` from `security.assessments`. It is one
row per assessment, a `ReplacingMergeTree` ordered by
`(tenant_id, agent_id, assessed_at, assessment_id)` and versioned by
`ingest_time`, so an assessment published twice merges into one row.
`assessment` holds the assessment exactly as the gateway published it; the
columns beside it name its policy and revision and count how many of its checks
passed, failed, erred, were unsupported or did not apply. It is partitioned by
the month of `assessed_at` and bounded by a TTL of a year on it.

An agent's posture is its newest assessment by `assessed_at`. `control-api`
carries it as `Agent.assessment` when one agent is read, within the tenants the
caller holds, and leaves it out of a page. A store that does not answer costs the
caller the posture and never the agent.

**Quarantine.** `security.assessments.quarantine`, on the same terms as the
other quarantines.

## The findings store

Two tables hold what the platform decided about vulnerabilities in the packages
assets hold, written by `finding-writer` from `security.findings`. Each keeps the
record exactly as the matcher published it in `record`, which is what a reader is
handed; the columns beside it are what an estate is asked about without decoding
every record.

- **`vulnerability_findings`** — one row per episode of a finding rather than per
  decision, keyed by `(tenant_id, agent_id, item_id, vulnerability_id, opened_at,
  state)` and versioned by `decided_at`. A whole assessment decides every open
  finding of its asset again, so deciding an open finding again replaces its row,
  which then says it is still open as of the newest assessment; a fix, a removal
  and a reintroduction are rows of their own, the history a reader asks for. No
  partition, for `asset_inventory`'s reason; a TTL of a year on `decided_at`,
  which an open finding never reaches while its asset reports.
- **`vulnerability_assessments`** — one row per evaluation of an asset, keyed by
  `(tenant_id, agent_id, scope, inventory_as_of, intelligence_as_of)`: a whole one,
  which an asset's open findings are held to, or one of the packages an advisory
  named. It counts what it found open and closed and how many packages it could
  not assess, and says whether the intelligence it read was stale.

**Order.** A finding stands where its newest decision says, decisions being
ordered by `inventory_as_of`, then `intelligence_as_of`, then `decided_at`. The
findings of a batch land before its assessments, so a reader that sees an
assessment has already been able to see what it covered.

**Quarantine.** `security.findings.quarantine`, on the same terms as the other
quarantines.

## The agent findings store

`agent_findings` holds what the platform found about every agent from how it
reports and presents itself, one row per finding, written by
`agent-finding-writer` from `security.agents.findings`
([ADR 56](decisions/0056-a-finding-about-an-agent-is-a-record-of-its-own-judged-only-while-the-platform-listens.md)).
A finding is a `ReplacingMergeTree` versioned by `decided_at`, so where it stands
is its newest decision, whatever order the decisions arrived in; it is ordered
by tenant, agent and finding, and has no partition, for the reason `agent_status`
has none. A closed finding leaves a year after it was last decided, and an open
one is decided again every day, so it never does.

`control-api` reads it through `SEAGULL_CONTROL_TELEMETRY_STORE_*`: the open
findings of an agent when one agent is read, at most 32, newest first; a listing
at `POST /v1/agents/findings/search`, which needs `agents:read` and is held to the
tenants the caller holds, by kind, state, agent and when the finding opened, paged
by when it opened and its identifier; and every `SEAGULL_CONTROL_API_FLEET_INTERVAL`
the open findings by kind, beside the fleet's liveness:

```text
seagull_control_fleet_findings_open{kind="silence|copied_installation|shared_identity|replaced_certificate"}
```

A reading that cannot count them publishes neither count and is counted
`unreadable`, as one that cannot count the fleet.

## The audit trail

`audit_entries` holds the security audit trail, one row per entry of a chain,
written by `audit-writer` alone from `security.audit`. Each tenant's events are
one chain, and the events of no tenant another; an entry is the event exactly as
its component published it, its sequence from 1 without a gap, and a SHA-256
digest over the previous entry's digest and the event, as `seagull.audit.v1.Entry`
writes it down, so removing, reordering or altering an entry breaks every digest
after it.

**The chain is a function of the topic.** A chain's records are keyed by it and
so read from one partition in one order, and an entry depends on nothing but the
entry before it and the record. The writer keeps nothing between batches: for
each batch it asks the store which of the batch's event identifiers each chain
already holds, then where each chain stands, and appends the rest. A batch
delivered again after a crash is found chained, an event a component published
twice is chained once, a writer that lost its partition writes rows identical to
the ones its successor writes, and reading the topic again from the start writes
nothing. That needs a store that reads its own writes: one ClickHouse with
synchronous inserts does; a replicated one needs quorum inserts and sequential
consistency on these reads, and a batch answered out of order is retried and
counted `unordered` rather than decided on.

**What it refuses goes to `security.audit.quarantine`**, counted by reason: a
record that is not an audit event, one the contract refuses, and one `misplaced`,
keyed for another chain or arriving on a partition other than the one its chain
is read from, which only a mis-keyed producer or a repartitioned topic makes.

**The table keeps every row as it was written.** It is a `MergeTree`, not a
`ReplacingMergeTree`: two different rows at one sequence are evidence, and a
merge choosing between them would erase it, which would let a credential that
may only insert replace an entry. An insert retried with the same entries is one
block (`non_replicated_deduplication_window`), and identical rows from two
writers read as one entry. It is ordered by chain and sequence, carries a bloom
filter on `event_id` for the writer's lookups, and has no partition and no TTL:
an entry leaves only with every entry before it once a signed checkpoint has
sealed them, and a chain's newest entry never does.

**Every batch ends with the chains it moved sealed.** A digest chain has no key,
so whoever can write the store could otherwise remove a chain's tail, or rewrite
it, without a trace. After a batch's entries are stored and before its position
is committed, the writer signs where each chain it moved stands, as
`seagull.audit.v1.Checkpoint` writes it down: the chain's newest sequence and its
digest, how much of the chain was pruned, the digest of the checkpoint before it,
the key's identifier and the time it signed, Ed25519 over all of it. They are
kept in `audit_checkpoints`, field for field and to the nanosecond of the
signature, so a checkpoint read back verifies with the public key alone and
nobody who verifies can sign one. A chain is never left unsigned beyond the
batch that moved it, quiet ones included; a batch that moved nothing, and a
reading of the topic again, seal nothing; a writer stopped between a batch's
entries and its checkpoints seals them when the batch is delivered again. A
checkpoint is never signed earlier than the one it follows, whatever the clock
says. A writer that lost its partition and has not noticed may seal records its
successor also sealed: both checkpoints are true and signed, and the chain goes on
from the newest (the highest sequence, then the furthest pruned, then the
earliest signed), so a chain's checkpoints are verified by following `previous`
back from its newest. One left off that path, which only such a race leaves, is held to its signature and its
digest like any other, and is superseded rather than forged.

**A chain is never extended from behind where it was sealed.** The writer reads
each chain's newest checkpoint before where the chain stands. A chain the store
holds behind it lost entries the writer signed for, and one whose entry at the
sealed sequence is another than the one sealed, where the writer reads it (the
chain's newest entry, or one the batch makes again), had it replaced: the batch is
not decided on, it is retried and counted `diverged`, and the writer stops there
with every partition it reads, so the sequences stay free, no event is skipped and
the checkpoint still proves what was there. The chain is made whole either by
putting the removed entries back, after which the waiting batch goes through, or
by reading the topic again from before them (stop `audit-writer`, reset its group
to that position within the topic's retention, start it): an entry is a function
of the topic, so they are made again, identical, and the chain goes on past its
seal. A gap larger than one batch needs `SEAGULL_AUDIT_WRITER_BATCH_RECORDS`
raised for that reading. What is altered deeper in a chain is found by verifying
it.

**The key is the installation's.** It is generated once, held by
`audit-writer` alone and never by a process the trail audits, and its public half
is what a reviewer verifies with:

```sh
(umask 077 && openssl genpkey -algorithm ed25519 -out signing-key.pem)
openssl pkey -in signing-key.pem -pubout -out public-key.pem
```

`make up` does it once into `.local/audit-signing`, which Compose mounts into
`audit-writer` and nothing else; `query-api` is handed the public half alone. `audit_checkpoints` is a `MergeTree` as
`audit_entries` is, ordered by chain and sequence with no partition and no TTL:
two checkpoints at one sequence are both kept, and a checkpoint leaves only once
the chain is pruned past it.

**A chain is verified from its newest checkpoint.** The verification follows
`previous` back from the newest checkpoint to the one the chain was pruned
through (or to its first), then reads the entries forward from there, each one
linked to the one before and every checkpoint on the way signed and matching the
entry it sealed. It reads a page at a time and stops at the first break, naming
the sequence and the cause: a sequence missing, an entry altered or one whose
link to the one before is, two different entries at one sequence, a checkpoint
missing from the path, signed by another key, or sealing another entry than the
one the store holds. `audit-writer` verifies every chain on its interval with the
public half of its key; a reviewer verifies one through `query-api` (below),
which holds the public half alone and could not sign a checkpoint to cover what it
found. Verifying proves the trail is what was sealed; what was written after the
newest checkpoint is proven by the next one, sealed when the batch ends.

**A chain is pruned only once it verified.** An entry past
`SEAGULL_AUDIT_WRITER_RETENTION` is removed in two passes. The first seals, at the
chain's newest checkpoint, that the chain is pruned through the newest
checkpoint on its path signed before the retention; the next pass at least an
hour later removes the entries up to it and the checkpoints before it, the one
the rest of the chain is verified from staying. The hour lets a writer still
sealing from the checkpoint before finish, so the chain goes on from the seal
that pruned it. A chain that did not verify is never pruned, which would seal
what was altered away, and a chain's newest entry is never removed. Removing is
`ALTER DELETE` on the two tables, granted to `audit-writer` alone; what it removes
beyond a sealed range, or the anchor of one, reads as a broken chain. Every
decision is taken from the store, so two writers keeping the trail at once seal
the same range and remove the same rows.

**Every decision is recorded where it is decided.** A component audited by the
trail never writes the store that keeps it; it writes the event, and
`audit-writer` chains it:

| Recorded | Where | When the record cannot be written |
|---|---|---|
| an agent registered, bound, moved, renewed; an alert or an incident moved; a disposition recorded or withdrawn; an agent policy, an update root, catalog or package published; a release assigned; a rollout started, changed, or moved by the platform | `control-api`, in the PostgreSQL transaction of the change, to `audit_outbox` | the change does not happen |
| a ruleset published or activated | derived from `security.rulesets` by `control-api`, once each (`audit_derived`) | recorded at the next pass; nothing the log holds is missed |
| a session opened | `control-api`, before its token is handed out | the session is not opened, `503 session_unrecorded` |
| a session ended by its holder or an administrator | `control-api`, after it ended | the session stays ended; the failure is logged and counted |
| a session refused or a permission denied to a known caller | `control-api` and `query-api`, after the rate limiter admitted the request | the refusal stands; logged and counted |
| the access policy a process is pinned to, by its digest | `control-api` at start | the process does not start |
| a question of the read plane | `query-api`, to the topic, before its answer leaves | the question is not answered |

`audit_outbox` keeps a record from the transaction that wrote it until the
backbone holds it; the announcer carries the records oldest first, removes
exactly the ones the backbone acknowledged, and is woken by every record written.
A record carried twice, by a crash before its row left or by two replicas
carrying the same rows, keeps its identifier and is chained once. A ruleset lives
on its log and not in a transaction, so the log is the outbox of its own records:
every publication and activation the log holds is recorded once under an
identifier derived from it, whichever process reads it, so a crash after the log
took a ruleset, a publish the producer reported failed and the broker kept, and a
neighbouring replica's publication are recorded too, with the session and address
of the request only when this process served it. A refusal names the tenant it
was about only when the caller holds that tenant, so a caller cannot make a chain
by naming one. What is refused faster than a caller's share, and what is refused
before a certificate is read, is counted and not recorded.

See [ADR 62](decisions/0062-the-audit-trail-is-a-chain-per-tenant-made-from-a-topic-by-its-one-writer.md).

## Vulnerability dispositions

What a person decides about a vulnerability instead of fixing it is kept by
`control-api` in the control store, beside the findings and never in them: the
matcher goes on deciding as it reads. A disposition is `IGNORED` or
`ACCEPTED_RISK`, covers one vulnerability on every asset of its tenant, or on one
agent the tenant registered, or on one package as the asset names it, and always
expires, at most 365 days after it is recorded. Its reason, and a withdrawal's,
is required, at most 1,024 bytes, with no control character but a tab or a line
break. The actor is the caller's certificate subject and the instant is the
control plane's.

| Route | Needs | Answers |
|---|---|---|
| `POST /v1/vulnerabilities/dispositions` | `vulnerabilities:write` in the tenant | `201` with the `Disposition` |
| `POST /v1/vulnerabilities/dispositions/search` | `vulnerabilities:read` | a `DispositionPage`, newest first, within the caller's tenants |
| `POST /v1/vulnerabilities/dispositions/{id}/withdrawal` | `vulnerabilities:write` | `200` with the `Disposition` and its withdrawal |

A search leaves out dispositions that expired or were withdrawn unless `lapsed`
asks for them, and answers `agent_ids` with every disposition covering one of
the agents, the tenant's that name no agent included. A malformed request is
refused with `malformed_disposition`, an agent the tenant never registered with
`disposition_names_unregistered_agent`, a disposition outside the caller's
tenants with `404 unknown_disposition`, and withdrawing one that expired or was
already withdrawn with `409 disposition_lapsed`.

- **`vulnerability_dispositions`** — one row per disposition, written once.
- **`vulnerability_disposition_withdrawals`** — one row per withdrawal, keyed by
  the disposition, so two at once are one withdrawal and one refusal.

Neither is ever updated or deleted.

| Metric | Labels |
|---|---|
| `seagull_control_vulnerability_dispositions_total` | `outcome`: `ignored`, `accepted_risk`, `withdrawn`, `refused` |

See [ADR 52](decisions/0052-a-disposition-is-kept-beside-the-findings-it-covers.md).

## The access policy

`control-api` and `query-api` read one document when they start,
`SEAGULL_CONTROL_API_POLICY` and `SEAGULL_QUERY_API_POLICY`, and neither starts
on one it refuses. A role names permissions, written `resource:action`. A
binding gives a subject, the common name of its certificate, its roles, what it
reaches and its tenants.

A permission is the platform's or a tenant's:

| Permission | Whose | What it decides |
|---|---|---|
| `events:read`, `detections:read` | tenant | hunting, within the tenants of the binding |
| `inventory:read` | tenant | listing the assets of a tenant, what each holds and how old that is, on `query-api` |
| `alerts:read`, `alerts:write`, `incidents:read`, `incidents:write` | tenant | reading and working the alerts and incidents of a tenant |
| `alerts:delete`, `incidents:delete` | tenant | acting on one somebody else holds |
| `agents:read`, `agents:write` | tenant | the registry of a tenant: registering an agent, binding its identity, its policy, the release assigned to it and its rollout |
| `rulesets:read` | tenant | reading, validating and checking rulesets |
| `rulesets:write` | platform | publishing and activating the ruleset every tenant is detected by |
| `sessions:read`, `sessions:delete` | platform | listing and ending the sessions of another subject; a caller lists and ends its own without either |
| `releases:write` | platform | publishing an update root, a catalog and a package |
| `vulnerabilities:read`, `vulnerabilities:write` | tenant | reading what people decided about the vulnerabilities of a tenant, and recording and withdrawing a disposition there; on `query-api`, listing a tenant's findings, their history and how each asset was last assessed, and reading the advisories they cite |

Every other pairing of a resource and an action is declared, and whose it is
is said in `internal/authz/scope.go`, though no route asks for it yet;
`policies` is the platform's.

A binding says what it reaches, and nothing is inferred from what it leaves out:

- `scope: platform` holds the platform permissions of its roles, and their
  tenant permissions inside the tenants it lists. It may list none,
  `tenants: []`, and then reaches the records of no tenant.
- `scope: tenant` holds only what belongs to the tenants it lists, and lists at
  least one. A role carrying a platform permission is refused under it when the
  file is read, naming the subject, the role and the permission.

An administrator of the platform and an administrator of one tenant, as
`deploy/policy.yml` writes them:

```yaml
bindings:
  - subject: dev-admin
    roles: [administrator]
    scope: platform
    tenants: [default]

  - subject: dev-tenant-admin
    roles: [tenant-administrator]
    scope: tenant
    tenants: [default]
```

Reaching the platform is never reaching every tenant: `dev-admin` reads the
agents, alerts and incidents of `default`, and of no other tenant until its
binding lists it. `make dev-pki` issues a certificate for each of the three
subjects the file binds: `caller.pem`, `tenant-admin.pem` and `admin.pem`. See
[ADR 14](decisions/0014-a-token-says-who-and-the-policy-says-what.md) and
[ADR 50](decisions/0050-a-grant-reaches-the-platform-or-the-tenants-it-names.md).

## Agent rollouts

A rollout moves the agents of a tenant, or a list of at most 10,000 of them, to a
release the newest catalog names, through between 1 and 16 waves. A wave names
at most 100 agents one by one, as a canary, or opens a share of the rollout in
percent; an agent's place is the one the contract states, so it never changes
for the rollout's life. A tenant has one rollout in force at most, and starting a
rollout supersedes the one in force. A release assigned to an agent one by one
outweighs its tenant's rollout.

| Route | Needs | Answers |
|---|---|---|
| `POST /v1/agents/update/rollouts` | `agents:write` in the tenant | `201` with the `RolloutRecord`, active at its first wave |
| `POST /v1/agents/update/rollouts/changes` | `agents:write` in the tenant | `200` with the rollout as the `RolloutChange` left it |
| `POST /v1/agents/update/rollouts/search` | `agents:read` | a `RolloutPage`, newest first within each tenant, without the agents a rollout names |
| `GET /v1/agents/update/rollouts/{tenant}/{rollout}` | `agents:read` in the tenant | the `RolloutRecord`, with the agents it names |

A rollout naming a version the newest catalog does not name is refused with
`release_not_in_catalog`, one naming an agent the tenant does not hold with
`rollout_names_unregistered_agents`, a malformed one with `malformed_rollout`, a
change that does not apply with `409 rollout_change_not_applicable`, and an
unknown rollout with `404 unknown_rollout`.

Every `SEAGULL_CONTROL_API_AGENT_ROLLOUT_INTERVAL`, the control plane reads every
rollout in force: the agents of its tenant the registry still listens to, those
its open waves reach, and their newest status report, a thousand at a time. It
records what it read as the rollout's progress, then pauses an active rollout
whose failing agents reached its `failures`, or opens the next wave once the open
one ran for its soak and enough agents run the release. A reading is written only
while the rollout stands where it was read. Resuming takes the agents last read
as failing as known.

| Metric | Labels |
|---|---|
| `seagull_control_agent_rollouts_in_force` | |
| `seagull_control_agent_rollout_readings_total` | `outcome`: `read`, `overtaken` (an operator changed the rollout meanwhile), `unreadable` |
| `seagull_control_agent_rollout_gates_total` | `step`: `opened`, `paused` |

## The vulnerability intelligence store

Three tables hold what the platform has read about vulnerabilities, projected
from the contract by `internal/advisorystore` and written by `advisory-writer`.
As for telemetry, a field exists there because the contract carries it, and a
test walks the descriptor so the contract cannot grow a field the store quietly
stops keeping.

- **`vulnerability_advisories`** — one row per version of an advisory, keyed by
  `(source, advisory_id, modified, normalization)`: the modification time the
  source gave it and the rules the platform read it with. It carries the names,
  the prose, the severities as their authors wrote them and the whole
  provenance.
- **`vulnerability_affected`** — one row per package a version affects, ordered
  by `(ecosystem, package, …)`, which is how a matcher asks. Ranges and their
  events are parallel arrays; `event_ranges` says which range each event belongs
  to, in the order the source wrote them.
- **`vulnerability_feed_syncs`** — one row per attempt to follow a feed.

**What affects a package.** The entries of the newest version of each advisory,
read with the newest rules that version was stored under, leaving out one whose
newest version withdrew it. The newest version is found among the advisories, so
a version that stopped naming the package takes it out of the answer:

```sql
SELECT entry.advisory_id, entry.event_kinds, entry.event_versions
FROM vulnerability_affected AS entry FINAL
INNER JOIN (
    SELECT source, advisory_id, max((modified, normalization)) AS newest
    FROM vulnerability_advisories
    WHERE (source, advisory_id) IN (
        SELECT source, advisory_id FROM vulnerability_affected
        WHERE ecosystem = 'Debian:12' AND package = 'openssl')
    GROUP BY source, advisory_id
) AS version
ON entry.source = version.source AND entry.advisory_id = version.advisory_id
WHERE entry.ecosystem = 'Debian:12' AND entry.package = 'openssl'
  AND (entry.modified, entry.normalization) = version.newest
  AND entry.withdrawn = toDateTime64(0, 3, 'UTC');
```

**How fresh a feed is.** Its newest attempt says when it was asked and what came
of it, `synced_at` when the platform last held everything it listed, and
`newest_listed` the newest change the feed itself lists. An attempt that failed
carries `synced_at` forward, so the answer never looks fresher than it is:

```sql
SELECT argMax(outcome, checked_at), argMax(synced_at, checked_at), argMax(newest_listed, checked_at)
FROM vulnerability_feed_syncs
WHERE source = 'osv' AND feed = 'Debian';
```

**Nothing is deleted.** A version of an advisory is never removed, and a
withdrawal is a newer version carrying `withdrawn`; the engine only collapses a
version written twice, which is what a replay does. Neither advisory table has a
`PARTITION BY` or a `TTL`: intelligence is kept for as long as the platform runs,
because a finding made from a version of it has to stay explicable after the
source has moved on. The sync attempts expire after a year.

**Quarantine.** `security.advisories.quarantine`, on the same terms as the other
three. The payload is never logged: it is what a feed on the internet wrote, and
the position is enough to fetch it.
