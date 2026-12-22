# 65. Recovery is proven on the executables a commit builds and judged by what the platform kept: they are failed from outside, a reader is killed only once what it did lies past its commit, every record is counted by its identity, a scenario stands only once a broken build fails it, and the suite runs every day, never as a check a merge waits for

> Amended by [ADR 66](0066-a-commit-refused-to-a-member-its-group-no-longer-knows-is-a-batch-lost-and-the-reader-goes-on.md):
> a commit the group refuses because it no longer knows the reader's session is a
> batch lost, counted and said once, and the reader goes on; the suite proves it
> with an event writer frozen past its session between its write and its commit.

> Amended by [ADR 68](0068-the-installed-agents-batch-is-held-twice-through-a-link-deaf-to-the-broker-never-through-a-hung-broker.md):
> the agent scenario deafens its gateway's link to the broker for 20 s instead
> of hanging the broker, since a batch the gateway gives up on in a hang may
> never land, and then kills the broker for 15 s.

## Context

BE-041 asked for durability and recovery to be proven under real failures, with
the agent in the loop. What held them had been proven from inside a process. The
integration suite restarts a reader inside an active window, rebalances, scales
up and down, takes a claimed stream from a reader, quarantines poison, refuses
an unmigrated store and keeps every acknowledged batch through a shutdown, all
with the components in the test's own process: a kill there is a cancelled
context, which runs deferred calls, lets a client leave its group and never runs
`cmd/`. The load suite slowed a stand-in for the backbone, and stopped the real
one only under components in its own process. Nothing stopped a process between
what it did and its commit, the moment at-least-once delivery exists to absorb,
and nothing failed the broker, a store or a link under the executables
production runs.

The agent's delivery through an outage had been recorded once, at backend
`331492d`, by a recorder kept in no repository, which ran the gateway and the
event writer in its own process against an agent image whose Dockerfile was not
kept. The agent's compatibility test reads that recording, `chaos.json`.

v1's recovery tests drove its ingest's pressure state against a stand-in for
Redis and called its signal handlers directly; none stopped a store or killed a
process.

## Decision

**`make test-chaos` runs the executables this commit builds against a broker and
stores of their own, fails them from outside as production fails them, and
judges each failure by what the platform kept of every record, counted by its
identity. It runs every day and by hand, and no merge waits for it.**

### The platform runs as it runs, and is failed from outside

The suite builds every executable as the images do (`make build`) and runs each
as a child process it supervises, started again whenever it exits as Compose's
`restart: unless-stopped` starts a container, after a delay that doubles from
200 ms to 5 s. They run against a Compose project of their own, `seagull-chaos`
(`deploy/compose.chaos.yaml`: Redpanda, ClickHouse and PostgreSQL on ports of
their own), which `make test-chaos` takes down with its volumes and brings up
again before every run. A process is failed by a signal (`SIGKILL`, or `SIGSTOP`
until `SIGCONT`); the broker and the stores by Docker (stopped, killed, paused,
or the broker's disk filled); a link by a TCP proxy the suite stands between a
process and what it reaches, at which the broker's `linked` listener is
advertised, and which parts the link, deafens it or narrows it.

Two harnesses were refused. The whole stack run from its images builds every
image on every run. Components run in the test's own process cannot be killed,
only cancelled, and `cmd/` is never run.

Each scenario names the agents, tenants and assets it makes after the run and
after itself, and counts only those. The detection path, the store writers, the
deciders and the agent also publish on topics of their own, created for the
scenario and deleted after it, so a group's position and a reader's state are
that scenario's alone. A scenario runs alone or in any order, and `CHAOS_RUN`
and `CHAOS_SKIP` pick the scenarios a run takes, as `go test`'s `-run` and
`-skip` do.

### A failure is judged by what was kept

A process that lived through a failure proves nothing a durability guarantee
promises, so every scenario counts:

- every event an agent sent and the gateway acknowledged is on the backbone and
  kept once in the store, and nothing is stored that was not sent; the suite's
  agents send a batch again until it is acknowledged, as the agent's spool does;
- a record the backbone holds twice, such as a batch answered `503` at the
  publish budget that landed anyway, is kept once by its identity;
- a reader that decides — the analysis engine, the vulnerability matcher, the
  fleet judge — decides each thing once, and a decision it makes again from the
  same input is the same decision but for when it was made;
- every reader's group ends committed to the end of its topic, nothing is
  quarantined but what the suite poisoned, and each process was started once,
  and once more for every time it was killed.

Each scenario also holds the platform to what `docs/observability.md` says its
failure shows ([ADR 64](0064-every-process-owes-the-signals-and-the-log-lines-its-contract-declares.md)):
the refusal logged and counted, readiness degraded and back, a reader behind and
caught up again. A recovery nobody could see fails the scenario as a lost record
does.

### A reader is killed between what it did and its commit

At-least-once delivery has something to absorb only when a reader dies after
its effect and before its commit, so that is where the suite kills one. It
freezes the reader, compares what the reader did with where its group stands,
and lets it run a few milliseconds before it looks again; once something the
reader did lies past its group's commit, the reader is killed there, frozen. The
event, detection and alert writers, the seven other store writers, the analysis
engine and the vulnerability matcher are each killed so, and each must keep
every record once. The fleet judge recalls what it decided from its own topic
rather than from a commit, so it is killed once its silences open, a second
after an agent reports again, and after being frozen through a report: each
silence opens once and closes at the report that ended it, whichever of these
the judge lived through.

### A scenario stands once a broken build fails it

A scenario that passes proves something only if it can fail. Each slice of the
suite was run against builds of the platform broken where it looks — a reader
committing before it delivers, a gateway acknowledging a batch the backbone
refused, events named by when they were received, a writer stamping its own
clock on what it stores, the matcher deciding without waiting for the owners of
the stores it reads, the judge recalling none of its decisions — and every
broken build but one failed a scenario before the slice merged. A publisher
answered by the leader alone loses nothing when the leader dies with its
followers in step, which is the failure the suite stages, so a unit test holds
every publisher to the acknowledgement of every in-sync replica, written
idempotently. The broken builds are made from a copy of the tree and are not
kept.

### Three brokers run as production runs them

Every scenario but two runs on one broker. The other two run three, as
production runs the backbone
([ADR 41](0041-production-is-the-default-and-development-is-declared.md),
[ADR 60](0060-a-component-reaches-the-backbone-as-itself-and-is-held-to-its-grant.md)):
three replicas acknowledged by two, TLS, a SCRAM principal per component held to
its grant, an authority minted by each broker. Each broker is killed in turn
under the event path, and hung in turn, and every acknowledged event is kept.
The suite's brokers sync what they write before acknowledging it, which the
image's developer mode skips. A full disk is a second broker on a 256 MiB disk
of its own, filled below Redpanda's free-space floor under the event path and
under an analysis engine.

### The agent in the loop

`make test-agent-chaos` proves the agent this repository pins,
`CHAOS_AGENT_COMMIT` in the Makefile. It fetches that commit as a one-commit git
checkout rather than GitHub's archive, since the agent's package stamps its
version from the checkout; builds the package and the agent's native test with
the agent's own Makefile; and runs them against this commit's gateway, backbone
and event writer. The native test installs the package as root under systemd
and kills the agent every 4 to 8 s while the suite hangs the broker for 20 s and
then kills it for 15 s. Every outcome the agent's stand-in for sshd decided is
counted on the backbone and in the store by its event's identifier, and only a
run that passed writes `chaos.json`. It runs as root on the scheduled job's
disposable runner (`CHAOS_AGENT_HOST=runner`); on a workstation, only in the
privileged systemd container `agent-host`, whose units that would write the
host's kernel settings are masked.

### Every day and by hand, never a check a merge waits for

`scheduled.yml` runs the suite at 05:23 UTC every day, and by hand on any
branch, on three runners: the broker, store, link, disk and detection scenarios
on one; the seven other store writers and both deciders, picked by name with
`CHAOS_RUN` and left out of the first with `CHAOS_SKIP`, on another; the agent
on the third. A failed run keeps every process's log. The whole suite takes
about 43 minutes on one machine, so `make test-chaos` gives its tests an hour,
as the job gives each runner.

A merge waits for the jobs of `ci.yml` and `codeql.yml`
([ADR 44](0044-main-takes-what-every-job-passed-and-a-release-line-moves-by-a-decision.md)),
and the suite is in neither: it takes three runners and about half an hour, and
it installs an agent as root. A branch whose change it should judge can run it
by hand before it merges.

### What it found

Building the suite found nine defects, each fixed in a change of its own before
the slice that found it merged:

- A readiness check deaf to its context held a process's readiness past
  `SEAGULL_READINESS_TIMEOUT`.
- The gateway answered an agent only when the broker did, 17 to 50 s late under
  a hung broker. It now answers within `SEAGULL_GATEWAY_PUBLISH_TIMEOUT` whatever
  the broker does, with what it holds in flight bounded by
  `SEAGULL_GATEWAY_MAX_INFLIGHT_BYTES`; a batch answered `503` at that budget may
  still land, and its identity absorbs it.
- A reader reading back its recovery window committed below where its group
  stood, so one stopped there read back one more window.
- A reader whose group session was lost kept its partitions in its assignment
  and its lag, and counted the end of the session as a failed fetch.
- A reader closing through a cut link waited about 31 s on its client's
  leave-group retries after its shutdown completed, against the bounded shutdown
  of [ADR 4](0004-one-process-skeleton.md); it now asks its group to let it go
  within 5 s, then closes.
- A reader cut off from a backbone that was up counted no failed fetch, so
  nothing alerted once its session ended; `seagull_backbone_partitions_held`, at
  zero from each reader's start, and `SeagullBackboneTopicUnread` now say it.
- A backbone readiness check asked one broker at a time, so one hung broker
  failed the readiness of a process another broker would have answered; every
  broker is now asked at once, and the first answer holds.
- A reader whose group's coordinator died could end its process: franz-go gives
  a commit up when its coordinator lookup dials the dead broker twice in a row
  (twmb/franz-go#1638), and never retries a commit whose connection closed
  before anything answered. A commit that reached no broker is now made again
  for up to 30 s.

The disk, store writer, agent and decider slices found none.

## What this deliberately does not do

**Prove exactly once.** The backbone may hold a record twice, and the store
keeps it once by its identity. Delivery stays at least once
([ADR 1](0001-durable-before-acknowledged.md)); the suite proves that what it
repeats is absorbed.

**Load or soak the platform.** How much the platform takes, and for how long, is
BE-042's. The suite's load is what keeps something in flight when it fails.

**Lose a store replica.** ClickHouse and PostgreSQL run one node each; losing a
replica is proven with BE-087, which replicates them.

**Fail the control and read planes.** The suite fails the telemetry path, the
readers behind it and the deciders. `control-api`, `query-api` and enrollment
are not run in it.

**Gate a release.** Whether a release waits for the suite is decided with the
release workflow (BE-043).

**Name a full broker disk.** A broker past its free-space floor refuses every
write, which the platform shows as refusals; nothing it exports names the disk.
Watching a broker's disk is noted for the reference deployment (BE-086).

## Consequences

- **A change to how a process acknowledges, commits, names a record or recalls
  a decision is judged by the suite**: on the day after it merges, or before,
  when its branch runs the suite by hand. A failed run names its scenario and
  keeps every process's log.
- **The suite reads the platform as an operator does**: by its settings, its
  metrics and its log events, each by name. A rename in the contract
  ([ADR 64](0064-every-process-owes-the-signals-and-the-log-lines-its-contract-declares.md))
  is a rename in the suite.
- **A broken build proves a scenario once.** The broken builds are not kept, so
  a scenario rewritten later is proven again only by breaking a build again.
- **The agent proven is the one pinned.** Moving `CHAOS_AGENT_COMMIT` is a
  change to this repository, and the evidence the agent's compatibility test
  reads is recorded again by the run that proves it.
- **The run grows with its scenarios.** A new scenario joins a runner with room,
  by name, and the hour each runner and `make test-chaos` give the suite is a
  bound it is held to.
