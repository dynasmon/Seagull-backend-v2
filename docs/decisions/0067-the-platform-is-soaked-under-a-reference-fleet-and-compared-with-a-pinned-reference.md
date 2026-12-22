# 67. The platform is soaked under a reference fleet and compared with a pinned reference: a soak judges what the executables a commit builds kept, how they recovered and whether they grew; a comparison runs both commits in turn on one runner and calls a metric worse only when both legs are, past a share the reference measured against itself; neither is a check a merge waits for

## Context

BE-042 asked for the platform's sustained behavior to be validated, and for the
leaks and the degradation that short benchmarks miss to be caught. What existed
ran for seconds. The load suite (BE-005) drove the gateway in the test's own
process for fifteen seconds a scenario, and the writers' batch default had never
been measured end to end. The chaos suite
([ADR 65](0065-recovery-is-proven-on-the-executables-a-commit-builds-and-judged-by-what-the-platform-kept.md))
proves what the platform keeps through a failure, not what it does for hours.

Two facts of where it can run shaped the decision. GitHub ends a hosted job at
six hours, and the repository is public, so a runner of the project's own would
run a fork's pull request. And GitHub's runners are not one machine: the
comparisons below ran on AMD EPYC 7763 runners and the five-hour soak on an EPYC
9V74, each with four cores, and shared runners differ by 20 to 30% from one host
to the next, so a number written in a file means nothing on the next run.

## Decision

**`make test-soak` runs the data plane this commit builds under a reference
fleet for hours and judges what it kept, how it recovered from every burst and
outage, and whether any process grew. `make test-soak-compare` runs this commit
and a reference pinned in the Makefile in turn on one runner, and calls this
commit worse only when both of its legs are worse than both of the reference's,
past a share the reference measured against itself. Neither is a check a merge
waits for.**

### A soak runs the executables a commit builds, under the fleet production meets

The soak shares the chaos suite's harness, `tests/harness`, which a refactor
moved out of `tests/chaos` and a whole `make test-chaos` proved before and
after. It builds every executable as the images do and runs each as a
supervised child process against a Compose project of its own, `seagull-soak`
(`deploy/compose.soak.yaml`), with the settings `compose.yaml` gives it: the
gateway and every reader of the data plane, thirteen processes. The control and
read planes, the audit writer and the advisory importer are not run; the suite
publishes a fixed set of advisories before the fleet starts.

The reference fleet is 1,000 agents, each with a certificate of its own, sending
as the agent at `CHAOS_AGENT_COMMIT` sends (AG-012, AG-014, AG-024): events at a
mean of one a second each, batched as the agent batches them; a status report
every minute; an inventory of about 1,500 packages at first contact, and again
when it changes or a day later; assessments. A refused batch is sent again
unchanged after the wait the agent's link policy, copied into the fleet, draws.
One agent in ten bursts to twenty times its rate for a minute every quarter
hour, and the whole fleet loses the gateway for five minutes every hour, its
connections closed in the middle of their requests. The fleet is seeded: every
draw comes from the seed and the agent, so what it sends depends on when it
started and on nothing else.

### What a soak judges

Every fifteen seconds the soak scrapes every process once (resident memory,
heap, goroutines, descriptors, CPU, bytes allocated, each reader's lag) and the
fleet, writes the samples as it goes (`series.jsonl`), and ends with
`result.json`: the machine, the commit, the workload and its seed, and fourteen
verdicts.

- **What was kept.** Every event the gateway acknowledged is stored once, every
  agent's last acknowledged status, inventory and assessment is what the store
  holds, the fleet delivered everything it sent within fifteen minutes of its
  end, every reader committed the end of what it reads, nothing was
  quarantined, every process was started once, and the detection state refused
  no key.
- **How it served**, by the objectives of
  [ADR 64](0064-every-process-owes-the-signals-and-the-log-lines-its-contract-declares.md)
  over the whole run: 99.9% of event batches acknowledged within a second, 99%
  of events decided and 99% of detections raised within thirty seconds.
- **How it recovered.** After each burst, the fleet is current again and every
  reader's lag settles under thirty seconds for a minute within three minutes;
  after each outage, within ten. A recovery is sought until its own bound has
  run out, even when the next disturbance begins inside it, so a late recovery
  reads as its real time. The bounds were measured first: after an outage the
  fleet was current in 360 to 390 seconds on eight cores, and in 375 to 390 in
  four of five outages on four.
- **Whether it grew.** Resident memory, heap, goroutines and descriptors of
  every process are judged on the floor of each quarter hour after the first
  hour, leaving out the quarter hours an outage and its catching up fall in, by
  the Theil-Sen slope of those floors over the run. A process grew when that is
  past 10% of its median floor, or 32 MiB of resident memory, 16 MiB of heap and
  25 goroutines or descriptors where those are larger. A run that leaves fewer
  than four quarter hours judges no growth and says so; three hours is the
  shortest run that judges it, and `make test-soak` runs three hours unless told
  otherwise.

### A comparison runs both commits in turn on one runner

`make test-soak-compare` builds this commit and the reference pinned in the
Makefile, `SOAK_REFERENCE_COMMIT`, which moves only by a decision, as
`CHAOS_AGENT_COMMIT` does. It runs four legs, the reference, this commit, the
reference and this commit again, each on fresh stores with its own executables
and migrators, under the same seeded fleet: five minutes of warm-up, ten of
steady measure, then every reader stopped for six minutes while the fleet sends
and started again, and the drain. On GitHub's runner the four legs take about an
hour and forty minutes.

A leg measures, for every process, the CPU time and the bytes allocated per
event over the steady minutes; for the fleet, the p99 of an acknowledgement; for
every reader, its drain, the least-squares slope of what it committed over every
look from its first commit after the stop to the look its lag settled; and for
every process once drained, its goroutines and descriptors. A metric is worse
only when both legs of this commit are worse than both legs of the reference,
and their mean is past the reference's by the metric's share, or by its least
where it has one, so an idle process's ratios and a handful of goroutines judge
nothing.

The shares come from evidence. The reference was first compared with itself,
twice, on GitHub's runner, and each share is the larger of 10% and three times
the widest spread the reference showed: CPU per event 10%, with a least of 1 µs;
bytes allocated per event 10% and 512 B; the p99 10% and 2 ms; drains 21%;
goroutines and descriptors 10% and 25. They are declared in the suite and move
only by a decision. Under them neither comparison of the reference with itself
was called worse on anything, and a mutant event writer that classified every
batch twice, spending 24% more CPU and allocating 32% more per event, was called
worse on exactly those two.

A drain is timed over a six-minute stop because two minutes left the event
writer about two seconds of drain to measure, which spread 34% between six legs
of one binary, wider than any share worth declaring. A reader is stopped and
started again, as an orchestrator stops it, rather than frozen: a reader frozen
past its 45-second group session between a write and its commit had its commit
refused and ended its process, so a freeze restarted some readers by chance.
[ADR 66](0066-a-commit-refused-to-a-member-its-group-no-longer-knows-is-a-batch-lost-and-the-reader-goes-on.md)
now keeps such a reader running.

### Where each runs

- **The comparison runs every day** in `scheduled.yml`, on `main`, and by hand
  on any branch. A release is to run it on the commit it tags and be refused
  when it calls that commit worse; that gate is BE-043's.
- **A soak of a day or more runs by hand on owned hardware**, `make test-soak
  SOAK_DURATION=24h`. A release is to require the day-long soak of the commit
  it tags, which BE-043's gate checks.
- **A weekly five-hour soak on GitHub's runner** judges the same trends between
  releases. It is held until AG-040. On a four-core runner the hosted soak held
  thirteen of its fourteen verdicts and missed one outage's recovery, 645
  seconds against 600: the gateway refused 125 event batches at capacity in
  the middle of the drain, asking for a second, and the agents refused on their
  first attempt after the outage waited 150 to 450 seconds, because the agent's
  link policy counts a refusal at capacity as one more failure of the outage
  before it. A gateway at capacity meets returning agents the same way in
  production, so the agent is fixed (AG-040) and the fleet copies it, rather than
  the soak moving to a larger, billed runner or its bound being loosened for one
  runner.

No merge waits for either. A comparison takes an hour and forty minutes and a
soak hours, and a shared runner's noise would stop merges that changed nothing
([ADR 44](0044-main-takes-what-every-job-passed-and-a-release-line-moves-by-a-decision.md)).

### What it found

Building the soak and the comparison found these, each settled before the slice
that found it merged:

- **The store writers inserted whatever had arrived during their last insert.**
  A poll answered as soon as one record was there, so at the reference fleet
  the writers made about a hundred parts a second, and ClickHouse keeps a part
  eight minutes after merging it away: a 35-minute soak filled the disk in
  seven. Every ClickHouse writer now holds its fetch for a batch, 1 MiB or a
  second (`SEAGULL_<writer>_FETCH_MIN_BYTES`, `_FETCH_MAX_WAIT`): the events
  table took 0.99 new parts a second instead of 66, its retired parts peaked at
  462 MB instead of 5,245, and the event writer spent 0.024 cores instead of
  0.184, for about a second more between the backbone and the store, a path no
  objective is measured on. This is the writer's batch measured end to end that
  BE-005 left open. Asynchronous inserts stay off (ADR 44).
- **The gateway logged every admitted batch at info**, about 20 GB a day at the
  reference fleet. `batch_admitted` is a debug line now, ClickHouse logs at
  warning in Compose, and every container's log rotates.
- **A reader whose group session ended with a batch in hand ended its process
  at its next commit**: ADR 66.
- **The agent waits out an outage's backoff after a refusal at capacity**:
  AG-040.
- **The analysis engine's heap is the closest to its growth bound**: 13.7 MB of
  its 16 MB over the quiet quarter hours of a three-hour soak, which held. The
  weekly soak judges it over more windows.

## What this deliberately does not do

**Run for a day on a schedule.** A hosted job ends at six hours, and a runner
of the project's own would run a fork's pull request on a public repository.
The day-long run is made by hand, and a release requires it.

**Keep absolute numbers.** Only a comparison on one runner is judged.

**Measure the gateway at saturation.** A thousand simulated agents sharing the
runner's cores would measure themselves; the gateway's throughput stays with the
load suite, which runs it in the test's own process.

**Soak the control and read planes.** `control-api`, `query-api`, enrollment
and the audit writer are not run, and nothing here measures them over hours.

**Soak the agent.** The fleet sends as the agent sends; the agent's own
footprint and soak are AG-038's.

## Consequences

- **What an event costs is judged the day after a change merges**, or before,
  when its branch runs the comparison by hand, and a worse metric is named by
  its process.
- **The reference and the shares move by a decision.** Moving
  `SOAK_REFERENCE_COMMIT` is a change to this repository; the shares are
  measured again when the runner or the fleet changes, by comparing the
  reference with itself, and so are the leasts.
- **The fleet is the agent this repository pins.** Moving `CHAOS_AGENT_COMMIT`
  moves what the fleet copies, AG-040 included, and both suites prove it.
- **A release costs a day.** The day-long soak of the commit a release tags runs
  before its tag, on hardware somebody owns.
