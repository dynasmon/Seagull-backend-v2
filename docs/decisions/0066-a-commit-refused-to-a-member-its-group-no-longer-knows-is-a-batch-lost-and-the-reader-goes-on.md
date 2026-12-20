# 66. A commit refused to a member its group no longer knows is a batch lost, and the reader goes on: it is counted and said once, the client rejoins by itself, and whoever holds the partition next reads the batch again

> Amends [ADR 65](0065-recovery-is-proven-on-the-executables-a-commit-builds-and-judged-by-what-the-platform-kept.md):
> a reader whose group refuses a commit because it no longer knows the reader's
> session is a failure the suite now proves the platform rides out, as it proves
> a commit that reached no broker is made again.

## Context

Every backbone reader polls a batch, makes what it did with it durable, commits
the group's position and only then lets the group rebalance
(`internal/broker/consumer.go`, franz-go's `BlockRebalanceOnPoll`). Until this
decision, any partition the commit's answer refused was the commit's failure:
`Consume` returned it, and the process ended with exit 1.

A reader that stops answering for longer than its 45 s group session while it
holds a batch it has not committed (a long pause, a starved or frozen container,
a store call that hangs) is removed from its group, which gives its partitions to
the others. When it comes back it finishes the batch and commits under its old
member and generation, and the coordinator refuses every partition with
`UNKNOWN_MEMBER_ID`, or `ILLEGAL_GENERATION` when it still knows the member but
has moved past its generation. franz-go v1.22.4 rejoins on either answer by
itself (`commitHasFatalMemberError`) and still hands the answer to the callback,
so the reader ended a process its client was already recovering.

BE-042 met it while choosing how to load its readers, and it was reproduced on
2026-12-19 in the chaos suite: the event writer, frozen 60 s between storing a
batch and committing it, ended at its next commit with `UNKNOWN_MEMBER_ID` and
was started again. Nothing was lost or doubled; the cost was a process ended
and started again each time a busy reader outlived its session, and an alert
that said only that it restarted. An idle reader frozen past its session did not
end: the end of its session reaches its poll, and it rejoins. ADR 65 fixed the
same class of defect for a commit that reached no broker, and left this one,
since a refused commit is the group's answer and not a transport's.

The scenario written for this found a second gap: ten of the twelve readers
built their backbone consumer without a logger, which `broker.NewConsumer`
replaced with one that discards. The consumer's only line until then was the
analysis engine's, which passed one, so nothing showed it; a line the contract
declares for every reader would have reached the output of two.

## Decision

**A commit the group refuses with `UNKNOWN_MEMBER_ID` or `ILLEGAL_GENERATION`
is a batch lost, not a failure.** The reader counts it on
`seagull_backbone_batches_lost_total`, by `reason`, writes `batch_lost` once at
warning with its topics and the reason and never a record, lets its group
rebalance, and goes on reading what the group gives it once its client has
rejoined.

**A batch is committed only by a member the group says holds its partition.**
The refused commit is not made again. franz-go ends a session the group no
longer knows by handing back every partition it held as lost and clearing what
it had not committed, before it joins again as a new member; a member whose
generation the group moved past rejoins as itself and revokes, clearing them
too, the partitions the group now gives another. Whoever reads a partition next
reads the lost batch again from the last commit, as after any crash.

**Every other refused commit still ends the process**, and a commit that reached
no broker is still made again for up to 30 s (ADR 65).

**A backbone consumer is refused without a logger**, as it is without metrics,
and every reader hands it the process's: a line the contract declares for every
reader is written by every reader's process.

**A reader that keeps losing its session is seen, not restarted.**
`SeagullBackboneBatchesLost` warns once a reader has lost three batches in a
quarter of an hour, the count at which `SeagullProcessRestarting` warned when
each loss ended the process.

## What this deliberately does not do

**Lengthen the session.** A longer session makes the refusal rarer, hides why a
reader stopped answering and slows every failover.

**Leave the restart to an orchestrator.** A refusal the client recovers from is
not a reason to end a process.

**Treat any other refusal as a batch lost.** franz-go rejoins by itself only on
these two answers. It holds a commit back while it joins and syncs, which is
when a group answers `REBALANCE_IN_PROGRESS`. `FENCED_INSTANCE_ID` means another
instance took this one's static membership, and rejoining would fight it for
the slot; no reader here declares one. A reader that cannot tell why its group
refused it still stops.

## Consequences

- **A lost batch is done twice**: once by the reader that lost it and once by
  whoever reads its partition next, which is now often the same process, without
  a restart in between. A reader whose session ended may also deliver what its
  client had already fetched before handing the partitions back, and that batch
  is lost the same way.
- **No reader holds anything across batches that a second delivery counts
  twice.** The writers and projectors keep nothing between batches and write
  rows named by their identity; the audit writer reads each chain's head from
  the store for every batch and skips what is at or behind it; the matcher reads
  its earlier decisions from the store; the analysis engine's state names the
  event each observation came from, so folding a batch again counts nothing twice
  ([ADR 23](0023-state-is-owned-by-the-partition-and-rebuilt-by-reading-it-back.md));
  and the alert writer remembers only which warnings it already wrote.
- **A crash between the refusal and the rejoin** leaves the group's position at
  the last commit, so the batch is read again, as after any crash.
- **`seagull_backbone_commit_errors_total` counts only the refusals that end a
  process**; a lost batch is counted apart, at zero from the reader's start, so
  the alert sees the first one.
- **The chaos suite holds it**: an event writer frozen past its session between
  its write and its commit keeps running, counts the batch lost, hands its
  partitions back as lost, and every acknowledged event is stored once.
