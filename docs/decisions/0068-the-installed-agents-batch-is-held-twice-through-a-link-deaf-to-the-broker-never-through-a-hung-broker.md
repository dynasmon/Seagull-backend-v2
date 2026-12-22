# 68. The installed agent's batch is held twice through a link deaf to the broker, never through a hung broker: a batch the gateway gives up on may never land, and the batch sent again goes out under an epoch that fences it

> Amends [ADR 65](0065-recovery-is-proven-on-the-executables-a-commit-builds-and-judged-by-what-the-platform-kept.md):
> the agent scenario deafens its gateway's link to the broker for 20 s instead
> of hanging the broker, and then kills the broker for 15 s.

## Context

The agent scenario of the chaos suite, `make test-agent-chaos`, requires the
backbone to hold some of the installed agent's events twice. Only an event the
agent sent again and the backbone holds twice shows the store keeping it once,
and only such an event fails the build in which the gateway names every event
by when it received it, the broken build the scenario stands on
([ADR 65](0065-recovery-is-proven-on-the-executables-a-commit-builds-and-judged-by-what-the-platform-kept.md)).
The duplicate was to come from the broker the suite hung for 20 s: the gateway
refuses the batch it sent into the hang at its 10 s publish budget, and that
batch was expected to land once the broker woke, ahead of the agent sending it
again.

It did not, reliably. The scheduled run of 2026-12-21 held no event twice. On a
workstation the scenario failed three of four runs of `main`, and the one that
passed owed its duplicate to an agent killed between the gateway's answer and
its spool's record, not to the hang. The gateway's admission client may cancel
a produce in flight (franz-go's `AllowIdempotentProduceCancellation`), so that
an agent is answered within the budget
([ADR 1](0001-durable-before-acknowledged.md)): at the budget the client closes
the connection that carries the request, fails the batch and moves its producer
to the next epoch. The woken broker then holds a request whose client hung up
while it was frozen. A probe of the gateway's publisher on the pinned Redpanda
saw such a batch land in one hang of six, and it has to land before the batch
sent again, which goes out under the next epoch and fences it. The agent sends a
refused batch again about 10 s after the refusal, so its retry reaches the
broker the moment the 20 s hang ends. The gate added on 2026-12-17, which killed
the broker only once the backbone took a write after the wake, took that write
for the abandoned batch; it was the agent's retry.

## Decision

The agent scenario's gateway reaches the broker through the suite's link, and
the outage deafens that link for 20 s before the broker is killed for 15 s. The
broker writes the batch the gateway sends across the deafened link; the gateway
hears nothing, refuses the batch at its budget and closes the connection; the
agent sends the batch again, and the backbone holds it twice, under two epochs
of the gateway's producer. Seven runs of seven held one batch twice this way,
and the build that names events by when they were received failed on the
outcome held as two events.

## What this deliberately does not do

- **The gateway still gives up at its budget.** An agent waits on the gateway
  for its batch, so a produce the broker has not answered is failed at the
  budget, not awaited. A refused batch that lands later stays possible, and the
  identities of its records absorb it.
- **The hung broker stays in the suite.**
  `TestAnAgentIsAnsweredWithinThePublishBudgetWhileTheBrokerHangs` hangs it
  under the event path's fleet. The installed agent meets a hung broker and a
  deafened link alike, as a refusal at the gateway's budget.
- **Nothing waits for a write between the outage's two halves.** The batch held
  twice is on the backbone before the gateway refuses it, so the broker is
  killed as soon as the link heals.

## Consequences

- **The duplicate no longer depends on timing.** The agent sends a batch every
  few hundred milliseconds, and the first it sends after the link goes deaf
  crosses on a connection the gateway already holds. A connection the gateway
  opens while the link is deaf never finishes its handshake, so no other batch
  is written unanswered.
- **A scenario that needs a batch the backbone took and the gateway never
  heard of deafens a link**, as
  `TestABatchTheBackboneTookWhileTheGatewayHeardNothingIsStoredOnce` does under
  the fleet. A hung broker cannot be counted on to write it.
- **`chaos.json` keeps `stopped_at` and `started_at`**: when the gateway stopped
  hearing the broker, and when the restarted broker answered. The agent's
  compatibility test reads only that they are at least 15 s apart.
