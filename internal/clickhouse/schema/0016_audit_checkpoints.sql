-- Where each chain of the audit trail stood when audit-writer signed it with
-- the installation's Ed25519 key, one row per checkpoint
-- (seagull.audit.v1.Checkpoint): every batch that moves a chain ends with the
-- chain's newest entry sealed, after its entries and before the batch is
-- committed. One column per line, name first, the contract's fields in its
-- order: internal/clickhouse reads this file to check the adapter keeps every
-- field the signature covers, so a checkpoint read back still verifies.
--
-- A MergeTree, as audit_entries is and for the same reason: two checkpoints at
-- one sequence are kept, never chosen between. Writers that raced over one
-- batch leave two true ones, and the chain goes on from the furthest pruned,
-- then the earliest signed; anything else is evidence a merge must not erase.
-- A retried insert of the same checkpoints is one block.
--
-- No TTL and no PARTITION BY: a chain is verified from its newest checkpoint
-- back to the one it was pruned through, so a checkpoint leaves only once
-- audit-writer has pruned the chain past it. signed_at keeps the nanoseconds
-- it was signed with, since the signature covers them.

CREATE TABLE IF NOT EXISTS audit_checkpoints
(
    chain          LowCardinality(String),
    sequence       UInt64,
    digest         FixedString(32),
    pruned_through UInt64,
    signed_at      DateTime64(9, 'UTC'),
    previous       FixedString(32),
    key_id         FixedString(32),
    signature      FixedString(64)
)
ENGINE = MergeTree
ORDER BY (chain, sequence)
SETTINGS index_granularity = 8192, non_replicated_deduplication_window = 1000
