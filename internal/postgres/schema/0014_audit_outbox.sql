-- The audit records the control plane decided and the audit topic has not been
-- told yet, each written in the transaction of the change it describes. A row
-- leaves once the backbone holds its record: the trail is kept by the audit
-- writer, never here, and the position is the order they are carried in.
CREATE TABLE IF NOT EXISTS audit_outbox
(
    position    BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id    TEXT        NOT NULL UNIQUE,
    chain       TEXT        NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    event       BYTEA       NOT NULL CHECK (octet_length(event) > 0)
);

-- The events derived from a log, such as the ruleset log, that this store has
-- recorded, so what the log holds is recorded once however often it is read.
CREATE TABLE IF NOT EXISTS audit_derived
(
    event_id    TEXT        PRIMARY KEY,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
