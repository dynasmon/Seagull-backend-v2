-- The tokens an installation enrolls itself with. A token is a credential, so
-- its secret is kept only as its SHA-256, which is how an enrollment finds it,
-- and the token is named everywhere else by its identifier. It names one agent
-- its tenant registered, enrolled once, or a prefix the platform names each
-- installation under, enrolled up to its uses; `used` and the revocation are
-- the only columns ever changed, under the row's lock.
CREATE TABLE IF NOT EXISTS enrollment_tokens
(
    token_id       TEXT        PRIMARY KEY,
    secret_sha256  BYTEA       NOT NULL UNIQUE CHECK (octet_length(secret_sha256) = 32),
    schema_version INTEGER     NOT NULL,
    tenant_id      TEXT        NOT NULL,
    agent_id       TEXT        NOT NULL DEFAULT '',
    name_prefix    TEXT        NOT NULL DEFAULT '',
    uses           INTEGER     NOT NULL CHECK (uses > 0),
    used           INTEGER     NOT NULL DEFAULT 0 CHECK (used >= 0 AND used <= uses),
    note           TEXT        NOT NULL DEFAULT '',
    minted_by      TEXT        NOT NULL CHECK (minted_by <> ''),
    minted_at      TIMESTAMPTZ NOT NULL,
    expires_at     TIMESTAMPTZ NOT NULL,
    revoked_by     TEXT        NOT NULL DEFAULT '',
    revoked_at     TIMESTAMPTZ,

    CHECK ((agent_id = '') <> (name_prefix = '')),
    CHECK (agent_id = '' OR uses = 1),
    CHECK (expires_at > minted_at),
    CHECK ((revoked_by = '') = (revoked_at IS NULL))
);

CREATE INDEX IF NOT EXISTS enrollment_tokens_by_age
    ON enrollment_tokens (tenant_id, minted_at DESC, token_id DESC);

-- One row for each installation a token enrolled, keyed by the token and the
-- SHA-256 of the public key it asked with: asking again with both is the same
-- enrollment, answered with the certificate kept here while it is still the
-- agent's, and two installations racing on one token are one row and one
-- refusal.
CREATE TABLE IF NOT EXISTS agent_enrollments
(
    token_id        TEXT        NOT NULL REFERENCES enrollment_tokens (token_id),
    key_sha256      BYTEA       NOT NULL CHECK (octet_length(key_sha256) = 32),
    agent_id        TEXT        NOT NULL REFERENCES agents (agent_id) ON DELETE CASCADE,
    fingerprint     TEXT        NOT NULL CHECK (fingerprint <> ''),
    certificate_pem BYTEA       NOT NULL,
    enrolled_at     TIMESTAMPTZ NOT NULL,

    PRIMARY KEY (token_id, key_sha256)
);
