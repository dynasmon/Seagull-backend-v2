# 63. An installation enrolls with a token that names what it becomes: an operator mints it for one agent or for a prefix, the platform keeps only its digest and spends it once per key under its own lock, and a key it enrolled is answered again with what it was issued

## Context

[ADR 25](0025-the-platform-signs-the-identity-it-binds.md) made the control plane
the authority that signs an agent's certificate, and left the first certificate
to an operator: an installation draws its key and prints a request, somebody who
holds `agents:write` has the platform sign it, and the agent renews on its own
from then on. It deferred bootstrap tokens because `Seagull-agent-v2` was empty
and nothing would use them. The agent exists now, and under invariant 18 an
installation nobody configures by hand is a package, the platform's address and
a credential that is not an operator's. AG-006 lists what that credential must
be: high entropy, a short life, single use, scoped to a tenant, kept server-side
in a form that cannot be replayed, consumed atomically, and recoverable when the
answer is lost.

Two gaps follow from the same absence.
[ADR 24](0024-an-agent-is-registered-by-the-control-plane-and-refused-by-the-gateway.md)
registers an agent under an identifier an operator types, and nothing keeps two
tenants from choosing the same one (INT-03). And an agent back after its renewal
window holds a certificate that no longer completes mutual TLS, so it can only be
recovered by the operator visit ADR 25 describes (E2E-05).

v1 had tokens, hashed with a salt, expiring, use-counted to 100, and let the
installation name the agent it became; its replay protection encrypted each
answer under the raw token. The behaviour worth keeping is the token's lifecycle.
The parts not worth keeping are an installation choosing its own identity and a
second encryption scheme to make a lost answer safe to give again.

## Decision

**An operator mints a token; an installation spends it for a certificate; the
token, never the installation, says which agent it becomes.**

### A token names one agent, or a prefix and a count

`POST /v1/enrollment-tokens` mints one, guarded by `agents:write` in the tenant
it is for. A token is one of two kinds:

- **an agent token** names an agent already registered in the tenant, not
  revoked or decommissioned, and enrolls it once. It is how a machine an
  operator registered by hand receives its first certificate, and how an agent
  whose certificate lapsed, or whose key was lost, is enrolled again: a new key,
  the same agent, the same tenant (E2E-05). No expired certificate is ever
  accepted for anything;
- **a prefix token** enrolls up to `uses` installations, at most 10 000, each
  registered in the token's tenant as `<prefix>-<24 hex characters>`: the first
  twelve bytes of the SHA-256 of the public key it asked with. One key is always
  one name, so an installation that asks again is the same agent and not another
  one, and an identifier minted by the platform from 96 bits of a key's digest
  is out of reach of another tenant's (INT-03).

Every token expires, 30 days at most, and the expiry is required: a token that
never lapses is a standing credential. A token is listed on
`POST /v1/enrollment-tokens/search` (`agents:read`, within the tenants the caller
holds, the lapsed ones only when asked) and revoked on
`POST /v1/enrollment-tokens/{id}/revocation` (`agents:write`). Minting and revoking
are recorded in the audit trail as `ENROLLMENT_TOKEN_MINTED` and
`ENROLLMENT_TOKEN_REVOKED`, with the token named by an identifier of its own.

### The secret is shown once and kept as a digest

The secret is `sgt1_` and 43 base64url characters, 256 random bits. It is
returned once, in the answer to the mint, and the platform keeps only its
SHA-256: at that entropy a salt protects nothing. A secret is read only in the
shape it was minted in, so anything else is refused before it is looked up. It
is never logged, counted, recorded or answered again.

### An installation enrolls on a listener that asks it for nothing

`control-api` gains a third listener, `SEAGULL_CONTROL_API_ENROLLMENT_ADDRESS`,
serving `POST /v1/enrollment` and nothing else. It presents the renewal
listener's server certificate, the one server identity an agent is given to
trust before it holds anything of its own, and it **asks for no client
certificate**: the constructor refuses a TLS configuration that does. No route
there reads an identity off the connection. The trust bundle still arrives out
of band, with the token.

Anybody can reach it, so it is bounded before it reads anything: a limit per
source address (the connection's, never a header's), a 32 KiB body and an 8 KiB
header.

The request carries the token, a PKCS #10 request that names nobody or the agent
the token gives, the platform and the agent's version. The order of what the
platform decides is the order of what each step costs:

1. the secret's shape, then its digest looked up; an unknown token is
   `401 enrollment_token_refused`, the same answer for every token the platform
   does not hold;
2. the key read from the request and the name the token gives it;
3. the token revoked or expired, refused before anything is signed;
4. the request signed under that name, refused if it names another agent;
5. one PostgreSQL transaction under the token's row lock: the same token and the
   same key answered before, a token used up, the agent registered for a prefix
   token, its identity bound, the key recorded and the token's count spent.

The agent's move is attributed to the operator who minted the token, with the
token's identifier in its note, and the enrollment is recorded as
`AGENT_ENROLLED`, by the agent it became, in the token's tenant. A refusal of a
token the platform holds, for a key it could read, is recorded as a denial with
its code; a token it does not hold is only counted, since it names no tenant to
record it in and recording it would let anybody write the trail.

### A lost answer is answered again, for the key it enrolled and only that key

The token and the public key's digest are a primary key, beside the certificate
issued for them. An installation whose answer was lost asks again with the same
token and the same key and is answered `200` with the certificate it was issued,
not a new one, and the token's count is not spent again: the certificate is no
secret, and only the holder of the key can use it. Once that certificate is no
longer the agent's, because it renewed or was enrolled again, the same request
is `409 enrollment_superseded`. Another key on a used-up token is
`403 enrollment_token_used_up`. Two installations racing for a token's last use
are one before the other under its lock.

### What it becomes, by state

Enrolling binds a certificate as issuing one does: a `pending` agent becomes
`active`, an `active` one keeps its state with the new identity, and a `disabled`
one takes the new identity and stays disabled until an operator enables it. A
revoked or decommissioned agent is never enrolled, at minting or at enrollment,
which keeps ADR 24's rule that the way back from a revocation is a new
identifier.

## What this deliberately does not do

**Groups and installation constraints.** AG-006 names them as optional, and V2
has no groups. A token is scoped to a tenant and to one agent or a prefix.

**A token the agent never shows twice.** The token is a bearer credential while
it lives. Its life is short, its count is small by default and it can be
revoked; a token that leaked before it was spent is revoked, and one spent by
the wrong installation is an agent an operator revokes.

**Proxy-aware rate limits.** The limit is per connection address. Behind a load
balancer that is the balancer's, and the limit must be set for that. The
platform trusts no header for it.

**An enrollment for an expired certificate.** E2E-05 is answered by an operator
who decides the agent is still the machine it was. A grace period on an expired
certificate would let anybody holding a stolen key renew it past the moment the
estate meant it to stop.

## Consequences

- **`control-api` serves three listeners**, in two trust domains and one that has
  none. The third is one route in the process that already signs, which ADR 25's
  reasoning for the second applies to unchanged.
- **The registry holds two new tables**: `enrollment_tokens`, which keeps the
  digest and never the secret, and `agent_enrollments`, which keeps the
  certificate each token and key were answered with. Neither is written outside
  `control-api`.
- **The contract carries three new audit actions**, 20 to 22, so `audit-writer`
  and the read plane learn them with `Seagull-contracts` v0.30.0.
- **An agent's identifier may now come from the platform.** Operators who
  register by hand keep choosing theirs; INT-03 is closed only for the agents a
  prefix token names, and an identifier typed by an operator in two tenants
  stays the operator's collision to avoid.
