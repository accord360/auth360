# Identity core application

Reusable password authentication, session validation and self-service session
revocation. This crate owns orchestration and outbound port contracts; consumers
supply infrastructure. It is not yet connected to the running Auth360 API.

## Use cases

| Operation | Inputs | Result |
| --- | --- | --- |
| `AuthenticatePassword` | Trusted scope/source, bounded login and password, configured lifetime | Committed session metadata and a bearer secret |
| `ValidateSession` | Trusted scope and bearer token | Scoped identity, session ID and expiry |
| `RevokeOwnSession` | Trusted scope, acting bearer token and target session ID | Revoked or already revoked |

A principal is authentication evidence at a point in time, not permission to
access a product or administer identities. Protected mutations must recheck
current authority in their own transaction. Each deployment must supply its own
stores and keys. Management and application scopes remain distinct.

## Dependency wiring

The following example is compiled as a Rustdoc test. The backend supplies a real
session reader; application tests can supply a fixed clock.

```rust
use identity_core_application::{
    ports::{clock::Clock, session::SessionReader},
    session::{error::ValidateSessionError, model::AuthenticatedSession,
              token::SessionToken, validate::ValidateSession},
};
use identity_core_domain::identity::IdentityScope;
use jiff::Timestamp;

struct FixedClock(Timestamp);
impl Clock for FixedClock {
    fn now(&self) -> Timestamp { self.0 }
}

async fn validate_request<S: SessionReader>(
    store: &S,
    trusted_scope: IdentityScope,
    bearer: &SessionToken,
) -> Result<AuthenticatedSession, ValidateSessionError> {
    let clock = FixedClock("2026-01-01T10:00:00Z".parse().unwrap());
    ValidateSession::new(store, &clock)
        .execute(trusted_scope, bearer)
        .await
}
```

Production wiring uses `identity-core-adapters::clock::SystemClock`. For login,
construct `PasswordPorts` with `CredentialReader`, `PasswordVerifier`,
`AttemptLimiter`, `SessionTokenFactory`, `SessionIssuer` and `Clock` implementations,
then pass it and a validated `SessionLifetime` to `AuthenticatePassword::new`.
A concrete adapter can implement several ports, but a use case only depends on
its required capabilities. Revocation needs `SessionRevoker` and `Clock` only.

## Storage and security contract

- Credential reads return consistent credential/identity/policy snapshots.
  Product adapters normalize lookup identifiers consistently with rate-limit keys.
- Issuance rechecks credential ownership, active status, eligibility, password-only
  policy and credential/security/policy revisions in one transaction. It also
  checks the session lifetime at commit, stores only a derived token verifier,
  and commits the authentication audit event in the same transaction. Never
  overwrite a record on ID/verifier collision. Hashing occurs before the transaction.
- Validation reads the session and current identity state consistently. Current
  eligibility and security revision are required; no cache is used by this crate.
- Revocation authenticates the acting bearer and checks current eligibility,
  revision, time and scoped target ownership inside the transaction that commits
  mutation/audit. A separate preflight authorization check is insufficient.
- Revoking an already-revoked target adds no duplicate audit event. Self-revocation
  works, but retrying with that now-revoked actor fails. A still-valid actor is
  required for idempotent target retries.
- A required dependency failure denies authentication. Unknown accounts take the
  dummy-verification path and return the same failure as a wrong password.
- Additional-factor requirements return no session; this crate does not implement
  MFA challenges. Product permission resolution is separate.
- Read raw secrets only through deliberate accessors, never logs/errors. Debug
  output is redacted, but memory zeroization is not guaranteed. Token factories
  must use cryptographically secure random material with at least 256 bits of
  independent token entropy. A record UUID is not a bearer token.

Port contracts describe adapter obligations, not implemented database or crypto
behavior. This crate includes no production persistence, limiter, password or
randomness adapter. Its test fake uses deterministic values and plaintext token
matching solely to exercise orchestration. Future PostgreSQL adapters require
real isolation, concurrency, audit rollback and collision tests before production
integration. The [adapter crate](../identity-core-adapters/README.md) now supplies tested
Argon2id verification and secure session generation; production limiter adapters
remain to be implemented.

## Limits and compatibility

| Value | Limit |
| --- | --- |
| Login identifier, trusted source key, password | Nonempty, at most 1024 UTF-8 bytes |
| Session token, encoded password hash | Nonempty, at most 4096 UTF-8 bytes |
| Session lifetime | 1–2,592,000 elapsed seconds (30 days) |

These are byte limits, not character counts. Inputs are preserved exactly; secret
whitespace is not trimmed. Hash syntax/cost limits are verified by the password
adapter. Session-token construction now rejects oversized values in addition to
empty input. Lifetime arithmetic is checked and expiry is exclusive.

Configuration is supplied through constructors; no environment variables or
runtime defaults are introduced. An example lifetime is
`SessionLifetime::from_seconds(3600)?`. The composition root must choose it,
not an untrusted login request. An ambiguous commit failure returns an error;
unused sessions that may have committed must expire normally. The library does
not retry stale snapshots or promise exactly-once issuance after network failure.

## Verification

From the repository root:

```sh
cargo fmt -p identity-core-domain -p identity-core-application -p identity-core-adapters --check
cargo clippy --locked -p identity-core-domain -p identity-core-application -p identity-core-adapters --all-targets -- -D warnings
cargo test --locked -p identity-core-domain -p identity-core-application -p identity-core-adapters
RUSTDOCFLAGS="-D warnings -D missing_docs" cargo doc --locked -p identity-core-domain -p identity-core-application -p identity-core-adapters --no-deps --document-private-items
```

Tests cover input bounds/redaction, call order, failure handling, policy denial,
revision races, time boundaries, session ownership, revocation idempotence and
independent stores. They simulate transactions rather than prove database guarantees.

Session snapshots include current authentication-method evidence. Password callers
retain the existing constructor; external sessions carry provider, link and policy
revisions without upstream secrets. Session readers must load current evidence
consistently with owner state; disabled/unlinked methods return no current evidence.
Validation rejects any mismatch. Product mutations must recheck that evidence in
their own transaction before granting authority.
