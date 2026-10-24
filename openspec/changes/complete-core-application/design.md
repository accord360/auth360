## Context

See [proposal](proposal.md) for motivation and scope. The user has created three
crates and domain models for scoped identity, credential lifecycle and sessions.
The application crate currently exposes Clock, SessionToken and validation errors.
There is no active backend integration for these crates. Jiff is the selected
time library; preserve it and the user's directory-based identity vocabulary.

## Goals / Non-Goals

**Goals:** implement executable application orchestration, explicit transaction
ports, safe command/results, and deterministic security-focused tests for the
first password/session slice.

**Non-Goals:** implementing storage or crypto adapters, adding endpoints, or
claiming production database isolation from fake-adapter tests. Product policies
stay with their backends. Full future core capabilities remain separate changes.

## Decisions

### Rust documentation coverage

Document all existing core crates, modules, types, fields, variants, traits,
implementations, methods and test helpers with `//!` or `///` comments. Explain
purpose, scope, invariants, error conditions, secret exposure and time semantics
where relevant. Constructors must distinguish wrapping an identifier from proving
existence or authentication. Document current behavior accurately: SessionToken
currently rejects only empty input, and no completed authentication use case exists.
Do not imply planned size limits or revision checks already run.

This documentation slice changes no behavior and does not complete other tasks.
Build rustdoc including private items with missing-docs and broken-link warnings
denied; run doctests and formatting for all three core crates. Inspect private
fields, trait implementations and test helpers manually because public missing-docs
lint alone does not cover them. Avoid unrelated tests or implementation work.

### Public modules and dependency boundaries

Use `authentication/` for password commands/results/errors/use case, `session/`
for token types, validation and revocation, and `ports/` for infrastructure traits.
Keep shared boundary DTOs near their owning use case. The crate depends on domain
and Jiff; tests can use workspace UUID/Tokio dependencies. No Axum, SQLx, provider
SDK or concrete crypto dependency enters the application crate. Prefer async
ports returning Send futures and ordinary generic constructor injection over a
DI framework. Keep the existing Clock port.

Separate crates preserve the user's chosen Cargo dependency boundaries rather
than collapsing layers behind feature flags. No HTTP contracts are generated
from these Rust types. Existing UI SSR, native sensitive forms and BFF behavior
are unaffected because this change exposes no UI/API route.

### Inputs, outputs and evidence

Commands carry an explicit deployment-local IdentityScope and a bounded login
identifier. Product adapters define identifier normalization within that scope;
the core does not assume every identifier is an email. Password and session-token
wrappers do not implement Display or serialization and redact Debug. Reject
empty or oversized inputs; proposed bounds are 1024 bytes for identifiers,
1024 bytes for passwords and 4096 bytes for session tokens. Do not normalize
secret bytes. Encoded password hashes also use a redacted wrapper.

A login result exposes the bearer token through deliberate access plus session
metadata. A validated principal exposes private scoped identity/session/expiry
fields with getters. Document that its authority is a snapshot, not a reusable
capability to bypass later authorization. Never accept an arbitrary caller
IdentityRef as proof for revocation.

Credential snapshots include scoped owner, credential ID/status, credential
revision, current eligibility, identity security revision, and whether password
alone satisfies the configured policy. These are storage-sourced facts, never
trusted booleans from the calling HTTP client. Policy changes that affect login
must participate in revision/commit checks. Shared eligibility and revision value
types may be additive domain types; snapshots themselves are application DTOs.

### Ports

| Port | Contract |
| --- | --- |
| Clock | Supply Jiff time for orchestration and deterministic tests |
| PasswordVerifier | Verify encoded hashes; perform dummy verification for unknown identities; distinguish mismatch from operational failure |
| AttemptLimiter | Atomically consume/check a scope, identifier and trusted source bucket before lookup/hash work; no fail-open fallback |
| SessionTokenFactory | Produce a fresh session ID and cryptographically secure bearer secret; failure aborts issuance |
| AuthenticationStore | Load credential snapshot and atomically commit a session conditional on unchanged eligibility, policy and revisions, with audit |
| SessionStore | Load session plus current owner eligibility/revision in one consistent snapshot; atomically authorize and revoke a target with audit |

The store boundary accepts bearer tokens only for verifier derivation and lookup;
its documentation requires verifier-only persistence and prohibits plaintext
storage or logging. The concrete adapter decides the reviewed verifier algorithm.
Separate verifier traits are unnecessary until a real consumer requires them.

Transaction-specific commands express expected credential/security revisions and
scope. Return typed conflict/denial/unavailable outcomes rather than SQL errors.
No separate AuditSink is called after a successful mutation: that would allow
unaudited committed changes. No generic independent CRUD repositories.

### Password flow

Validate inputs and positive bounded session lifetime (configured at construction,
not supplied by an untrusted login request). Consume an attempt allowance before
expensive work; unavailable/denied limiter stops the flow. Load the scoped
snapshot. Unknown accounts receive dummy verification and invalid-credentials.
Verify password; reject mismatched ownership, inactive credentials, ineligible
identity, and unmet additional-factor policy without issuing a session.

After verification, get issuance time, use checked Jiff duration arithmetic and
generate a token/session ID through the factory. Commit through the transactional
store using the original snapshot revisions. The store rechecks eligibility,
policy and credential versions and rejects expiry at commit, then persists the
session verifier, issuance security revision and audit event together. Return
the token only after successful commit. Do not retry stale revisions silently.
Do not hold a database transaction during password hashing.

An unavailable commit never produces a success result, even when the adapter
cannot determine whether a remote commit completed. The library does not promise
exactly-once issuance across network failures; unused committed sessions expire.

### Validation and revocation

Validation retrieves session and current owner state consistently, checks scoped
ownership and security-revision equality, then calls the domain time/revocation
rules using the clock after the read. Identity state changes after this read can
invalidate the result; protected mutations must recheck current authority in
their own transactions. No cache or unbounded reusable principal is introduced.

Revocation accepts an acting bearer token, trusted scope and target SessionId.
The store atomically checks the acting session's lifetime, revocation, current
identity eligibility/revision, and target's scoped ownership before mutation.
It writes an audit event only on the first transition. Revoking the acting
session itself is supported; retry with that now-invalid actor fails validation.
Revocation of an already-revoked target is idempotent only with another still-valid
actor. Administrative revocation and revoke-all are separate product workflows.

### Tests and adapter contract

Use fake stores and fixed clocks to prove orchestration and denied side effects.
Simulate revisions changing between verification and commit. Assert unknown
identity invokes dummy verification, limiter failures prevent hashing, generation
and storage failures return no token, foreign-scope responses are rejected, and
expired/revoked/disabled/stale sessions yield no principal. Test token redaction,
input bounds, timestamp overflow, cross-owner denial, idempotence and self-revocation.

Document that future PostgreSQL adapters need real concurrency, transaction rollback,
audit and isolation tests before backend integration. Fake tests cannot establish
those storage guarantees. Do not introduce a production in-memory store.

## Risks / Trade-offs

- Security guarantees depend on adapters honoring transaction contracts → document
  the obligations on traits and require database contract tests at integration.
- Secret wrappers do not guarantee memory erasure → avoid clone/serialization,
  redact output and make no zeroization claim; review custody in crypto adapters.
- Application principal can become stale → recheck within protected mutations.
- Management scope is deployment-local → instances must have independently wired
  stores; cross-deployment identity is a later protocol integration, not ID reuse.
- Existing basic domain models do not persist revisions → keep issuance/current
  revision snapshots explicit rather than pretending Session alone is sufficient.

## Migration Plan

Add the application modules and focused tests without integrating the running
API. Preserve existing public domain behavior; only additive types are allowed
where required. Update package READMEs and indexes with exact scope and checks.
No database rollout, migration or UI change is needed. Reverting the new library
implementation does not change production behavior because no runtime consumer
is switched in this change.
