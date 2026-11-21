# Core application authentication Specification

## Purpose

Provide reusable, deployment-local authentication and session lifecycle behavior
for customer and workforce backends with explicit isolation and failure semantics.

## Requirements

### Requirement: Discoverable Rust library contracts

The core domain, application and adapters SHALL provide Rust documentation for
all existing code elements, including private fields and test helpers. Public
contracts SHALL describe relevant invariants, failure conditions and security
limitations without claiming planned behavior is already implemented.

#### Scenario: Consumer reads generated documentation
- **WHEN** a developer builds the three crates' documentation including private items
- **THEN** documented types and operations explain their current responsibilities and applicable scope, secret-handling and time rules, with no missing public documentation or broken links

### Requirement: Scoped authentication

The library SHALL require a trusted identity scope for authentication and session
operations. It SHALL reject records whose ownership differs from the requested
scope and SHALL NOT treat authentication as a grant of product permissions.

#### Scenario: Wrong directory or identity plane
- **WHEN** storage returns a credential or session owned by another directory or plane
- **THEN** the operation fails without issuing a session or authenticated result

### Requirement: Password authentication

The library SHALL authenticate only an eligible identity with an active matching
password credential and satisfied password-only authentication policy. Unknown
accounts and password mismatches SHALL share the same authentication failure.
Unknown accounts SHALL use the configured dummy password-verification path.

#### Scenario: Successful login
- **WHEN** password verification succeeds and current eligibility and revisions are confirmed during commit
- **THEN** the library returns a fresh session token and safe session metadata only after the session and audit event commit

#### Scenario: Unknown or incorrect credential
- **WHEN** the login identifier is unknown or the password does not match
- **THEN** no session is created and the same invalid-credentials outcome is returned

#### Scenario: Additional authentication is required
- **WHEN** the identity's policy requires more than the supported password evidence
- **THEN** password verification alone cannot create an authenticated session

### Requirement: Atomic issuance and security revisions

Session creation SHALL atomically recheck identity eligibility, credential
ownership/status/version, authentication policy and identity security revision
against the verified snapshot and commit the session with its audit event.

#### Scenario: Password replacement or suspension races with verification
- **WHEN** relevant identity, policy or credential state changes before the session commit
- **THEN** the stale attempt creates no session and returns no token

#### Scenario: Audit or persistence failure
- **WHEN** the session transaction fails, including its audit write
- **THEN** no successful login result is returned and the transaction leaves no partial mutation

### Requirement: Session issuance lifetime

The library SHALL accept only a positive configured session lifetime of at most
30 elapsed days, SHALL reject timestamp arithmetic overflow, and SHALL NOT issue
a session whose expiry has already passed when its persistence transaction runs.

#### Scenario: Invalid lifetime or unrepresentable expiry
- **WHEN** configuration requests zero, negative or greater-than-30-day lifetime, or issuance cannot represent the resulting expiry
- **THEN** the library fails without creating a session or returning a bearer token

#### Scenario: Delayed persistence
- **WHEN** expiry is reached before the session can be committed
- **THEN** the transaction rejects issuance without a successful-authentication audit event

### Requirement: Session validation

Validation SHALL resolve a secret token within trusted scope, enforce creation
and expiry boundaries and revocation, and check current identity eligibility and
security revision from a consistent storage snapshot. A session record ID alone
SHALL NOT authenticate a caller.

#### Scenario: Valid session
- **WHEN** a matching session is unrevoked, currently valid, and its owner is eligible with a matching security revision
- **THEN** validation returns scoped identity, session ID and expiry without granting product permissions

#### Scenario: Missing, expired, revoked or stale session
- **WHEN** no token matches, time is before creation or at/after expiry, the session is revoked, or its security revision is stale
- **THEN** validation returns no authenticated principal

#### Scenario: Identity disabled after issuance
- **WHEN** an otherwise valid session belongs to an ineligible identity
- **THEN** validation denies authentication

### Requirement: Self-service revocation

Revocation SHALL require a currently valid acting session and a target session
owned by the same scoped identity. Authority, ownership, state change and audit
SHALL be checked and committed atomically. Repeating revocation with a valid
acting session SHALL not duplicate the target transition or audit event.

#### Scenario: Revoke own session
- **WHEN** a valid acting session targets another session owned by the same scoped identity
- **THEN** the target is revoked atomically with its audit event

#### Scenario: Revoke current session
- **WHEN** the acting session is also the target
- **THEN** it is revoked and cannot authenticate a later operation

#### Scenario: Unauthorized or missing target
- **WHEN** the target does not exist or belongs to a different identity or scope
- **THEN** no target mutation occurs and the caller receives the same target-unavailable outcome

#### Scenario: Repeat revocation
- **WHEN** a still-valid acting session requests revocation of its already-revoked target
- **THEN** the operation succeeds without another transition or audit event

### Requirement: Secret handling and bounded attempts

Passwords, tokens and encoded password hashes SHALL be excluded from debug output
and errors. Login identifiers and passwords SHALL be nonempty and at most 1024
bytes; session tokens SHALL be nonempty and at most 4096 bytes. Secret bytes SHALL NOT be
trimmed or normalized. Authentication SHALL consult a scoped attempt limiter
before expensive verification and fail closed on required dependency failures.

#### Scenario: Attempt denied or limiter unavailable
- **WHEN** an attempt is denied or the limiter cannot decide
- **THEN** no password verification or session issuance is performed

#### Scenario: Oversized secret or debug formatting
- **WHEN** an oversized secret is constructed or a secret-bearing command/result is debug-formatted
- **THEN** construction rejects the oversized input and debug output never contains secret values

#### Scenario: Exact input preservation
- **WHEN** a nonempty input meets its byte limit
- **THEN** the core preserves its bytes, including whitespace in passwords and tokens, and leaves identifier normalization to the product's scoped policy

### Requirement: Independent library integration

The application library SHALL use injected ports rather than HTTP, SQL or global
runtime state. Separate consumers SHALL be able to supply independent stores,
policies and clocks without sharing identities or sessions.

#### Scenario: Isolated consumers
- **WHEN** two consumers use independent stores and the same library implementation
- **THEN** a token issued through one store does not validate through the other
