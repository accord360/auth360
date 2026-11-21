# Identity core

Status: proposed design. This document expands the
[identity products and control-plane design](identity-products-and-control-plane.md).
It describes a target architecture, not implemented capabilities or accepted
OpenSpec behavior. Implementation should proceed through reviewed proposals.
This change is documentation only.

## Purpose

`packages/identity-core` provides reusable Rust authentication behavior for the
customer and workforce backends. Each backend compiles the library into its own
process and supplies its own storage, configuration, keys, and policies.

The core is not a network service, a global user database, or a fourth application.
It has no UI, Docker image, or executable `server/` of its own. Backend images
include the compiled library and can operate independently of Auth360.

Start with scoped password authentication and opaque sessions. Expand the core
only when a concrete product flow needs another shared capability.

## Ownership

| Concern | Owner |
| --- | --- |
| Scoped identity references, credential/session states, shared authentication rules | Core domain |
| Password authentication, session validation and revocation orchestration | Core application |
| Password hashing, secure random generation and other reusable integrations | Core adapters |
| Customer registration eligibility, customer profiles and application organizations | Customer backend |
| Employee admission, provisioning, groups, assignments and offboarding | Workforce backend |
| HTTP routes, cookies, transport DTOs, OpenAPI and product database schemas | Owning backend |
| Configuration, dependency construction, workers and process lifecycle | Owning backend's server |
| Workspaces, deployment ownership, provisioning and platform permissions | Auth360 API |
| Screens, hosted forms and server-only browser integration | Each product's separate UI |

Authentication establishes an identity and its authentication evidence. It does
not automatically grant access to an application, organization, or management
console. Those decisions remain with the relevant product's authorization use
case. Shared policy evaluation may be extracted later without moving ownership
of product permissions into the core.

Auth360 authenticates through its dedicated customer-backend deployment using
an explicit protocol integration. Importing this library must not become a way
for the platform to read that deployment's identity database.

## Rust package structure

The target layout has three crates under the root Cargo workspace:

```text
packages/identity-core/
  README.md
  domain/
    Cargo.toml                 # identity-core-domain
    src/
      lib.rs
      identity.rs              # Scoped references and authentication status
      credential.rs            # Credential identifiers and versions
      session.rs               # Session state and expiry rules
      policy.rs                # Authentication requirements and decisions
      error.rs                 # Domain failures
  application/
    Cargo.toml                 # identity-core-application
    src/
      lib.rs
      authenticate_password.rs
      validate_session.rs
      revoke_session.rs
      ports/                   # Traits required by these use cases
      error.rs
    tests/
  adapters/
    Cargo.toml                 # identity-core-adapters
    src/
      lib.rs
      password.rs              # Password hashing/verification integration
      random.rs                # Cryptographically secure random source
      clock.rs                 # System clock implementation
    tests/
```

File names are illustrative; do not create empty modules for future features.
An existing initial crate can evolve toward this layout through a separate
implementation change. This document does not require replacing that work.

Source dependencies point inward:

```text
backend server --> backend adapters --> backend application --> backend domain
      |                  |                    |                      |
      v                  v                    v                      v
core adapters ------> core application -------------------------> core domain
```

The core never imports either backend or the platform. `domain` has no Axum,
SQLx, network clients, or runtime dependencies. `application` depends on domain
types and its own ports, not adapter implementations. `adapters` implements those
ports using concrete libraries. Framework-independent supporting dependencies
are allowed when justified; clean architecture does not mean avoiding all crates.

Use ordinary constructors and Rust traits for dependency injection. Choose
generics or trait objects per port when implementation begins. Async I/O is
allowed in application ports, but database transactions and runtime-specific
types must not leak into their contracts.

## Domain: valid states and rules

The domain describes what authentication data means and which transitions are
valid. It does not fetch records, hash passwords, or send messages.

| Component | Responsibilities |
| --- | --- |
| Identity reference | Combine an identity ID with its isolation context; prohibit unscoped identity operations |
| Authentication status | Represent whether the identity may authenticate, without modeling customer profiles or employee records |
| Credential metadata | Credential ID, owning identity, version and lifecycle status; no plaintext password |
| Session | Owning identity, creation and expiry times, revocation state and relevant security revision |
| Authentication evidence | Method used and authentication time; later, satisfied factors and trusted upstream provenance |
| Authentication policy | Evaluate whether the supplied evidence satisfies requirements; return a decision rather than perform I/O |
| Domain errors | Describe invalid transitions and policy failures independently of HTTP status codes |

An invariant is a rule that must always hold: for example, a revoked session
cannot become valid again. A policy is a configurable decision: for example,
whether password authentication alone is sufficient. Configuration may vary;
invariants may not be disabled by configuration.

### Identity scope

Customer/workforce product choice and management/application identity planes
are different dimensions. Both products need to keep their administrators
separate from their application users.

Every identity operation requires a trusted context identifying the deployment,
plane, and applicable isolation boundary. Application identities are Realm-local;
management identity scope must preserve the existing separate management model.
Use distinct context types or an explicit tagged representation so an application
identity cannot accidentally be supplied to a management operation. The exact
mapping to current IDs belongs in the implementation proposal.

A backend resolves this context from validated routing and configuration. An
untrusted request body must not be able to choose another issuer, plane, or
deployment. An email is a lookup attribute within a scope, never a global person
identifier. External identity links use the trusted issuer and subject within
their configured local scope, never an automatic email match.

## Application: use cases and ports

Application code coordinates domain decisions and side effects. It accepts
transport-independent commands and returns results that backend adapters map
to HTTP responses. It must enforce its preconditions regardless of whether the
caller is an HTTP handler, worker, or command-line operation.

The first use cases are:

| Use case | Behavior |
| --- | --- |
| Authenticate password | Resolve credentials within scope, verify the secret, enforce eligibility, and atomically create a session with audit attribution |
| Validate session | Resolve a presented opaque handle, enforce scope, expiry, revocation and current identity eligibility, then return an authenticated principal |
| Revoke session | Verify the caller's authority over the session and atomically revoke it with an audit event |

Customer signup remains a customer use case. It may reuse password hashing and
credential primitives, but decides whether registration is allowed and how the
profile is created. Workforce invitation or provisioning decides when an employee
may receive credentials. The core does not create employees on successful login.

### Initial outbound ports

| Port | Required contract |
| --- | --- |
| Authentication store | Load a scoped credential snapshot; atomically recheck eligibility and credential/security revisions before committing a session and audit event |
| Session store | Resolve scoped session verifiers and perform atomic validation/revocation operations with the required identity state |
| Password service | Verify encoded password hashes and hash new passwords; report operational failures separately from a mismatch |
| Random source | Produce cryptographically secure secret material; fail rather than fall back to predictable values |
| Clock | Supply the time used for expiry decisions and deterministic tests |
| Attempt limiter | Enforce bounded authentication attempts across the applicable identity/source scopes |

Names and trait signatures are provisional. Prefer operations expressing a
security guarantee over generic CRUD repositories. Related store operations may
share a transaction-capable implementation; do not force independent commits
merely because the table names differ.

Product state relevant to authentication must be available to the final atomic
eligibility check. An employee suspension must not race with login and leave a
new valid session behind. Product adapters translate their lifecycle model into
this shared authentication contract; a caller-provided `is_active` boolean is
not authoritative.

## Adapters and server wiring

Core adapters provide reusable implementations such as a password-hashing
library integration, system clock, and secure random source. Do not implement
cryptographic primitives by hand. Algorithm selection, cost parameters, input
limits, and upgrade behavior require a reviewed implementation decision.

Product adapters initially own PostgreSQL implementations of core ports, database
row mappings, migrations, HTTP handlers and transport errors. Sharing a trait
does not require identical schemas. Extract shared persistence only after both
products intentionally adopt the same schema and transaction contract.

Each backend's `server/` loads and validates configuration, constructs its pool
and adapters, injects them into use cases, mounts routes, and controls startup
and shutdown. It owns no authentication business rules. Migrations are owned by
the backend and applied according to its deployment procedure; the core does
not silently migrate databases when imported.

There are no global pools, static secret stores, or shared sessions in the core.
Two backend instances using the same crate remain separate security boundaries.

## First flow: password authentication

1. The backend HTTP adapter bounds and parses input and resolves the trusted
   identity context. The owning web application keeps password submission in
   server-only, non-hydrated forms.
2. The use case applies attempt limits and requests a scoped credential snapshot.
3. The password adapter verifies the supplied password. Unknown identities and
   wrong passwords produce the same public authentication failure; use a bounded
   dummy-verification path to reduce obvious account-enumeration timing differences.
4. The domain evaluates the authentication evidence against the required policy.
   A future requirement for another factor must produce a challenge, not a full
   authenticated session.
5. The use case generates a fresh opaque session secret. Store a verifier of
   that secret, not the bearer value itself.
6. The store atomically rechecks identity eligibility and credential/security
   revisions, writes the session, and records the successful-authentication
   audit event. Concurrent password replacement or suspension makes a stale
   attempt fail rather than creating a usable session.
7. Only after commit does the backend receive the session secret for secure
   delivery. Browser cookie attributes, CSRF/origin protection and response
   headers belong to the backend/web transport boundary.

Perform expensive password hashing outside a long-lived database transaction;
the final conditional commit protects against changes during verification.
Database failure must not yield an authenticated response. If the response is
lost after commit, do not retrieve or log the original session secret; a retry
is a new authentication attempt and unused sessions expire normally.

Session validation must use current revocation and eligibility state. The first
slice should avoid caching that state. Future caching needs an explicit maximum
revocation delay. Returning a principal is not a grant of application permissions;
the backend still performs the authorization required by the requested action.

## Atomicity, failure handling and secrets

- Scope every lookup and mutation; reinforce isolation through database
  uniqueness constraints and composite foreign keys where applicable.
- Commit security mutations and their audit records together. Attribute events
  within the same identity plane; never reuse an application actor as a
  management actor.
- Fail closed when eligibility, storage, randomness, or required policy checks
  cannot be completed. Distinguish dependency failure from invalid credentials
  internally while keeping public responses free of account-existence details.
- Exclude passwords, password hashes, bearer handles, recovery values and signing
  secrets from logs, tracing fields, error strings and derived debug output.
  Secret-bearing input types should not be casually cloned or serialized.
- Store one-time credentials as verifiers, enforce expiry, and consume them
  atomically when those flows are introduced.
- Use durable outbox intent for required asynchronous notification delivery.
  Do not hold a database transaction across a remote provider request.
- Keep login-attempt recording and rate limiting bounded; failed-login auditing
  must not become an unbounded storage or denial-of-service path.

## Later capabilities

These belong in the target shared core when a reviewed product slice needs them;
they are not prerequisites for the first password/session milestone.

| Capability | Shared behavior | Product responsibility |
| --- | --- | --- |
| Verification and recovery | Expiring single-use proofs, atomic consumption, credential/session invalidation | Eligibility, messages, delivery configuration and recovery policy |
| MFA and passkeys | Factor verification orchestration, challenge lifecycle and authentication evidence | Enrollment permissions and required-factor policy |
| OAuth/OIDC | Authorization-code lifecycle, PKCE checks, token issuance, refresh rotation and replay handling | Client configuration, consent experience and application access |
| Federation | Protocol verification mechanisms and authentication provenance | Trusted issuers, local account linking, admission and assignment |
| Authorization mechanisms | Shared resource-set evaluation where semantics match | Permission vocabulary, role ownership and scope-specific grants |

OAuth/OIDC work must preserve existing protocol-readiness checks, S256 PKCE,
opaque rotating refresh tokens, and atomic family revocation on replay. Login
sessions, authorization codes, access tokens and refresh tokens are separate
concepts; do not collapse them into one generic token record or validator.

Signing keys and issuer configuration remain deployment-owned. The shared core
does not make one deployment trust another. Federated workforce offboarding
needs a separately defined downstream revocation mechanism and maximum delay.

## Testing strategy

| Layer | Evidence required |
| --- | --- |
| Domain | Expiry boundaries, invalid transitions, scope distinctions and policy decisions with deterministic inputs |
| Application | Successful login, wrong/unknown credentials, disabled identity, limiter denial, dependency failure, stale revisions and no session on failed commit |
| Password/random adapters | Verification compatibility, malformed encoded hashes, configured limits and failure handling |
| PostgreSQL adapters | Real database tests for cross-scope denial, constraints, rollback with audit, concurrent suspension/password change and session revocation |
| Backend HTTP integration | Public error mapping, safe secret delivery, session validation, logout and application/management isolation |
| Product integration | Each backend can consume the same core while maintaining separate users, credentials, sessions and policy |

Fake stores establish orchestration behavior, not transaction safety. Concurrency
and isolation guarantees require real database tests. Dependency checks should
also prevent core domain/application crates from importing infrastructure or
product crates. These are proposed checks, not tests run for this document.

## Build order for a manual implementation

1. Propose the first authentication slice in OpenSpec: scope representation,
   password/session behavior, transaction guarantees and compatibility boundaries.
2. Establish the three crate boundaries and a small domain model. Write focused
   tests for scope, session expiry and revocation before adding infrastructure.
3. Define only the ports needed by password authentication and session lifecycle.
   Implement the use cases against test adapters, including failure paths.
4. Add concrete password, clock and random adapters. Keep dependency and algorithm
   choices explicit and reviewed.
5. Connect a customer-backend slice with PostgreSQL, an HTTP adapter and server
   wiring. Demonstrate login, authenticated access and logout with scoped test
   identities before exposing public signup.
6. Add customer registration with atomic profile/credential creation and its
   product-specific eligibility and verification policy.
7. Integrate workforce admission and suspension using the same core. Validate
   that product policies differ without copying authentication logic.
8. Add further shared capabilities one tested vertical slice at a time, then
   integrate Auth360 through its dedicated customer deployment.

The first milestone is a tested core password/session flow demonstrated through
one customer-backend endpoint set. It does not require workforce screens,
platform provisioning, OAuth issuance, or all future core modules.

## Compatibility and decisions before implementation

The existing API continues to operate until an explicit integration or migration
change is reviewed. Do not move its tables or rewrite shared migrations as a
side effect of creating these crates. Existing management/Realm separation,
authorization revision checks and transactional audit guarantees must survive
any later extraction. Existing API transport contracts remain API-owned;
Rust domain models do not become generated frontend contracts directly.

Resolve these details in the first implementation proposal:

- Exact scope types and mapping to existing management and Realm identities.
- Transaction-port signatures and how product eligibility is rechecked atomically.
- Session lifetime, verifier format, security revisions and revocation semantics.
- Password library, hashing parameters, secret wrappers and input limits.
- Attempt-limiting dimensions, persistence and behavior during dependency outages.
- Whether the first backend is a separate new deployment or an incremental
  extraction from the existing API, including compatibility and rollback.

## Related documents

- [Identity products and the Auth360 control plane](identity-products-and-control-plane.md)
- [Current architecture](../architecture.md)
- [Threat model](../threat-model.md)
- [Accepted specifications](../../openspec/specs)
