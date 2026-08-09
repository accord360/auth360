## 1. Contracts and Configuration

- [x] 1.1 Define transport-safe operator identity, session, role, realm-assignment, effective-permission, operator-context, OAuth interaction, token, logout, and bootstrap-handoff contracts in `auth360-shared`, with redacted secret wrappers and serialization tests.
- [x] 1.2 Define the stable management permission vocabulary and explicit built-in role compositions for Platform Administrator, Realm Administrator, Security Administrator, Developer, Agent Operator, and Auditor without `is_admin`.
- [x] 1.3 Add fail-closed API configuration for the control Realm, trusted console login URL, management audience, code/access/refresh/session lifetimes, credential pepper material, operator-access enablement, and development-only legacy bootstrap transition.
- [x] 1.4 Add configuration tests proving unsafe production bootstrap, invalid origins/URLs, missing cryptographic material, unbounded lifetimes, and inconsistent operator-access settings prevent route enablement.

## 2. Forward-Only Operator Access Schema

- [x] 2.1 Add forward-only migrations for global operator principals and Argon2id credential verifiers with lifecycle, revision, uniqueness, and secret-exclusion constraints.
- [x] 2.2 Add forward-only migrations for authorization interactions, one-time authorization-code verifiers, operator sessions, opaque access-token verifiers, refresh families, and rotated refresh-token verifiers with expiry and lookup indexes.
- [x] 2.3 Add forward-only migrations for roles, permission membership, platform/Realm-scoped operator assignments, authorization revision, and bootstrap transition state with scope and referential-integrity constraints.
- [x] 2.4 Seed stable built-in roles and permission memberships idempotently, including future-domain permissions that do not advertise absent capabilities.
- [x] 2.5 Add SQLx schema tests for uniqueness, expiry lookup, cross-Realm assignment rejection, verifier-only secret columns, idempotent seeds, and forward migration from the current kernel schema.

## 3. Operator Identity, Credentials, and Bootstrap Handoff

- [x] 3.1 Implement operator-principal validation, normalized login lookup, lifecycle transitions, opaque identifiers, and safe public projections without introducing general User APIs.
- [x] 3.2 Implement Argon2id credential creation and constant-behavior verification with bounded parameters, random salts, configured pepper material, non-enumerating errors, and redacted `Debug` output.
- [x] 3.3 Implement bounded authentication-attempt throttling and allowlisted security evidence without persisting presented credentials or unbounded raw network/device data.
- [x] 3.4 Implement the first-operator initialization transaction that creates exactly one operator, credential, Platform Administrator assignment, authorization revision, bootstrap completion state, and audit evidence.
- [x] 3.5 Implement irreversible bootstrap disablement and development-only legacy broad-bootstrap compatibility, with production startup refusal and no API path that re-enables completed bootstrap.
- [x] 3.6 Add SQLx and HTTP tests for successful initialization, duplicate/racing initialization, invalid credentials, disabled operators, throttling, audit rollback, production fail-closed behavior, and rejection after disablement.

## 4. Authorization Code, PKCE, and Session Lifecycle

- [x] 4.1 Add a protocol router distinct from public discovery and `/v1` management, with endpoint-specific request limits, cache controls, rate limits, correlation, and OAuth-safe errors.
- [x] 4.2 Implement exact authorization-request validation for the configured active control Realm and confidential console Client, including exact redirect, `code`, allowlisted scopes, state, and mandatory S256 PKCE.
- [x] 4.3 Implement one-time hashed authorization interactions and the confidential-client-authenticated server-to-server interaction authentication/completion contract used by the later Dioxus login surface.
- [x] 4.4 Implement atomic short-lived authorization-code issuance and exchange bound to operator, session, client, exact redirect, scopes, and PKCE verifier.
- [x] 4.5 Implement opaque verifier-backed management access tokens and current session/operator/authorization-revision resolution for each request.
- [x] 4.6 Implement one-time refresh-token rotation, family replay detection and revocation, exact session revocation, all-sessions revocation, and allowlisted logout results.
- [x] 4.7 Add protocol and SQLx tests for exact redirect differences, weak/missing PKCE, state preservation, code expiry/replay, client mismatch, verifier mismatch, token redaction, refresh replay, session fixation prevention, logout, and disabled-operator invalidation.

## 5. Management Authorization Enforcement

- [x] 5.1 Implement authenticated management request context containing only operator, session, client, and revision facts; preserve a separate constrained bootstrap context during development transition.
- [x] 5.2 Implement current effective-permission resolution for platform and explicit Realm assignments, including built-in role composition and authorization-revision invalidation.
- [x] 5.3 Add explicit action descriptors and platform/Realm authorization checks to every existing Realm, Client, redirect, credential, Resource, Scope, signing-key, capability, and audit management handler.
- [x] 5.4 Re-check authorization inside every security mutation transaction and preserve existing cross-Realm non-disclosure behavior for foreign or undiscoverable targets.
- [x] 5.5 Add the bounded operator-context endpoint with discoverable Realms, effective permissions, capability revision, authorization revision, and session revision, excluding all credential/token material.
- [x] 5.6 Add role-composition and HTTP tests proving read-only roles cannot mutate, Realm assignments constrain discovery and action, future permissions do not create routes, stale tokens/context fail closed, and hidden UI controls are never treated as enforcement.

## 6. Discovery and Audit Integration

- [x] 6.1 Advertise authorization and token endpoints, Authorization Code/refresh grants, `code` response type, S256 PKCE, and supported client authentication only when operator access is enabled for the control Realm.
- [x] 6.2 Extend allowlisted audit persistence and query projections with authenticated operator and safe session/request correlation fields while preserving append-only behavior and current-schema compatibility.
- [x] 6.3 Record successful operator, credential, assignment, bootstrap, session-revocation, and privileged management mutations transactionally; record bounded denials without credentials, codes, tokens, cookies, or verifiers.
- [x] 6.4 Add discovery, audit, and redaction tests for disabled capabilities, configuration changes, operator attribution, denial evidence, unknown fields, and secret-bearing error/debug paths.

## 7. End-to-End Security Journeys

- [x] 7.1 Add an end-to-end backend journey that provisions the first operator, authenticates through an interaction, exchanges an S256-bound code, loads operator context, and performs an audited allowed management read and mutation.
- [x] 7.2 Add role journeys for Platform Administrator, assigned Realm Administrator, Security Administrator, Developer, Agent Operator, and Auditor, proving exact allowed and denied current-kernel actions.
- [x] 7.3 Add adversarial journeys for session fixation, authorization-code replay, refresh replay, redirect confusion, client impersonation, stale authorization, cross-Realm enumeration/action, credential leakage, and bootstrap reuse.
- [x] 7.4 Add concurrency tests for first-operator races, one-time code exchange, refresh rotation, assignment revocation during mutation, and transactional audit failure.

## 8. Documentation and Deployment Handoff

- [x] 8.1 Update architecture, management API, protocol, threat-model, operator-auth, permission-role, bootstrap, session/revocation, and deployment documentation with redacted examples and explicit non-goals.
- [x] 8.2 Update `.env.example`, Compose profiles, health/readiness behavior, and operator runbooks for staged configuration, first-operator provisioning, console-client prerequisites, legacy bootstrap transition, disablement, and rollback.
- [x] 8.3 Document every permission prerequisite for existing management endpoints and the exact capability/discovery conditions needed to unblock admin-console task 9.1 without marking later UI tasks complete.

## 9. Validation and Gate Completion

- [x] 9.1 Run `cargo fmt --all --check`, strict locked Clippy for API/shared and both UI feature builds, PostgreSQL-backed workspace tests, and `wasm32-unknown-unknown` validation.
- [x] 9.2 Run the isolated container test profile, validate every maintained Compose profile, build both images, and exercise the enabled operator protocol/authorization journeys against real services.
- [x] 9.3 Run secret scanning and security review for credential storage, enumeration, rate limiting, session fixation, redirects, PKCE, CSRF interaction boundaries, code/token replay, cookie/token leakage, cross-Realm authorization, bootstrap retirement, and audit evidence.
- [x] 9.4 Run `openspec validate establish-operator-access --strict`, reconcile implementation and documentation drift, and record concrete evidence that the backend prerequisite for `add-auth360-admin-console` task 9.1 is satisfied.
