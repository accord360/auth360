## 1. Security Foundations and Contracts

- [x] 1.1 Evaluate and add narrowly scoped, mature crates for prefixed opaque IDs, secret exposure controls, keyed client-secret verification, ES256/JWK handling, and authenticated development-key encryption; document rejected alternatives and pin them through `Cargo.lock`.
- [x] 1.2 Add transport-safe realm, client, redirect URI, resource, scope, signing-key metadata, and structured error contracts to `auth360-shared`, with serialization and invalid-input tests that remain compatible with wasm32.
- [x] 1.3 Add API-private domain newtypes, lifecycle enums, validation rules, clock/random ports, and stable error-to-HTTP mappings without importing Axum or SQLx into invariant-heavy domain modules.
- [x] 1.4 Add redacted configuration for control-plane enablement, bootstrap administrator verification, external issuer settings, client-secret verifier key, signing profile, and development key-encryption material; verify unsafe/missing combinations fail closed.
- [x] 1.5 Protect the `/v1` router with constant-time bootstrap credential verification and tracing redaction, and add HTTP tests for missing, invalid, and valid credentials.

## 2. Persistence and Transactional Audit

- [x] 2.1 Add a forward-only SQL migration for realms, OAuth clients, redirect URIs, client credentials, resource servers, scopes, client allowed scopes, signing-key metadata/encrypted development payloads, and append-only audit/outbox records.
- [x] 2.2 Add database uniqueness, lifecycle, and same-realm composite foreign-key constraints plus partial indexes for active credentials/keys; add `#[sqlx::test]` cases that prove duplicate and cross-realm writes fail.
- [x] 2.3 Implement typed SQLx query modules that require realm context for every realm-owned read and mutation and normalize foreign-realm targets to non-enumerating errors.
- [x] 2.4 Implement the allowlisted audit event model and transactional append operation, ensuring secret-bearing types cannot be serialized into audit metadata.
- [x] 2.5 Add transaction tests proving a security mutation and its audit event commit together and that an audit-write failure rolls back the mutation.

## 3. Realm Vertical Slice

- [x] 3.1 Implement realm creation with slug/issuer validation, immutable issuer semantics, active initial state, revision `1`, and a matching audit event.
- [x] 3.2 Implement authenticated realm read and revision-checked update endpoints under `/v1`, including not-found, duplicate issuer/slug, invalid issuer, stale revision, and disabled-state behavior.
- [x] 3.3 Add HTTP and PostgreSQL integration tests for realm creation/update success, HTTPS versus local-development issuer rules, issuer uniqueness, optimistic concurrency, and cross-realm non-disclosure.

## 4. OAuth Client Vertical Slice

- [x] 4.1 Implement public/confidential client registration and lifecycle endpoints with allowlisted grants/authentication methods and public-client consistency validation.
- [x] 4.2 Implement exact redirect URI registration/removal and comparison, rejecting malformed, fragment-bearing, and wildcard values; keep native loopback exceptions disabled until separately specified.
- [x] 4.3 Implement split high-entropy confidential client-secret creation, versioned keyed verification storage, one-time disclosure, overlapping rotation, and per-credential revocation.
- [x] 4.4 Add integration and negative tests for client type/method combinations, unsupported grants, exact redirect differences, one-time secret visibility, verifier correctness, revocation isolation, and foreign-realm access.

## 5. Resource and Scope Vertical Slice

- [x] 5.1 Implement resource-server create/read/update lifecycle endpoints with same-realm audience uniqueness, token-profile validation, and proof-of-possession policy metadata.
- [x] 5.2 Implement resource scope registration/listing with validated names, required descriptions, namespace uniqueness, and same-realm resource enforcement.
- [x] 5.3 Implement client allowed-scope assignment/removal with same-realm client/scope enforcement and idempotent association behavior.
- [x] 5.4 Add integration tests for audience and scope conflicts, unknown resources, client-scope changes, cross-realm references, and required audit events.

## 6. Signing-Key Vertical Slice

- [x] 6.1 Define the API-private signing/key-custody port and implement an explicitly gated development/test ES256 backend using authenticated encryption and no raw-private-key return path.
- [x] 6.2 Implement staged key generation and atomic staged-to-active/active-to-retiring transitions with per-realm/algorithm locking, stable unique `kid` values, verification windows, and audit events.
- [x] 6.3 Implement retirement validation and publishable-key selection that includes active and eligible retiring public JWKs while excluding staged, expired, unsupported, private, and foreign-realm material.
- [x] 6.4 Add tests for algorithm allowlisting, invalid lifecycle transitions, single-active-key concurrency, missing key backend, non-development fallback refusal, private-material redaction, and JWKS rotation overlap.

## 7. Metadata and JWKS Vertical Slice

- [x] 7.1 Implement trusted realm resolution and standards-derived OAuth metadata/JWKS routes using configured issuers rather than request host headers.
- [x] 7.2 Implement the shared internal capability model and OAuth authorization-server metadata response with exact issuer/JWKS URI and no unimplemented authorization, token, grant, response-type, PKCE, or OIDC advertisements.
- [x] 7.3 Keep OpenID Provider discovery gated with a uniform not-found response until its mandatory capabilities exist, while preserving the future issuer-derived route.
- [x] 7.4 Add cache headers and validators derived from realm/key revisions, valid empty-JWKS behavior with an operational signal, and consistent unknown/disabled realm responses.
- [x] 7.5 Add HTTP tests for path-based issuer discovery locations, hostile Host/forwarded headers, disabled/unknown realms, sparse metadata accuracy, empty JWKS, key rotation validator changes, and public-key-only output.

## 8. Documentation and Validation

- [x] 8.1 Update `docs/architecture.md` for control/protocol router separation and security-module placement, and update `docs/development.md` plus `.env.example` files with redacted local bootstrap/key setup and failure behavior.
- [x] 8.2 Add `docs/standards.md` mapping the implemented RFC 8414/JWK subset and explicit unsupported OAuth/OIDC behavior to test identifiers; update the threat model and add development key-rotation/bootstrap runbook notes.
- [x] 8.3 Run focused SQLx and API HTTP tests, including concurrent key activation and all cross-realm/secret-redaction negative cases, with a PostgreSQL role able to create test databases.
- [x] 8.4 Run `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, the UI server feature check, and the `wasm32-unknown-unknown` check; record any environment-dependent checks that could not run.
- [x] 8.5 Run the repository's container test profile and image/build checks required by the validation skill, then run `openspec validate establish-auth-kernel --strict` and reconcile documentation/spec/task drift before handoff.
