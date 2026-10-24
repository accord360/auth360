## 1. Product contracts and schema upgrade path

- [x] 1.1 Publish the endpoint/DTO/permission inventory and existing-Realm behavior mapping for every route family in design.md; verify every proposed capability has concrete operations and no new public contract uses Realm terminology.
- [x] 1.2 Add directory, administrator and audit domain/application boundaries and customer migrations; verify multi-directory ownership constraints and fresh install plus foundation-schema upgrade with real PostgreSQL, including known-old versus unknown-future version handling.
- [x] 1.3 Add independent customer OpenAPI export and packages/customer-identity-api-client generation/check commands using vp; verify deterministic generation and an inventory test that will fail when required operations are absent.
- [x] 1.4 Add common transport validation, safe errors, bounded pagination, expected-revision handling, trusted origin/proxy policy and request bounds; verify malformed, oversized, stale and foreign-context requests without exposing secrets.

- [x] 1.5 Serve generated OpenAPI and self-hosted Scalar using the official Rust/Axum integration; verify local assets, implemented-operation coverage, safe configuration and browser Try It.

- [x] 1.6 Add database-maintained created_at/updated_at timestamps to every customer-owned table; test forward backfill, immutable creation time, update tracking and audit immutability.

## 2. Product administration and directory lifecycle

- [x] 2.1 Implement transactional one-time administrator bootstrap with direct/_FILE secret inputs, completion marker and forced credential rotation; test concurrent starts, repeated restart, conflicting inputs and restricted pre-rotation authority.
- [x] 2.2 Implement administrator login, own profile/credential/session operations and logout through separate persistence and verifier purposes; verify customer credentials/sessions cannot authenticate as administrators and vice versa.
- [x] 2.3 Implement administrator invitations, deployment-owner/directory grants and permission-subset checks with final-owner protection; verify escalation, concurrent last-owner mutations, foreign-directory denial and atomic audit rollback.
- [x] 2.4 Implement directory create/list/read/settings/update/disable/enable/retire endpoints; verify immutable issuer, revision conflicts, policy validation and immediate online disable semantics.
- [x] 2.5 Implement an offline operator recovery command and administrator recovery workflow; test audited recovery without platform login and no ability for application recovery tokens to reset administrators.

## 3. Shared mechanisms and customer password login

- [x] 3.1 Add shared password-enrollment/hash and purpose-bound opaque token-verifier capabilities using narrow core ports and bounded adapters; test exact bytes, cryptographic profile compatibility, entropy failures, secret redaction and all existing core regressions.
- [x] 3.2 Add customer identifier/credential/session migrations and adapters satisfying core transaction contracts; verify composite ownership constraints, unique normalized identifiers per directory, persisted verifier-only material and audit atomicity with real PostgreSQL.
- [x] 3.3 Implement persistent multi-instance attempt limiting and trusted source resolution; test limits across replicas, spoofed forwarding headers and denial before credential lookup/hash.
- [x] 3.4 Implement customer password login, current-session validation, session list/revoke/logout and profile read/update; test success, unknown/wrong credentials, foreign session references, ineligible accounts and concurrent security revision changes through HTTP.
- [x] 3.5 Implement authorized customer list/create/invite/read/update/suspend/reactivate and administrator session revocation; test permissions, revision races, cross-directory non-disclosure and online invalidation after suspension.

## 4. Signup, verification, recovery and communication

- [x] 4.1 Add scoped challenge/transactional outbox models and migrations with encrypted delivery payloads; test single-use consumption, directory/purpose separation, expiry, encryption context substitution and no raw persisted token verifiers.
- [x] 4.2 Implement SMTP delivery, bounded leased retry worker and explicit local/test capture; verify retries do not duplicate identities, delivery payloads are purged on completion/expiry and errors/telemetry never reveal links or credentials.
- [x] 4.3 Implement open/invite-only/closed signup and activation/verification/resend endpoints; test duplicate/unknown non-disclosure, valid activation, foreign/expired/replayed tokens and delivery failure after commit.
- [x] 4.4 Implement password enrollment/change and account recovery with atomic credential/session/family changes; test reauthentication, challenge-consumption races, current policy and audit-failure rollback.

## 5. Application access and authorization

- [x] 5.1 Implement directory-local group lifecycle and membership APIs with persistence; test inactive membership handling, revision conflicts and cross-directory references.
- [x] 5.2 Implement resource-server/scope lifecycle and bounded scope catalog; test unique qualified scopes, allowed audiences, foreign references and deletion blocked by live client grants.
- [x] 5.3 Implement scope-ID roles and direct/group role mappings; test invalid/duplicate/foreign/intrinsic scopes and rejection of retired permissions payloads.
- [x] 5.4 Implement direct/group client assignments plus one effective-authority resolver and preview API; verify assignment and entitlement are separate gates, deduplication, disabled-resource exclusion and preview/issuance parity.

## 6. Clients, keys and protocol readiness

- [x] 6.1 Implement public/confidential client lifecycle, exact redirect registrations, grant/authentication configuration and one-time secret issuance/rotation; verify unsafe redirects, secret metadata-only reads and incompatible client configurations.
- [x] 6.2 Add reusable signing/custody ports with encrypted local-development ES256 and production AWS KMS adapters, directory-bound recoverable-secret envelopes and versioned replacement; test public JWKS verification, context substitution, failure without fallback and safe diagnostics. Document which real KMS checks were executed separately from mocks.
- [x] 6.3 Implement key stage/activate/retire and public verification overlap; test concurrent activation uniqueness, early retirement rejection and immutable issuer/key ownership.
- [x] 6.4 Implement directory discovery/JWKS and capability readiness based on active directory, client policy, keys and hosted-UI configuration; verify unsupported features are not advertised and machine readiness does not require a browser UI.

## 7. OAuth and OpenID Connect workflows

- [x] 7.1 Add scoped interaction, consent, code, issued-token and refresh-family persistence with contextual foreign keys; verify wrong-user sessions and cross-family successors are rejected directly by PostgreSQL.
- [x] 7.2 Implement authorize plus safe interaction/login/consent APIs bound to exact client, directory, nonce, redirects, session and approved scope/audience identities; test S256 requirements, consent denial, CSRF/origin controls and absent UI configuration.
- [x] 7.3 Implement atomic code exchange and token signing with current-authority rechecks; verify single-use/replay, wrong verifier/client/redirect, revoked access races and independent issuer/audience/signature/expiry validation.
- [x] 7.4 Implement refresh rotation, family replay revocation and immutable grant ceilings; test concurrent refresh/replay, explicit scope narrowing, name reuse, new role grants and changed resource audiences against real PostgreSQL.
- [x] 7.5 Implement client-credentials grants and consistent DPoP verification across code/refresh/machine grants; test public-client denial, proof replay, key binding, stale proofs and required-proof absence.
- [x] 7.6 Implement introspection, revocation, UserInfo and RP-initiated logout; verify inactive-token non-disclosure, client authentication, session/family invalidation and exact registered post-logout destinations.
- [x] 7.7 Add an independent relying-party and test-only SSR/native-form interaction fixture; run browser and protocol journeys from registration through login/consent/code exchange/refresh/UserInfo/logout, including secret-state leakage assertions. Do not count the fixture as the production customer UI.

## 8. Customer organizations and external identities

- [x] 8.1 Implement directory-local organizations, lifecycle and membership APIs for administrators and permitted customer self-service; verify solo users remain supported, scoped visibility, revision races, ownership transfer and last-owner protection.
- [x] 8.2 Implement organization invitation/acceptance/resend/removal with owner/admin/member permissions; test authenticated recipient matching, single-use/expiry, privilege escalation and audit atomicity.
- [x] 8.3 Implement opt-in organization-bound client authorization and grant/session checks; verify foreign/inactive membership denial, revocation before exchange/refresh and no implicit organization switching or scope grants.
- [x] 8.4 Extend shared authentication/session contracts with method-aware evidence while preserving existing password callers; run core regressions and verify policy/method revocation invalidates every online authorization path.
- [x] 8.5 Implement provider administration, encrypted secret rotation and constrained OIDC metadata/JWKS access for Google, Microsoft and custom providers; test allowed tenant/issuer policies, SSRF/redirect defenses, bounds and safe provider failures with controlled fixtures.
- [x] 8.6 Implement external-login start/callback and explicit link/unlink operations; verify state/nonce/PKCE/signature/audience/time checks, replay, email collisions, cross-plane isolation and last-usable-method protection.
- [x] 8.7 Exercise external-only customer login through consent/exchange/refresh/introspection/UserInfo and organization access; verify no synthetic password is required and revoked provider evidence fails consistently.

## 9. Operational completeness and self-hosted delivery

- [x] 9.1 Implement scoped audit event reads and bounded cleanup/outbox workers with lifecycle management; verify audit access, retry/resume, active descendant replay retention and required worker/dependency readiness.
- [x] 9.2 Extend safe OpenTelemetry around all new request/worker/provider operations; test secret canaries, bounded metric labels and collector outage without altered authentication correctness.
- [x] 9.3 Ship customer Dockerfile and independent Compose profile with its own PostgreSQL volume and explicit secrets/configuration; build and run fresh-install plus foundation-upgrade journeys without platform/workforce services and verify existing profiles remain unchanged.
- [x] 9.4 Complete every endpoint/permission/DTO inventory entry and regenerate customer contracts; run drift checks, cross-directory/cross-plane security matrices, transaction/concurrency tests, independent browser/protocol journeys and scoped Rust formatting/Clippy/tests/strict Rustdoc. Record actual infrastructure checks and any unavailable release prerequisites without claiming those passed.
- [x] 9.5 Update Rustdoc for all elements, READMEs and deployment/recovery/backup guides; verify commands, links, generated examples, no legacy Realm names in new public contracts, explicit offline-token revocation limits and the separate-UI dependency.
- [x] 9.6 Review all six capability specs against implemented endpoints and test evidence, run strict OpenSpec and whitespace checks, and confirm existing API/UI runtime code and migrations remain unchanged. Mark the change complete only when all required slices pass, not after a partial milestone.
