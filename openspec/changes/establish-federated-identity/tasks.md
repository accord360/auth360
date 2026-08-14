## 1. Prerequisites and Federation Policy

- [ ] 1.1 Confirm Principal, User authentication/Session, and User OAuth/OIDC changes are complete, synchronized, and validated before implementation begins.
- [ ] 1.2 Finalize provider kinds, exact callbacks, Google issuer/profile, Meta validation profile, login-only scope sets, provisioning modes, anti-orphaning, and explicit linking proof.
- [ ] 1.3 Define Connection/link permissions, built-in-role mappings, granular provider readiness capabilities, audit events, and emergency disablement behavior.
- [ ] 1.4 Threat-model email collision, issuer/subject confusion, state/nonce/PKCE replay, SSRF, provider outage, credential rotation, token leakage, and concurrent linking.

## 2. Database and Secret Foundation

- [ ] 2.1 Add a forward-only migration for Realm-scoped identity-provider Connections, status/revision, public configuration, exact callbacks, test/readiness metadata, and provider kind.
- [ ] 2.2 Add provider credential history encrypted with a dedicated key and safe presence/version/rotation metadata.
- [ ] 2.3 Add short-lived pending external-login records bound to Realm, Connection, hosted interaction, callback, state, nonce/PKCE protection, expiry, and single use.
- [ ] 2.4 Add immutable external identity links with Realm/Connection/issuer/subject uniqueness, Principal binding, lifecycle, safe claim evidence, and non-cascading history.
- [ ] 2.5 Add provisioning/linking policy persistence, permission seeds, authorization revision update, constraints, and bounded indexes.
- [ ] 2.6 Add SQLx tests for Realm isolation, credential encryption/history, pending replay/expiry, concurrent double linking, provisioning atomicity, unlink safety, and audit transactionality.

## 3. Shared Contracts and Configuration

- [ ] 3.1 Add safe Connection, provider kind/status, public configuration, credential metadata, test result, external link, provisioning policy, and collection contracts.
- [ ] 3.2 Add redacting secret-bearing create/rotate/test inputs and prove provider credentials/tokens/authorization codes/state/nonce cannot leak through serialization or `Debug`.
- [ ] 3.3 Add Connection/link permissions and granular Google/Meta/login/admin capabilities with version-skew fail-closed tests.
- [ ] 3.4 Add disabled-by-default encryption, outbound timeout/body/cache, exact public callback, and provider readiness configuration with production-safe validation tests.

## 4. Connection Management API

- [ ] 4.1 Implement Realm-scoped Connection create/list/read/update/enable/disable with allowlisted provider-specific schemas and revision-safe mutations.
- [ ] 4.2 Implement dedicated provider credential encryption, one-way submission, overlapping rotation metadata where appropriate, and individual retirement.
- [ ] 4.3 Implement bounded safe Connection tests that distinguish configuration/readiness from permissions and temporary provider failure.
- [ ] 4.4 Enforce trusted HTTPS endpoints, exact callbacks, no request-host derivation, outbound timeouts/body/redirect limits, and safe discovery/JWKS caching.
- [ ] 4.5 Add management authorization, structured errors, capability publication, request correlation, metrics/log allowlists, and transactional audit.
- [ ] 4.6 Add API tests for every built-in role, foreign Realm, disabled Realm/Connection, invalid provider fields/endpoints, credential leakage, rotation, test timeout, and partial readiness.

## 5. Provider Adapter Boundary and Google

- [ ] 5.1 Define an API-private provider adapter boundary returning only verified issuer, subject, truthful claim evidence, and assurance metadata.
- [ ] 5.2 Implement external-login start with opaque state bound to the original hosted/OAuth interaction, exact callback, Connection, nonce, PKCE, and expiry.
- [ ] 5.3 Implement Google OIDC discovery/JWKS caching and strict issuer, Client audience, signature algorithm, nonce, code/PKCE, time, and subject validation.
- [ ] 5.4 Implement Google callback consumption and request-local token handling with no provider token persistence in login-only mode.
- [ ] 5.5 Add deterministic provider fixtures/tests for valid Google login, issuer/audience/nonce/algorithm/time failures, JWKS rotation, state replay, outage, and oversized/malformed responses.

## 6. Meta OAuth Adapter

- [ ] 6.1 Implement Meta authorization start with exact documented scopes, callback/state binding, and provider-specific configuration.
- [ ] 6.2 Implement bounded code exchange plus explicit app/token/provider identity validation without claiming OIDC semantics.
- [ ] 6.3 Discard Meta provider tokens after verified identity resolution and prevent provider response fields from controlling redirects or logs.
- [ ] 6.4 Add deterministic fixtures/tests for valid Meta login, wrong app/token, state replay, API failure, missing subject, email absence, and malformed/oversized responses.

## 7. Linking, Provisioning, and Session Continuation

- [ ] 7.1 Resolve existing links only by exact Realm/Connection-or-issuer/provider-subject and revalidate active Connection/Principal lifecycle.
- [ ] 7.2 Implement disabled-by-default or explicit-policy first-login provisioning with atomic Principal/User/identifier/link/Session/audit creation.
- [ ] 7.3 Implement verified-email collision handling that never silently merges and returns a safe explicit-link or denial path.
- [ ] 7.4 Implement self-service linking with current recently authenticated User Session, separate provider proof, confirmation, and concurrency-safe commit.
- [ ] 7.5 Implement permissioned unlink with anti-orphaning checks, lifecycle history, Session consequences defined by policy, and audit.
- [ ] 7.6 Resume the original hosted/OAuth interaction after federation and create only Auth360 User Sessions/tokens.
- [ ] 7.7 Add tests for collision takeover attempts, cross-Realm subjects, double link races, provisioning rollback, disabled Connection, unlink safety, and canonical subject stability.

## 8. Hosted Login, BFF, and Admin Console

- [ ] 8.1 Add hosted provider chooser displaying only active ready Connections for the interaction Realm, with safe restart/error behavior.
- [ ] 8.2 Add provider redirect/callback continuation without exposing provider credentials/tokens or arbitrary return targets to browser state.
- [ ] 8.3 Add typed BFF functions and admin Connection list/detail/create/update/test/rotate/disable pages with permission/capability gates.
- [ ] 8.4 Add User external-link sections, explicit provider identity labeling, unlink confirmation, and safe raw representations.
- [ ] 8.5 Add component/BFF tests for secret clearing, no SSR/hydration/storage leakage, unavailable/forbidden/outage states, exact callback guidance, and provider/link distinction.

## 9. End-to-End, Documentation, and Validation

- [ ] 9.1 Run real or approved provider-sandbox E2E for Google and Meta login, existing-link login, provisioning, explicit linking, unlinking, Connection disablement, credential rotation, and password fallback.
- [ ] 9.2 Run adversarial E2E for state/nonce/PKCE replay, issuer/audience confusion, email collision, cross-Realm link, provider outage, callback variation, SSRF, and secret/token scanning.
- [ ] 9.3 Update architecture, provider setup/callback, linking/provisioning policy, security/threat model, permissions, audit, configuration, deployment, rotation, outage, and incident-disablement documentation.
- [ ] 9.4 Reconcile only implemented identity-provider Connection and User-link gates in `add-auth360-admin-console`; leave SAML/SCIM and unrelated provider/Agent/authorization tasks incomplete.
- [ ] 9.5 Run formatting, strict locked Clippy, PostgreSQL/shared/API/UI tests, both Dioxus features, wasm32 checks, mocked provider suites, Compose/container checks, security scans, and project validation guidance.
- [ ] 9.6 Run `openspec validate establish-federated-identity --strict` and record any provider-environment-dependent checks honestly.
