## 1. Prerequisites and Protocol Profile

- [ ] 1.1 Confirm Principal identity and User authentication/Session changes are complete, synchronized, and validated before implementation begins.
- [ ] 1.2 Reconcile existing operator OAuth routes/tables and lock the separation between Operator management authority and Realm User grants/tokens.
- [ ] 1.3 Finalize supported OAuth/OIDC profile, public subject policy, standard claims, one-audience-per-access-token rule, consent/trust policy, native redirect policy, and token lifetimes.
- [ ] 1.4 Define granular protocol/admin capabilities, permissions, and readiness dependencies without enabling existing Clients implicitly.

## 2. Database and Client Configuration

- [ ] 2.1 Add forward-only migrations for User authorization interactions/grants, verifier-only codes, consent/trusted-Client policy, refresh families/generations, and safe token metadata.
- [ ] 2.2 Add explicit Client general-user/OIDC eligibility, subject/consent posture, supported logout metadata, and native classification without changing existing operator or Client Credentials behavior.
- [ ] 2.3 Add Realm/Principal/User Session/Client/redirect/scope/Resource Server same-boundary constraints, replay-safe uniqueness, lifecycle checks, and bounded indexes.
- [ ] 2.4 Add SQLx tests for code single use, consent revisions, exact redirects, native loopback exception, refresh rotation/replay, family revocation, and cross-Realm/audience constraints.

## 3. Shared Contracts and Discovery Vocabulary

- [ ] 3.1 Add redacting OAuth/OIDC request/response contracts and safe grant/code/family management metadata to `auth360-shared` only where both API and UI need them.
- [ ] 3.2 Add explicit User OAuth, token, OIDC, UserInfo, and admin token-state capabilities with serialization/version-skew tests.
- [ ] 3.3 Extend Client management contracts for explicit eligibility, trusted/consent policy, native redirect classification, and safe logout metadata.
- [ ] 3.4 Add standard error/claim DTO tests proving codes, access/refresh/ID tokens, PKCE verifiers, and nonce/state secrets are redacted from `Debug` and management responses.

## 4. User Authorization Code Flow

- [ ] 4.1 Implement exact User authorization request validation for active Realm/Client, response type, redirect, allowed scopes, state, nonce, and S256 PKCE.
- [ ] 4.2 Bind authorization interactions to current User Sessions and revalidate Realm/Client/Principal/Session state before every transition.
- [ ] 4.3 Implement explicit scope presentation, User allow/deny, persisted consent, and versioned trusted-Client bypass with audit evidence.
- [ ] 4.4 Issue short-lived verifier-only codes bound to Principal, Session, Client, exact redirect, scopes, audiences, nonce, authentication time, and security revisions.
- [ ] 4.5 Implement atomic code exchange with public/confidential Client rules, exact redirect, S256 verifier, replay prevention, bounded OAuth errors, and audit.
- [ ] 4.6 Add API tests for redirect abuse, state/nonce mix-up, weak/missing PKCE, Session/Principal revocation, consent denial/expansion, code replay, and profile crossing with Operators.

## 5. Access and Refresh Token Lifecycle

- [ ] 5.1 Implement signed JWT access-token claims derived only from issuer, stable Principal subject, Resource Server audience, granted scopes, times, token ID, and approved policy.
- [ ] 5.2 Integrate active/retiring Realm signing keys, strict algorithm allowlists, `kid`, JWKS overlap, and maximum-token-lifetime retirement safety.
- [ ] 5.3 Implement opaque verifier-only refresh families with atomic single-use rotation, Client/Session binding, current-state revalidation, and family replay revocation.
- [ ] 5.4 Implement exact family and parent-Session revocation metadata/actions without storing or returning token plaintext.
- [ ] 5.5 Add tests for audience/scope confusion, signature/issuer/time validation, key rotation overlap, refresh races/replay, disabled Client/User/Session, and revocation bounds.

## 6. OpenID Connect Core

- [ ] 6.1 Implement `openid` authorization semantics, ID Token issuance, Client audience, stable subject, nonce, `auth_time`, code binding, and standard time/issuer claims.
- [ ] 6.2 Implement minimal scope-authorized profile/email claims using truthful User identifier verification evidence.
- [ ] 6.3 Implement UserInfo authorization and exact subject/claim consistency with accepted User access tokens.
- [ ] 6.4 Generate OpenID Provider discovery only from complete runtime readiness and maintain cache consistency with Realm/key/configuration revisions.
- [ ] 6.5 Extend OAuth authorization-server metadata only for actually enabled User protocol behavior while preserving operator-only discovery states.
- [ ] 6.6 Add conformance-focused tests for discovery, nonce, ID Token signature/audience/subject, claim minimization, UserInfo, disabled readiness, and unknown fields.

## 7. Hosted Authorization and Admin Console

- [ ] 7.1 Add hosted authorization/consent continuation using the established hosted-login and User Session boundary without serializing code/token material into SSR or hydration.
- [ ] 7.2 Add exact denial/restart/error UX that redirects only to previously validated Client URIs and preserves safe state behavior.
- [ ] 7.3 Add typed BFF functions and admin Session/refresh-family metadata views with capability/permission gating and response ownership checks.
- [ ] 7.4 Implement exact refresh-family and Session revocation confirmations with honest consequences and no raw token inspector.
- [ ] 7.5 Add UI/BFF tests for consent, partial permission, unavailable OIDC, secret exclusion, Realm mismatch, and safe raw JSON.

## 8. End-to-End, Documentation, and Validation

- [ ] 8.1 Run browser E2E with real public web and native-loopback Clients for login, consent, code+PKCE exchange, ID Token/UserInfo, refresh rotation, logout/revocation, and denial.
- [ ] 8.2 Run adversarial E2E for redirect variants, CSRF/state/nonce mix-up, code replay, refresh replay, audience crossing, key rotation, disabled Principal/Session/Client, and operator/User profile crossing.
- [ ] 8.3 Update architecture, OAuth/OIDC standards profile, discovery, Client registration, Resource Server validation, token/revocation limits, key rotation, threat model, configuration, and deployment documentation.
- [ ] 8.4 Reconcile supported User Session/token gates in `add-auth360-admin-console` while leaving unrelated authorization and Agent gates incomplete.
- [ ] 8.5 Run formatting, strict locked Clippy, PostgreSQL/shared/API/UI tests, both Dioxus features, wasm32 checks, protocol vectors, Compose/container checks, secret scanning, and project validation guidance.
- [ ] 8.6 Run `openspec validate establish-user-oidc --strict` and record all skipped environment-dependent validation honestly.

