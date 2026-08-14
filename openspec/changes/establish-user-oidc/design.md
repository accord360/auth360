## Context

See `proposal.md` for motivation. This change assumes synchronized Principal/User and User authentication/Session capabilities. Auth360 already has exact Client redirects, Client allowed-scope associations, Resource Server audiences, Realm signing-key lifecycle, OAuth metadata/JWKS, and a confidential operator-console Authorization Code profile. That profile issues opaque management authority and must remain isolated.

The new protocol is public standards surface used directly by relying applications. The admin-console BFF manages configuration but is not in the application token path.

## Goals / Non-Goals

**Goals:**

- Deliver a complete general-user Authorization Code + PKCE and OIDC Core profile with no misleading discovery.
- Bind every grant and token to canonical Principal, User Session, Client, Realm, scopes, Resource Server audience, and current lifecycle.
- Support both browser web Clients and RFC 8252 native Clients safely.
- Make refresh replay, revocation, key overlap, claim minimization, and operator/User separation testable invariants.

**Non-Goals:**

- Replacing the existing Operator protocol, adding external providers, or migrating any application.
- Supporting implicit, resource-owner-password, device, token-exchange, dynamic-registration, PAR/JAR/JARM, or broad introspection profiles.
- Persisting JWT access-token plaintext or rendering raw tokens in the admin console.
- Adding authorization Roles/Grants/Policies beyond OAuth Client allowed scopes and User consent.

## Decisions

### 1. Add a separate Realm User protocol profile

Keep the current operator routes/domain records semantically intact. General-user interactions, codes, consents, refresh families, and token claims use dedicated tables and domain types referencing `principals` and `user_sessions`. Shared helper code is limited to exact redirect checks, PKCE, secret verification, OAuth error formatting, issuer construction, and signing interfaces.

Alternative: generalize the operator tables with nullable subject columns. Rejected because operator tokens are opaque management authority while User tokens target Resource Servers and OIDC relying parties.

### 2. Use signed JWT access and ID Tokens, opaque rotating refresh tokens

Access and ID Tokens use the active Realm asymmetric signing key and publish `kid` through existing JWKS overlap. Access tokens are short-lived JWTs because Resource Servers need offline verification. Refresh tokens are high-entropy opaque values stored only as keyed verifiers because they need single-use rotation and immediate family revocation.

Authorization codes remain opaque, short-lived, verifier-only, and transactionally consumed. No JWT plaintext is persisted. Token identifiers and safe metadata support audit and revocation correlation.

Alternative: opaque access tokens require a new online introspection dependency for every API request. Rejected for the initial Resource Server profile. Long-lived JWTs are rejected because revocation latency would be unsafe.

### 3. Issue tokens from one normalized grant

After authorization, store a grant snapshot containing Realm, Principal, User Session, Client, exact redirect, scopes, Resource Server audiences, consent/trust evidence, nonce, authentication time, and security revisions. Code exchange validates exact bindings and derives both OAuth and OIDC outputs from this record.

Access-token `aud` values come only from the Resource Servers owning granted scopes. A Client ID is the ID Token audience and is never silently used as an API audience. Multi-audience issuance is initially rejected unless the request maps unambiguously to an explicitly supported set; the simplest first implementation issues one Resource Server audience per access token.

### 4. Use stable Principal ID as OIDC subject with explicit subject policy

Default to a public subject equal to the opaque Realm Principal ID because it is already non-user-selected, Realm-scoped, and stable. The design leaves a versioned subject-derivation boundary for future pairwise subjects, but does not advertise `pairwise` until implemented. Email is a claim/identifier, not the subject.

Alternative: use email as `sub`. Rejected because email changes, may be unverified, and can collide across Realms.

### 5. Require consent unless a versioned trusted-Client policy applies

Persist User consent by Principal, Client, scope set, and policy revision. Expanding scopes requires consent again. A Realm administrator can designate a Client as trusted only through an explicit permissioned policy and only for allowlisted scopes; audit records the policy. Consent denial returns `access_denied` only to a previously validated redirect.

### 6. Bind tokens to current User Session lifecycle

Codes and refresh families require a current active User Session. Refresh always revalidates Realm, Client, Principal, Session, scopes, and security revisions. Replay of a consumed refresh generation revokes the family. Disabling a Principal or revoking a Session prevents new code/token/refresh issuance immediately.

JWT Resource Servers validate signature, issuer, exact audience, time, algorithm, and scopes offline. Documentation states that lifecycle revocation reaches already issued JWTs at expiry unless a future online status mechanism is approved; access-token TTL is therefore deliberately short.

### 7. Keep discovery generated from readiness

OAuth metadata and OIDC discovery are derived from the same runtime capability configuration used to mount routes. OIDC discovery requires active signing readiness, User authentication, authorization, token, ID Token, UserInfo, supported subject policy, and claim policy. Cache validators include relevant Realm configuration and key-set revision.

### 8. Extend Client registration deliberately

Add explicit general-user/OIDC eligibility and trust/consent fields rather than inferring behavior from `authorization_code` alone. Preserve exact web redirects. Add the narrowly specified RFC 8252 loopback-port exception for Clients explicitly classified as native; claimed HTTPS/custom-scheme policy is deferred unless implemented and tested in the same change.

Confidential Clients authenticate at the token endpoint with currently supported methods. Public Clients use `none` plus mandatory S256 PKCE. Client Credentials remains separate and never acquires a User subject.

### 9. Keep protocol secrets out of shared management views

Shared types may model standards request/response bodies with redacting wrappers where the repository already shares them, but admin DTOs contain only code/token-family metadata. The Dioxus hosted flow handles login/consent continuation; relying applications call API protocol endpoints directly. SSR/hydration never includes codes or token plaintext.

## Risks / Trade-offs

- **[JWT revocation is not instantaneous offline]** → Keep access tokens short-lived, revalidate on refresh, document the bound, and reserve online status for a later approved capability.
- **[Audience confusion can let tokens cross APIs]** → Derive `aud` only from scope-owning Resource Servers and require exact validation; never substitute Client ID.
- **[Refresh replay can race legitimate rotation]** → Lock family/generation rows and consume/rotate atomically; any confirmed replay revokes the family.
- **[Discovery can over-advertise partial behavior]** → Generate it from complete runtime readiness and test every disabled dependency.
- **[Operator/User code sharing can blur trust boundaries]** → Separate persistence and domain types; share only protocol primitives with boundary tests.
- **[Consent prompts can be noisy]** → Permit explicit versioned trusted-Client policy without silently trusting existing Clients.
- **[Native redirect exceptions are error-prone]** → Support only explicit native classification and the narrowly tested RFC 8252 loopback rule.

## Migration Plan

1. Complete and validate the Principal and User authentication prerequisite changes.
2. Add forward-only grant/code/consent/refresh metadata and Client configuration migrations with protocol disabled.
3. Add contracts, User protocol domain routes, token signing/verification, refresh rotation, audit, and conditional discovery.
4. Add hosted authorization/consent continuation and admin token-state views; validate server and WASM builds.
5. Register test web/native Clients, Resource Servers, scopes, redirects, and signing keys; run standards, replay, cross-Realm, key-rotation, and browser E2E suites.
6. Enable per Realm only after complete readiness. Rollback removes advertisement/routes via feature configuration while preserving grants, Sessions, families, and audit rows.
