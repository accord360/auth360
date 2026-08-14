## Context

See `proposal.md` for motivation. This change assumes canonical Realm Users, password/User Session authentication, general-user OAuth/OIDC, hosted login, exact public callbacks, and Realm signing/discovery are complete. Federation is another authentication method that resolves to the same Principal and User Session model; it is not a separate User store or token issuer.

The existing API owns domain state and secrets. The Dioxus server presents provider choice and admin forms but does not validate provider assertions or decide linking. Outbound provider content is untrusted and must not control redirects, logs, or configuration.

## Goals / Non-Goals

**Goals:**

- Support production-grade Google OIDC and Meta OAuth login through provider-specific adapters.
- Make `(Realm, Connection/issuer, provider subject)` the immutable external identity key.
- Permit safe first-login provisioning and explicit linking without email-based account takeover.
- Give operators secure Connection lifecycle, credential rotation, testing, emergency disablement, and link visibility.

**Non-Goals:**

- Retaining provider tokens for provider API access, synchronizing provider directories, or brokering credentials.
- Generic SAML, SCIM, enterprise federation, arbitrary provider plug-ins, or application migration.
- Replacing Auth360 User Sessions/tokens with provider Sessions/tokens.
- Implementing recovery, MFA, passkeys, step-up, domain auto-join, or organization membership.

## Decisions

### 1. Model Realm Connections and immutable external links separately

Add `identity_provider_connections`, credential-history, pending external-login, and `external_identity_links` tables. Connections have stable IDs, Realm ownership, provider kind, status, revision, exact callback, public configuration, credential version, test/readiness metadata, and timestamps. Provider secrets are envelope-encrypted with a dedicated key and never included in row `Debug` or transport responses.

Links carry Realm, Principal, Connection, normalized provider issuer, immutable provider subject, link status, safe claim evidence, and timestamps. A database unique constraint on the provider identity key prevents race-time double linking. Links are lifecycle records, not User identifiers.

Alternative: store `google_id`/`facebook_id` on `users`. Rejected because it creates provider-specific nullable columns, weakens future provider support, and conflates identity links with login/display identifiers.

### 2. Use a provider adapter boundary with strict typed outputs

Define an API-private adapter interface for starting login, validating callbacks, and returning a minimal verified external identity: provider/issuer, subject, email plus truthful verification evidence when available, display metadata, and assurance metadata. It never returns an Auth360 User decision.

Google uses OIDC discovery/JWKS and validates issuer, audience, signature algorithm, nonce, code/PKCE bindings, and times. Meta uses its documented OAuth code exchange and explicit app/token/identity validation. Provider-specific configuration schemas remain allowlisted rather than an arbitrary JSON endpoint bag.

Alternative: pretend every provider is OIDC. Rejected because Meta's common consumer login flow does not provide the same ID Token semantics. A fully generic plug-in system is deferred until a third concrete provider proves the abstraction.

### 3. Bind provider callbacks to an Auth360 login interaction

Starting federation creates a short-lived pending record bound to Realm, Connection, original hosted-login/OAuth interaction, exact callback, random state, nonce where applicable, PKCE verifier where supported, and expiry. Only opaque state leaves Auth360; verifiers and nonce material are protected at rest. Callback completion locks and consumes pending state before link/provision/Session completion.

No provider-controlled `return_to` is accepted. After provider validation, Auth360 resumes the already-bound hosted authorization interaction.

### 4. Resolve by external subject before considering claims

Lookup order is exact active link by Realm, Connection/issuer, and subject. If present, revalidate active Realm/Connection/Principal and authenticate that User. Email is used only as optional identifier evidence. It never selects an existing User automatically.

For an unlinked identity, Realm policy chooses one of: deny; provision a new User when provider assurance requirements are met; or require an already-authenticated User to explicitly link. A verified email collision is surfaced as a safe conflict/linking challenge, not an automatic merge.

Alternative: auto-link verified matching email. Rejected because provider trust, address recycling, multi-Realm reuse, and existing account compromise can turn it into account takeover.

### 5. Make linking proof explicit

Self-service linking requires a current Auth360 User Session with recent authentication, a separate state-bound provider flow, and confirmation before commit. Administrative linking, if enabled at all, uses a narrower high-impact permission and explicit target proof/policy; the default proposal does not allow an operator to assert ownership based only on email.

Unlink checks that another allowed authentication method remains when anti-orphaning policy is enabled. Disabling a Connection does not delete links, enabling safe incident recovery and later reactivation.

### 6. Default to login-only token handling

Provider authorization codes and tokens remain in request-local redacting types, are used only to verify the external identity, and are discarded. The database stores no provider access/refresh token plaintext or verifier for login-only Connections. If a future provider API capability needs offline access, it requires its own approved token-storage, consent, scope, revocation, and broker design.

### 7. Constrain outbound provider traffic

Provider endpoints are fixed by provider adapter and trusted issuer metadata, require HTTPS, use strict TLS, short connect/response timeouts, bounded redirects and bodies, algorithm allowlists, and cached discovery/JWKS with expiry and last-known-good safety. Never follow provider-supplied arbitrary URLs. Operational metrics label only provider kind/Connection ID and outcome class.

### 8. Use separate management permissions and capabilities

Add narrow Connection read/manage/credential-rotate/test and external-link read/unlink permissions. Built-in role mappings follow established least privilege. Every mutation repeats Realm authorization in its transaction and emits allowlisted audit events such as Connection created/updated/tested/enabled/disabled/credential-rotated and link created/removed/provisioned.

Capabilities distinguish each provider's login readiness, Connection management, and link management. Hosted login displays only active, tested Connections whose provider adapter and exact callback are ready.

### 9. Keep the UI a presentation boundary

Admin-console pages use typed server functions for Connection lists/details/forms, one-time secret submission, tests, disablement, rotation, and User links. Secret form state is hydrated-browser-only and cleared after response. Raw views serialize safe DTOs only.

Hosted login obtains the available provider list from the API using the opaque login interaction, redirects to an API-generated provider URL, and handles safe restart errors. Provider callbacks terminate at the trusted Auth360 protocol/API boundary and then continue through server-bound state.

## Risks / Trade-offs

- **[Email-based account takeover]** → Never auto-link by email; require exact issuer/subject or explicit authenticated proof and policy.
- **[Provider compromise or configuration error]** → Per-Connection disablement, credential rotation, issuer/audience validation, minimal scopes, and safe audit evidence.
- **[Callback/state replay]** → Single-use expiring state bound to Realm, Connection, interaction, callback, nonce, and PKCE.
- **[Provider outage blocks login]** → Preserve password/other methods, time-bound outbound calls, expose honest readiness, and retain last-known-good discovery only within safe bounds.
- **[Secrets or provider tokens leak]** → Dedicated encryption, redacting types, no token persistence in login-only mode, body/log audits, and SSR/browser-storage tests.
- **[Adapter abstraction becomes premature]** → Keep only shared lifecycle and verified-identity output generic; retain concrete Google and Meta validation modules.
- **[Unlinking can orphan a User]** → Enforce current authentication-method safety policy transactionally.

## Migration Plan

1. Complete and validate Principal, User authentication, and OIDC prerequisites.
2. Add forward-only Connection, credential-history, pending-login, and link schema plus permission seeds while federation is disabled.
3. Implement Connection management, encryption, provider adapter boundary, outbound safety, audit, and readiness.
4. Implement Google end to end and validate issuer/audience/nonce/PKCE/JWKS failure cases before enabling its capability.
5. Implement Meta independently with documented OAuth validation and separate tests; do not inherit Google assumptions.
6. Add provisioning/linking policy, hosted-login integration, admin console surfaces, and browser E2E for collision, link, unlink, disablement, and rotation.
7. Enable Connections individually only after exact provider callbacks are configured. Rollback disables Connections/capabilities and preserves Users, links, Sessions, and audit history.
