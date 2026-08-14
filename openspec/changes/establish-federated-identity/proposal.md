## Why

After Auth360 can authenticate Realm Users through OAuth/OIDC, Realms need centrally managed external login methods so applications do not separately integrate and link Google, Meta, and future identity providers. Federation must preserve the canonical Auth360 Principal while preventing unsafe account merges and provider-token leakage.

## What Changes

- Add Realm-scoped external identity-provider Connections with disabled-by-default lifecycle, provider type, safe public metadata, encrypted/API-private client credentials, exact callbacks, requested scopes, and health/readiness state.
- Implement Google as an OpenID Connect provider using issuer discovery, exact issuer/client/nonce/state/PKCE validation, signed ID Token verification, and minimal claims.
- Implement Meta as an explicit OAuth-based provider adapter with provider API validation; do not falsely present Meta login as generic OIDC.
- Add immutable external-identity links from provider issuer/subject to canonical Realm Users, with concurrency-safe uniqueness and append-only link history.
- Add safe first-login provisioning policy and explicit account-linking policy. Email equality alone never silently links accounts; verified-email-assisted linking requires authenticated proof and Realm policy.
- Integrate provider choice and callback continuation into hosted User login while preserving the original OAuth authorization interaction and exact return target.
- Add management APIs, narrow permissions, audit, capability discovery, secret rotation, connection testing, incident disablement, and Dioxus admin-console Connection/link views.
- Ensure provider access/refresh tokens are not application tokens and are retained only when a concrete approved capability requires them; the default login-only profile discards them after identity resolution.
- Explicitly defer enterprise SAML, SCIM, arbitrary social providers, credential brokering, provider-directory synchronization, MFA, passkeys, step-up policy, organization/domain auto-join, and application migration.
- Depend on completed `establish-principal-identity`, `establish-user-authentication`, and `establish-user-oidc` changes.

## Capabilities

### New Capabilities

- `identity-provider-connections`: Realm-scoped provider Connection lifecycle, encrypted credentials, exact callbacks, safe testing/readiness, rotation, permissions, and audit.
- `federated-user-authentication`: state/nonce/PKCE-protected Google OIDC and Meta OAuth login continuation into canonical Auth360 User Sessions.
- `external-identity-linking`: immutable provider-subject links, safe provisioning/linking policy, collision handling, unlink constraints, and audit evidence.
- `admin-console-identity-providers`: capability- and permission-gated Connection and User-link administration without provider-token or client-secret disclosure.

### Modified Capabilities

None. This proposal extends the future User authentication/OIDC capabilities through new provider and linking contracts rather than changing their core password or token requirements.

## Impact

- **API/database:** additive Connection, encrypted credential, login-attempt, external-link, and rotation metadata; provider adapters; callback endpoints; transactional provisioning/linking and audit.
- **Shared contracts:** safe Connection/link metadata and secret-bearing write requests with redacted `Debug`; no provider client secret, provider token, raw ID Token, verifier, or database row in responses.
- **UI/BFF:** hosted provider chooser/callback UX and admin Connection/link management through the existing Dioxus server boundary.
- **Network/dependencies:** outbound HTTPS to allowlisted provider endpoints, strict timeouts/body limits, discovery/JWKS caching, TLS validation, and operational circuit/health signals.
- **Configuration/deployment:** per-provider feature readiness, encryption keys, exact externally reachable callbacks, credential rotation, and emergency disablement; no provider is advertised until complete.
- **Compatibility/risk:** password login and canonical User IDs remain stable. Primary risks are account takeover through unsafe linking, issuer/subject confusion, callback/state replay, provider outages, secret/token leakage, email trust mistakes, and cross-Realm collisions.
