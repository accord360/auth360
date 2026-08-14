## Why

Auth360 can administer Realm Users and their password credentials, but application Users still cannot authenticate or hold revocable login state. A protocol-neutral User authentication and Session foundation is required before Auth360 can safely expose general-user OAuth/OIDC or federated login.

## What Changes

- Add Realm-scoped application User Sessions that are distinct from control-plane Operator Sessions and OAuth Clients.
- Add password authentication against the API-private User password credentials established by `establish-principal-identity`, always requiring an active Realm, active Principal, active credential, and current security revision.
- Add a hosted, Realm-aware authentication interaction in the existing Dioxus full-stack boundary, backed by opaque API-owned interaction and Session handles rather than browser-visible credentials or API-owned domain logic in the UI.
- Add secure Session creation, lookup, bounded listing, exact revocation, all-Session revocation, expiry, idle/absolute lifetime, and authentication-context metadata.
- Add management APIs, transport-safe contracts, permissions, audit evidence, capability discovery, and the supported Session portions of the User administration experience.
- Add rate limits and generic authentication failures that resist identifier, credential, and Realm enumeration.
- Define password rehash-on-success and credential `last_used_at` behavior without exposing password hashes or verifiers.
- Require later token and authorization changes to consume live Principal and Session state.
- Explicitly defer OAuth authorization codes, access/refresh/ID tokens, UserInfo, consent, external identity providers, account linking, MFA, passkeys, recovery, email verification, and application migration.
- Depend on completed and validated `establish-principal-identity`; do not merge Realm Users with control-plane Operators.

## Capabilities

### New Capabilities

- `user-authentication`: Realm User password authentication, opaque authentication interactions, enumeration resistance, and active-Principal/credential checks.
- `user-session-lifecycle`: API-owned application User Session creation, expiry, resolution, listing, exact/all revocation, authorization inputs, and audit behavior.
- `hosted-user-login`: Realm-aware Dioxus hosted login interaction with secret-safe BFF handling and honest error states, but no OAuth/OIDC protocol issuance.
- `admin-console-user-sessions`: Capability- and permission-gated User Session metadata and revocation administration through the existing console.

### Modified Capabilities

None. The prerequisite Principal/User specifications were synchronized and archived before this change was applied.

## Impact

- **API/database:** additive SQLx migrations for User authentication interactions and Sessions, API-private password verification and Session repositories, management/authentication routes, throttling, audit, and capability publication.
- **Shared contracts:** safe authentication-interaction, Session metadata, pagination, revocation, and capability DTOs; no passwords, hashes, tokens, cookies, SQL rows, or UI types.
- **UI/BFF:** hosted Realm login pages plus User Session administration using typed server functions; passwords remain ephemeral and never enter SSR, hydration, URLs, browser storage, logs, or raw inspectors.
- **Authorization:** new narrow Session read/revoke permissions and explicit built-in-role compositions; API enforcement remains authoritative.
- **Configuration/deployment:** disabled-by-default User authentication readiness, Session lifetimes, verifier keys, trusted hosted-login origin, and rate-limit settings; migration/API deploy before UI enablement.
- **Compatibility/risk:** existing control-plane Operator login and console vault remain separate. Primary risks are enumeration, credential stuffing, Session fixation/theft, cross-Realm confusion, stale lifecycle state, and password leakage.
