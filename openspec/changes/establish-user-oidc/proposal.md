## Why

Once Realm Users can authenticate and hold revocable Sessions, applications need a standards-based way to delegate login and obtain tokens for protected Resource Servers. Auth360 should expose a complete, accurately advertised general-user OAuth 2.0 Authorization Code + PKCE and OpenID Connect surface rather than forcing each application to build proprietary authentication.

## What Changes

- Extend the Realm authorization server from the operator-console-only flow to a separately modeled general-user Authorization Code + S256 PKCE flow using established User Sessions.
- Add OpenID Connect Core support with `openid` scope, signed ID Tokens, nonce binding, pairwise-or-public subject policy chosen explicitly per Realm, `auth_time`, and safe standard claims.
- Add signed, audience-bound JWT access tokens for Resource Servers and rotating opaque refresh-token families with replay detection and family revocation.
- Add UserInfo and standards-accurate OAuth Authorization Server and OpenID Provider discovery that advertise only enabled behavior.
- Enforce exact registered redirects, client type/authentication rules, allowed scopes, Resource Server audiences, consent or trusted-client policy, active Realm/Client/Principal/Session state, and signing-key readiness.
- Add end-session behavior only to the extent backed by real User Sessions; do not conflate application logout with control-plane Operator logout.
- Add management metadata, audit, observability, capability discovery, and supported admin-console views for User Sessions and refresh families without exposing raw tokens.
- Preserve the existing operator protocol and management-token audience as an isolated control-plane profile.
- Explicitly defer implicit/password grants, device flow, token exchange, dynamic client registration, introspection/revocation endpoints beyond specified Session/family actions, PAR/JAR/JARM, DPoP enforcement, MFA/ACR policy, external providers, SCIM, SAML, and application-specific migration.
- Depend on completed `establish-principal-identity` and `establish-user-authentication` changes.

## Capabilities

### New Capabilities

- `user-oauth-authorization-code`: general-user Authorization Code + S256 PKCE, exact redirect/client/scope binding, interaction resumption, consent/trusted-client policy, and safe protocol errors.
- `user-token-lifecycle`: audience-bound signed access tokens and rotating opaque refresh families with replay detection, Session binding, revocation, and key-overlap behavior.
- `openid-connect-core`: OpenID Provider discovery, ID Tokens, nonce/subject/authentication-time semantics, UserInfo, and standard claim minimization.
- `admin-console-user-token-state`: safe Session/refresh-family metadata and exact revocation administration without a raw token browser.

### Modified Capabilities

- `authorization-server-discovery`: advertise general-user OAuth and OpenID Provider endpoints, grants, response types, scopes, claims, and algorithms only when their complete readiness conditions hold.
- `oauth-authorization-code`: preserve the current confidential operator-console profile while explicitly adding a separate Realm User profile with distinct subjects, Sessions, audiences, and token semantics.
- `oauth-client-management`: define client settings needed for general-user OAuth/OIDC, including allowed scopes, exact web/native redirects, consent/trust posture, and logout metadata where supported.

## Impact

- **API/database:** additive authorization-code, consent/trust, refresh-family, token-state, and claim-policy persistence; Realm protocol routes; signing and verification integration; transactional replay/revocation/audit behavior.
- **Shared contracts:** standards-safe protocol and management metadata only; raw codes/tokens use redacting secret wrappers and never enter admin response models.
- **UI/BFF:** hosted authorization/consent continuation and safe admin Session/family views. Relying applications use public standards endpoints rather than the admin-console BFF.
- **Discovery/keys:** OAuth and OIDC metadata become conditionally richer and must remain internally consistent with issuer, endpoints, signing algorithms, key lifecycle, and enabled Realm capabilities.
- **Configuration/deployment:** feature readiness requires active signing keys, User authentication, issuer configuration, supported client registrations, and bounded token lifetimes. Rollout is capability-gated and additive.
- **Compatibility/risk:** operator authorization remains unchanged. Primary risks are redirect abuse, code/token replay, audience confusion, refresh theft, stale Session/Principal state, key rotation, over-broad claims, and misleading discovery.
