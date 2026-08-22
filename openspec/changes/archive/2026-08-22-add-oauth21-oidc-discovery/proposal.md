## Why

Auth360 currently advertises only a minimal OAuth authorization-server metadata document
(`authorization_endpoint`, `token_endpoint`, `jwks_uri`, and a narrow grant/response-type list),
and `/.well-known/openid-configuration` is a stub that always returns not-found. Realms cannot yet
be authenticated against with standard OIDC client libraries, and the metadata omits fields
(`scopes_supported`, `response_modes_supported`, `revocation_endpoint`, `introspection_endpoint`)
that OAuth 2.1-conformant clients and resource servers expect to discover rather than hardcode.
Auth360's authorization model is scope-driven (each realm's resource servers define `scopes`),
so publishing `scopes_supported` and turning on real OIDC discovery makes that scope catalog and
the authentication layer both introspectable, matching how the platform is actually used: OIDC
for authentication, resource-server scopes for authorization.

## What Changes

- Add ID token issuance to the authorization-code and refresh grants when the `openid` scope is
  requested, and make `/.well-known/openid-configuration` return a real document (issuer, `jwks_uri`,
  endpoints, `subject_types_supported: ["public"]`, `id_token_signing_alg_values_supported: ["ES256"]`,
  `scopes_supported`) instead of the current stub, gated by the same realm-readiness rule already
  used for OAuth metadata.
- Add a `userinfo_endpoint` (`GET /realms/{slug}/oidc/userinfo`) that returns claims for the bearer
  token's subject, scoped to the granted `scope` values.
- Add an `end_session_endpoint` (`GET/POST /realms/{slug}/oidc/logout`, RP-Initiated Logout) that
  terminates the realm session and validates `post_logout_redirect_uri` against the client's
  registered redirect URIs.
- Add a `revocation_endpoint` (`POST /realms/{slug}/oauth/revoke`, RFC 7009) that revokes a refresh
  token and its family; document that access tokens remain self-contained bearer JWTs and are not
  retroactively invalidated unless a resource server introspects them (see Impact).
- Add an `introspection_endpoint` (`POST /realms/{slug}/oauth/introspect`, RFC 7662), authenticated
  as a confidential client or resource server, so relying parties that need real-time revocation
  visibility can check token state instead of trusting JWT expiry alone.
- Extend authorization-server metadata with `scopes_supported` (aggregated from each realm's active
  `scopes`/`resource_servers` rows), `response_modes_supported`, and the new endpoint fields, each
  advertised only once its backing behavior is implemented and enabled — consistent with the
  existing "never advertise unimplemented behavior" discovery rule.

## Capabilities

### New Capabilities

- `openid-connect-discovery`: Real OIDC discovery document, ID token issuance for the `openid`
  scope, and a `userinfo_endpoint`.
- `oidc-session-management`: `end_session_endpoint` / RP-Initiated Logout.
- `oauth-token-revocation`: RFC 7009 token revocation endpoint and its discovery field.
- `oauth-token-introspection`: RFC 7662 token introspection endpoint and its discovery field.

### Modified Capabilities

- `authorization-server-discovery`: add `scopes_supported`, `response_modes_supported`, and the new
  revocation/introspection endpoint fields to the published OAuth authorization-server metadata,
  under the same per-realm readiness gating already required by this spec.

## Impact

- `packages/shared`: extend `AuthorizationServerMetadata`; add `OidcProviderMetadata`, `UserInfoResponse`,
  `TokenRevocationRequest`, and `TokenIntrospectionResponse` contracts.
- `apps/auth360-api/src/discovery.rs`: replace the `oidc_not_available` stub with a real handler;
  aggregate `scopes_supported` from `scopes`/`resource_servers`.
- `apps/auth360-api/src/oauth.rs`: add ID token construction alongside the existing access-token
  claims block, and add `revoke`, `introspect`, `userinfo`, and `end_session` handlers.
- Database: no new tables are required for revocation of refresh tokens (the existing
  `refresh_tokens` family/generation model already supports this); introspection reads existing
  `refresh_tokens` and signing-key state rather than a new revocation ledger.
- **Design risk to resolve in design.md**: access tokens are stateless ES256 JWTs verified locally
  by resource servers (see `oauth-resource-server-example`), so `oauth-token-revocation` can only
  guarantee revocation of the refresh-token family, not of an already-issued access token, unless a
  resource server calls `introspection_endpoint`. This tradeoff must be stated explicitly rather
  than implied by the endpoint's name.
- **Explicitly out of scope**: Dynamic Client Registration (RFC 7591) / `registration_endpoint` —
  Auth360's client provisioning is deliberately an authenticated control-plane operation
  (`control.rs create_client`), and an open self-service registration endpoint is a distinct
  security-posture decision, not a discovery-metadata gap; CIBA, device-code, MFA-challenge, and
  global-token-revocation endpoints (Auth0-proprietary, no Auth360 equivalent); a `dpop_signing_alg_values_supported`
  discovery field (DPoP enforcement already exists via `require_dpop`, but is not yet advertised —
  left for a separate change).
