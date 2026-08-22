## Context

Today `oauth.rs` issues only an access token and a refresh token per grant. Access tokens are
ES256 JWTs signed with the realm's active `signing_keys` row and contain `iss`, `sub`, `aud`,
`client_id`, `exp`, `iat`, `jti`, `scope`, `roles`, `permissions`. Refresh tokens live in
`refresh_tokens` with `family_id`/`generation`/`consumed_at`/`replaced_by_id` supporting rotation,
but nothing currently marks a token as explicitly revoked versus merely rotated-away. Realm login
sessions live separately in `realm_user_sessions` (`revoked_at`, `revocation_reason`), already
used by the existing `/realm/session/logout` handler, but issued tokens are not linked back to a
specific session row. Client authentication at the token endpoint (`authenticate_client`,
`oauth.rs:970`) supports `none` (public + PKCE) and `client_secret_basic` (confidential); there is
no separate credential type for resource servers — a `resource_servers` row today has an
`audience` and `require_dpop` flag but no secret. `discovery.rs` gates OAuth metadata behind
`protocol_issuance_ready` and always 404s OIDC discovery via `oidc_not_available`. See proposal.md
for why this change adds ID tokens, UserInfo, end_session, revocation, and introspection.

## Goals / Non-Goals

**Goals:**
- Reuse existing primitives (the signing-key fetch/sign call, `realm_user_sessions`,
  `authenticate_client`) rather than introducing parallel mechanisms.
- Keep every new endpoint additive and independently toggleable behind the same
  realm-readiness gating pattern `protocol_issuance_ready` already establishes.

**Non-Goals:**
- A distinct resource-server credential type. Introspection/revocation callers authenticate as
  realm OAuth clients (an operator provisions a confidential client per resource server that
  needs to introspect); first-class resource-server credentials are a possible future change.
- Precise per-grant session linkage. `end_session` will revoke all of a subject's active sessions
  in the realm rather than one specific session, since issued tokens are not currently tied to a
  `realm_user_sessions` row (see Decision 4).

## Decisions

### 1. ID token construction sits next to the existing access-token claims block
Add ID token issuance inside the same transaction that already builds the access-token claims
(`oauth.rs`, near the `claims = serde_json::json!({...})` block), gated on `scopes.contains("openid")`,
reusing the same fetched signing key and `backend.sign_es256` call rather than a second key
lookup. `auth_time` is sourced from the login interaction record created during `/oauth/authorize`
on the initial grant, and from the original grant's `auth_time` (not the refresh time) when a
refresh token renews an OIDC session, matching OIDC's definition of `auth_time` as the moment of
authentication, not of token issuance.
**Alternative considered**: a separate signing pass with its own key fetch — rejected as an
unnecessary extra query per token request.

### 2. UserInfo verifies tokens locally against `signing_keys.public_jwk`
The UserInfo handler decodes and verifies the bearer token using the same
active-or-retiring-with-`verify_until` key selection query `jwks()` already uses (`discovery.rs`),
rather than calling out to its own discovery/JWKS endpoint. This avoids a self-referential HTTP
call and keeps verification consistent with what external resource servers do against the same
published keys.

### 3. Revocation adds an explicit `revoked_at` column, distinct from `consumed_at`
`consumed_at` currently means "rotated away by a newer refresh," which is not the same as
"revoked by the client." Add `revoked_at TIMESTAMPTZ` and `revocation_reason TEXT` to
`refresh_tokens` via a forward-only migration. Revoking one token sets `revoked_at` on every row
sharing its `family_id`. Both the refresh grant and introspection treat a token with
`revoked_at IS NOT NULL` as invalid, independent of `consumed_at`.
**Alternative considered**: overload `consumed_at` for revocation — rejected because it would make
"was this token rotated or revoked" unrecoverable for audit purposes.

### 4. Introspection and end_session authorization
Introspection authenticates the caller through the existing `authenticate_client` path and
requires the token's `realm_id` claim to match the authenticated client's realm — no new
credential type (see Non-Goals). `end_session` accepts an `id_token_hint`, verifies it the same
way UserInfo does, extracts `sub`, and revokes every row in `realm_user_sessions` for that
`(realm_id, sub)` pair with `revoked_at IS NULL`, since no per-grant session id is threaded through
issuance today.

## Risks / Trade-offs

- **Access-token revocation is family-scoped, not token-scoped** → Mitigated by `oauth-token-introspection`: a resource server that needs real-time revocation visibility can check `active` per request instead of trusting JWT expiry alone; this limitation is stated directly in the `oauth-token-revocation` spec rather than implied.
- **New `refresh_tokens` columns require a forward-only migration on an already-large table from the identity-plane cutover work** → Mitigated by making both columns nullable with no backfill required; the migration is purely additive.
- **`end_session` revokes all of a subject's sessions in the realm, not just the one tied to the presented `id_token_hint`** → Acceptable for this change per Non-Goals; document the behavior in the spec (already done) so relying parties don't assume single-session scoping.
- **UserInfo/end_session add a second place (besides `jwks()`) that reads `signing_keys` for verification** → Mitigated by reusing the exact same key-selection query, so key rotation/retirement behaves identically in both places.

## Migration Plan

1. Add `packages/shared` contracts: extend `AuthorizationServerMetadata`; add `OidcProviderMetadata`,
   `IdTokenClaims`, `UserInfoResponse`, `TokenRevocationRequest`, `TokenIntrospectionResponse`.
2. Ship `scopes_supported` / `response_modes_supported` in existing OAuth metadata — additive,
   no new endpoints, safe to deploy alone.
3. Add the `refresh_tokens.revoked_at` / `revocation_reason` migration, then the revocation
   endpoint, gated off until enabled.
4. Add the introspection endpoint (depends on step 3's `revoked_at`).
5. Add ID token issuance, UserInfo, and turn on real OIDC discovery together, since discovery
   should not advertise `userinfo_endpoint` before UserInfo exists.
6. Add `end_session` and its discovery field last, since RP-Initiated Logout is only useful once
   ID tokens (for `id_token_hint`) exist.

Each step is additive (new columns, new routes, new optional response fields) and independently
revertible; no existing column or endpoint is altered or removed, so rollback of any step is a
plain revert with no destructive follow-up.

## Open Questions

- Exact claim-to-scope mapping for UserInfo (e.g. which `realm_users`/profile fields back
  `profile` and `email` scopes) can be finalized during implementation without changing the
  endpoint's external contract.
