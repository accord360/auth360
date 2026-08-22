## 1. Shared Contracts

- [x] 1.1 Extend `AuthorizationServerMetadata` in `packages/shared` with optional `scopes_supported`, `response_modes_supported`, `revocation_endpoint`, `introspection_endpoint` fields and verify existing serialization tests still pass with the fields omitted when `None`.
      Follows the existing `Vec`/`Option` omission pattern already used by the struct's other
      fields. `authorization_server_metadata_omits_unimplemented_fields` proves an all-unready
      metadata value serializes to only `issuer`/`jwks_uri`, and that a fully-populated value
      round-trips exactly.
- [x] 1.2 Add `OidcProviderMetadata`, `IdTokenClaims`, `UserInfoResponse`, `TokenRevocationRequest`, and `TokenIntrospectionResponse` contracts to `packages/shared` and verify they compile for both server and wasm32 targets.
      All five added; `oidc_and_token_lifecycle_contracts_round_trip` proves each serializes and
      deserializes back to itself, and separately proves `UserInfoResponse` omits every field but
      `sub` when no scope grants it and `TokenIntrospectionResponse` omits every field but `active`
      when inactive - so a caller cannot distinguish revoked/expired/unknown by which fields are
      present. Builds verified for both `cargo build -p auth360-shared` and
      `--target wasm32-unknown-unknown`.

## 2. Scope and Response-Mode Metadata (additive, no new endpoints)

- [x] 2.1 Aggregate `scopes_supported` in `discovery.rs::authorization_server_metadata` from each realm's active `scopes`/`resource_servers` rows and verify a scenario test covering "Discover an active realm" from the `authorization-server-discovery` spec delta.
      `scopes_supported()` joins active resource servers, sorted and deduplicated; empty when the
      realm is not issuance-ready. `discovery_advertises_only_after_cutover_and_protocol_readiness`
      asserts the ready realm's document lists exactly `["api:read", "api:write"]`.
- [x] 2.2 Add `response_modes_supported: ["query"]` (matching the currently implemented authorization response mode) to the same handler and verify the metadata cache validator (etag) still changes only when config or key-set revision changes.
      Same test asserts `response_modes_supported == ["query"]`. The etag now also folds in
      `scopes_supported.join(",")` (2.3 needs this to be true; nothing else changed the etag's
      dependence on `config_revision`/`key_set_revision`).
- [x] 2.3 Verify a realm whose resource servers change scopes produces an updated `scopes_supported` list and etag on the next request (scenario: "A realm's scope catalog changes").
      `a_realms_scope_catalog_change_updates_scopes_supported_and_the_etag` adds a scope between
      two requests and asserts both the list and the etag differ.

## 3. Token Revocation

- [x] 3.1 Add a forward-only migration adding nullable `revoked_at TIMESTAMPTZ` and `revocation_reason TEXT` columns to `refresh_tokens`, and verify `sqlx migrate run` applies cleanly against a fresh database.
      `20260822000001_add_refresh_token_revocation.sql`. Both columns nullable, no backfill; a
      CHECK ties them together (one is null iff the other is). Applies cleanly - every
      `#[sqlx::test(migrations = "./migrations")]` test in the crate runs it.
- [x] 3.2 Implement `POST /realms/{slug}/oauth/revoke`, authenticated via the existing `authenticate_client` path, revoking the presented token's entire `family_id` and verify a test asserting all family members reject subsequent refresh-grant use.
      Client authentication itself was factored out of `authenticate_client` into
      `authenticate_realm_client` (Basic or body `client_id`, no grant-type/PKCE check), shared by
      `/oauth/token`, `/oauth/revoke`, and (4.1) `/oauth/introspect`. `rotate_refresh`'s validity
      check now also rejects `revoked_at IS NOT NULL`, independent of `consumed_at`, per design.md
      decision 3. `revoking_a_refresh_token_invalidates_its_entire_rotation_family` revokes a
      rotated-forward token and proves both the presented generation and its ancestor are stamped
      revoked.
- [x] 3.3 Verify the endpoint returns the same success response for an already-revoked, expired, or unrecognized token as for a live one (scenario: "Revoke an already-revoked or unknown token"), and that a client cannot revoke another client's token.
      `revocation_never_signals_token_validity_or_ownership`: an unknown token, an
      already-revoked token, and a token owned by a different (authenticated) Client all return the
      same 200; the cross-Client case additionally proves the victim's token still works
      afterward - it was never actually revoked, only the response looks the same.
- [x] 3.4 Advertise `revocation_endpoint` in authorization-server metadata only once this endpoint is enabled for the realm, and verify the "Capability is not implemented" scenario still holds when revocation is disabled.
      Gated on the same `issuance_ready` predicate as every other endpoint field, since revocation
      is meaningless before issuance exists. The existing readiness test now asserts
      `revocation_endpoint` is present when ready and absent (alongside `introspection_endpoint`,
      not yet implemented) beforehand.

## 4. Token Introspection

- [x] 4.1 Implement `POST /realms/{slug}/oauth/introspect`, authenticated via `authenticate_client`, returning `active: true` with `scope`/`client_id`/`sub`/`exp`/`iat`/`aud` for a valid, unrevoked (`revoked_at IS NULL`), unexpired token, or `active: false` otherwise, and verify tests for live, expired, and revoked tokens.
      Introspects the **access token** (per the spec's own scenario wording), not the refresh
      token: `verify_realm_jwt` verifies its ES256 signature locally against the realm's
      active/retiring keys (the same query `jwks()` publishes from) and checks `exp`, giving real
      verification rather than trusting claims. Access tokens now carry a `family_id` claim
      (added to the existing claims block) so introspection can check whether the refresh-token
      family behind the token was revoked - by either mechanism (`refresh_families.status`
      from replay detection, or `refresh_tokens.revoked_at` from 3.2's client-initiated
      revocation) - and report `active: false` even though the JWT's own `exp` has not passed.
      This is what makes introspection more than redundant with local JWT verification, per
      design.md's stated risk mitigation. Three tests cover live, expired (a hand-signed token
      with a past `exp`), and family-revoked access tokens.
- [x] 4.2 Verify a caller authenticated for a different realm than the token's `realm_id` claim receives `active: false` rather than any token detail (scenario: "Caller from a different realm").
      Structural rather than an explicit check: key lookup is scoped to the caller's own realm, so
      a token signed under a key that realm's `signing_keys` table does not contain never
      verifies. `introspecting_a_token_from_an_unrecognized_key_returns_inactive` proves it with a
      token signed by an entirely separate keypair.
- [x] 4.3 Verify an unauthenticated introspection request is rejected before the token is evaluated.
      `authenticate_realm_client` (factored out in 3.2) runs before `verify_realm_jwt` is ever
      called. `an_unauthenticated_introspection_request_is_rejected` asserts 401.
- [x] 4.4 Advertise `introspection_endpoint` in authorization-server metadata only once enabled, mirroring task 3.4's gating pattern.
      Same `issuance_ready` gate as `revocation_endpoint`.

## 5. ID Tokens, UserInfo, and Real OIDC Discovery

- [x] 5.1 Add ID token construction to the existing access-token issuance path in `oauth.rs`, gated on the `openid` scope, sourcing `auth_time` from the original authorization interaction and preserving it across refresh, and verify a test asserting `id_token` is present only when `openid` was requested (scenarios in `openid-connect-discovery`: "Authorization-code grant requests the openid scope", "Grant does not request the openid scope", "Refresh grant renews an OIDC session").
      Built next to the access-token claims block in `issue()`, reusing the same fetched signing
      key. `auth_time` comes from `realm_user_sessions.authenticated_at` - the session already
      fixed for the whole refresh family's lifetime - rather than new plumbing, so a refresh
      naturally carries the original moment forward. `openid` isn't a resource-server scope, so it
      needed to become an always-allowed scope in both places that validate requested scopes
      against `client_scope_mappings`: `authorize()` (checked when the authorization request
      arrives) and `require_interaction_eligibility()` (re-checked at login, previously the only
      place - discovered when a real test requesting `"openid api:read"` failed login with a
      wrongly-computed scope mismatch; fixed there too rather than only where the bug surfaced).
      Three tests cover present-with-openid, absent-without-it, and a refresh that reissues a
      fresh ID token while `auth_time` still reflects the original (deliberately back-dated)
      session rather than the refresh moment.
- [x] 5.2 Implement `GET /realms/{slug}/oidc/userinfo`, verifying the bearer token locally against the same active/retiring key-selection query `jwks()` uses, rejecting tokens without the `openid` scope, and verify tests for valid, scope-less, missing, and expired-token cases.
      Shares `verify_realm_jwt` with introspection. `sub` is unconditional; `name` requires
      `profile` and comes from `realm_users.display_name`; `email`/`email_verified` require
      `email` and come from the primary `realm_user_identifiers` row. Missing/expired/malformed
      tokens get a 401 with a `WWW-Authenticate: Bearer error="invalid_token"` challenge; a token
      missing `openid` gets 403 with `error="insufficient_scope"` and an empty body - not the
      generic 401, since the token itself is valid, just insufficiently scoped.
- [x] 5.3 Replace `discovery.rs::oidc_not_available` with a real handler gated on realm OIDC readiness (active signing key, ID token issuance enabled, UserInfo implemented), returning issuer, `jwks_uri`, endpoints, `scopes_supported`, `subject_types_supported`, and `id_token_signing_alg_values_supported`, and verify both the "ready" and "not yet ready" scenarios from `openid-connect-discovery`.
      ID token issuance and UserInfo have no separate per-realm toggle, so "OIDC ready" is the
      same `protocol_issuance_ready` gate the OAuth metadata endpoint already uses. The existing
      "not yet ready" test (signing key retired) already covered the not-found path; added a
      dedicated "ready" test asserting the full document, including `scopes_supported` always
      including `openid` even though it carries no `client_scope_mappings` row.
- [x] 5.4 Update `apps/examples/basic-example`'s documentation to show requesting the `openid` scope and calling the UserInfo endpoint, and verify the example still runs end-to-end against a local realm.
      README documents requesting `openid` (needs no Client registration - see 5.1's note below)
      and calling `/oidc/userinfo`. The seed fixture's authorization code now approves
      `hello:read openid` instead of `hello:read` alone, so the documented local smoke test
      actually exercises both. Verified live: started the API against an empty local database
      (isolated from the crate's own committed `.env.example`-derived dev file by running from a
      directory with its own minimal `.env`, so as not to touch the developer's local
      configuration), ran `seed_hello_oauth`, exchanged the printed code, and confirmed the token
      response carried a real `id_token`, `/oidc/userinfo` returned `{"sub":"rusr_hello_seed"}`,
      and `/.well-known/openid-configuration` returned the full ready document.
      **Found and fixed in passing:** `seed_hello_oauth.rs` still inserted into
      `realms.workspace_id`, a column the prior `separate-management-and-realm-identities`
      cleanup migration dropped - the script could not have run at all before this fix, on any
      database migrated past that change's cutover.

## 6. RP-Initiated Logout

- [x] 6.1 Implement `GET/POST /realms/{slug}/oidc/logout` accepting `id_token_hint`, verifying it the same way UserInfo does, and revoking every `realm_user_sessions` row for that subject in the realm with `revoked_at IS NULL`, and verify a test asserting sessions are terminated.
      The endpoint verifies `id_token_hint` against the active realm's published verification-key
      selection, marks every still-live session for the hint's subject as `logout`, and revokes
      each associated active refresh family in the same transaction. The focused SQLx test
      `logout_with_a_valid_id_token_hint_terminates_the_session_and_its_family` proves both the
      session state and subsequent refresh-grant rejection.
- [x] 6.2 Validate `post_logout_redirect_uri` against the identified client's registered redirect URIs before redirecting, and verify both the registered and unregistered redirect scenarios from `oidc-session-management`.
      The endpoint derives the client exclusively from the verified ID token `aud` and performs an
      exact realm/client redirect-URI lookup before issuing a 302 (with an encoded optional state).
      `logout_redirects_only_to_a_registered_post_logout_uri` verifies both accepted and refused
      destinations, including that refusal still terminates the session.
- [x] 6.3 Verify a logout request with an `id_token_hint` matching no active session completes without error and without revealing whether a session existed.
      `logout_without_a_matching_session_completes_without_error` proves that valid-but-unmatched,
      missing, and malformed hints receive the same successful completion response.
- [x] 6.4 Advertise `end_session_endpoint` in OIDC discovery only once implemented, and verify the change's full `openspec validate --strict` passes.
      OIDC discovery now publishes `end_session_endpoint` alongside the implemented logout route
      once the realm is issuance-ready. `openid_configuration_is_served_once_the_realm_is_oidc_ready`
      asserts the endpoint, and `openspec validate add-oauth21-oidc-discovery --strict` passes.
