## 1. Enforce DPoP uniformly across grants

- [ ] 1.1 Move DPoP-policy resolution and `verify_dpop_proof` out of the `client_credentials`-only branch into `issue()` in `apps/auth360-api/src/oauth.rs` so authorization-code exchange and refresh run the same check.
- [ ] 1.2 Stamp the `cnf` claim uniformly for every grant that resolves `require_dpop`.
- [ ] 1.3 Add a test: a Realm with `dpop_policy=Required` rejects an authorization-code token request without a valid DPoP proof, and a resource with `require_dpop=true` rejects a refresh without one.
- [ ] 1.4 Update `specs/oauth-authorization-code/spec.md` delta (this change) and confirm it matches the implemented behavior.

## 2. Make Client type/credential transitions race-safe

- [ ] 2.1 Add `SELECT ... FOR UPDATE` on the target `oauth_clients` row at the start of `update_client` and `create_credential` in `apps/auth360-api/src/realm_oauth_admin.rs`, ahead of their existing existence/type checks.
- [ ] 2.2 Add a concurrency test (two interleaved requests: downgrade to public + create credential) asserting the second request observes the post-lock state and is rejected.
- [ ] 2.3 Update `specs/oauth-client-management/spec.md` delta (this change) to match.

## 3. Align realm readiness with Client validation

- [ ] 3.1 Rewrite `protocol_issuance_ready`'s disqualifying `NOT EXISTS` clause in `apps/auth360-api/src/discovery.rs` to mirror `domain.rs::validate_client_protocol` exactly (drop the erroneous `refresh_token`-presence requirement).
- [ ] 3.2 Add a test: an active Client with `grant_types=['authorization_code']` and `require_pkce=true` (no `refresh_token`) does not flip an otherwise-ready Realm's `protocol_issuance_ready` to `false`.
- [ ] 3.3 Add a test for a genuinely invalid stored state (should not occur given `validate_client_protocol`, but assert the predicate still disqualifies it defensively).
- [ ] 3.4 Update `specs/authorization-server-discovery/spec.md` delta (this change) to match.

## 4. Remove connection-pool self-starvation

- [ ] 4.1 Change `protocol_issuance_ready` and `verify_realm_jwt` to accept a generic `impl sqlx::PgExecutor<'_>` instead of `&AppState`, and update all call sites (audit every caller, not only `onboarding` and `revoke`).
- [ ] 4.2 Pass `&mut *tx` from `onboarding` and `revoke` so they reuse the already-open transaction's connection instead of acquiring a second one.
- [ ] 4.3 Add a load/integration test that exercises concurrent `onboarding` or `revoke` requests against a pool sized to reveal the prior deadlock (e.g., pool size 2, 4+ concurrent requests) and asserts no timeout.

## 5. Tolerate minimal/legacy `security_config`

- [ ] 5.1 Add `#[serde(default = "...")]` to every field of `RealmSecurityConfig` in `packages/shared/src/lib.rs`, using the same default constants `discovery.rs`/`oauth.rs` already fall back to.
- [ ] 5.2 Add a test: GET onboarding (and GET realm) succeed against a Realm row with `security_config = '{}'`.
- [ ] 5.3 Update `specs/realm-management/spec.md` delta (this change) to match.

## 6. Fix UI misreporting of successful callback registration

- [ ] 6.1 Update `add_onboarding_callback` and `add_standalone_onboarding_callback` in `apps/auth360-ui/src/api/identity.rs` to use the existing no-content response helper instead of `.json()`.
- [ ] 6.2 Add a UI-level test or manual verification step confirming a successful callback registration no longer surfaces a decode error.
- [ ] 6.3 Update `specs/oauth-client-management/spec.md` delta (this change) to match.

## 7. Make standalone Realm User provisioning reachable

- [ ] 7.1 Add the "provision myself / another management User" action to the standalone onboarding page's Users checklist item in `apps/auth360-ui/src/features/realm/overview.rs` / `routes.rs`.
- [ ] 7.2 Confirm the resulting route does not require a pre-known `realm_user_id`.
- [ ] 7.3 Add the corresponding scenario to `openspec/changes/improve-realm-oauth-onboarding/specs/realm-user-directory/spec.md` (that change's own delta, since the requirement it clarifies is not yet archived).

## 8. Handle activation-delivery failure without orphaning the user

- [ ] 8.1 In `apps/auth360-api/src/realm_identity.rs`, change `create_user`/`provision_management_user` so a communication-send failure after commit returns success with a delivery-status field instead of a request error.
- [ ] 8.2 Add a resend-activation code path (or endpoint) that reuses the existing activation-issuance logic against an already-created `claim_required` user.
- [ ] 8.3 Add a test: communication disabled/failing still returns the created user with `delivery: failed`, and a subsequent resend succeeds without a uniqueness conflict.
- [ ] 8.4 Add the corresponding scenario to `openspec/changes/improve-realm-oauth-onboarding/specs/realm-user-directory/spec.md`.

## 9. Make the checklist's machine-readiness expiry-aware

- [ ] 9.1 Add the `expires_at IS NULL OR expires_at > NOW()` filter to the `credential_count` subquery in the `onboarding` handler in `apps/auth360-api/src/realm_oauth_admin.rs`.
- [ ] 9.2 Add a test: a Client whose only credential is expired-but-not-revoked shows `machine_ready=false`.
- [ ] 9.3 Add the corresponding scenario to `openspec/changes/improve-realm-oauth-onboarding/specs/realm-oauth-onboarding/spec.md`.

## 10. Fix the onboarding discovery URL path

- [ ] 10.1 In `endpoint_list` (`apps/auth360-api/src/realm_oauth_admin.rs`), build the discovery URL from the same route-construction logic `discovery.rs`'s router registers (`/.well-known/oauth-authorization-server/realms/{slug}`) instead of concatenating onto `issuer`.
- [ ] 10.2 Add a test asserting the URL returned by `endpoint_list` for "discovery" 200s against the actual registered route.
- [ ] 10.3 Add the corresponding scenario to `openspec/changes/improve-realm-oauth-onboarding/specs/realm-oauth-onboarding/spec.md`.

## 11. Validate and archive

- [ ] 11.1 Run `openspec validate fix-realm-oauth-onboarding-defects --strict` and `openspec validate improve-realm-oauth-onboarding --strict`.
- [ ] 11.2 Run the full API and UI test suites plus any relevant CI-equivalent lint/format checks.
- [ ] 11.3 Archive this change and, once `improve-realm-oauth-onboarding`'s own amended tasks are complete, archive it as well.
