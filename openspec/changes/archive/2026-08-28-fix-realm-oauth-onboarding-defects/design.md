## Context

`improve-realm-oauth-onboarding` added realm-scoped OAuth Client administration (`realm_oauth_admin.rs`), extended token issuance (`oauth.rs`), and a readiness predicate (`discovery.rs::protocol_issuance_ready`) shared by the discovery endpoint and the onboarding checklist. A recall-biased review of that diff found ten defects. This design covers the root cause and fix decision for each; `tasks.md` sequences the implementation.

## Goals / Non-Goals

**Goals:**
- Close the DPoP enforcement gap and the client-type/credential race without changing the shape of any public contract.
- Make realm-wide readiness and the onboarding checklist agree with each other and with what the protocol endpoints will actually accept.
- Remove the two reliability hazards (pool self-starvation, strict security-config deserialize) that can take a Realm's admin surface down outright.
- Fix the two UI-visible correctness bugs (misreported callback registration, unreachable standalone user provisioning) that block completing onboarding end to end.

**Non-Goals:**
- Redesigning the onboarding UX, checklist copy, or Client presets.
- Changing the migration or table shapes added by `improve-realm-oauth-onboarding`.

## Decisions

### 1. DPoP enforced only for `client_credentials` (oauth.rs)
Root cause: `verify_dpop_proof` and the `dpop_jkt`/`cnf` claim logic live inside the `client_credentials` handler only; the shared `issue()` function used by `authorization_code` exchange and refresh has no DPoP awareness at all.
Decision: hoist DPoP-policy resolution (`require_dpop || realm_requires_dpop || resource_requires_dpop`) and proof verification into `issue()` so every grant path runs the same check before minting a token, and stamp `cnf` on the resulting claims uniformly. Do not special-case the human-login path — a second copy of this logic recreates exactly this bug the next time a grant is added.

### 2. Client type/credential race (realm_oauth_admin.rs)
Root cause: `update_client`'s `credential_exists` check and `create_credential`'s `client_type='confidential'` check are plain, unlocked `SELECT`s inside separate requests, so an interleaved public-downgrade and credential-create can both pass.
Decision: take a row-level lock (`SELECT ... FOR UPDATE`) on the target `oauth_clients` row at the start of both `update_client` and `create_credential` before their respective existence/type checks, inside the already-open transaction. This is the same primitive already used for revision checks elsewhere and needs no new schema.

### 3. Readiness predicate stricter than Client validation (discovery.rs)
Root cause: `protocol_issuance_ready`'s disqualifying `NOT EXISTS` clause treats any active Client with `authorization_code` and without `refresh_token` as disqualifying the whole Realm, but `domain.rs::validate_client_protocol` explicitly allows that combination.
Decision: rewrite the disqualifying clause to mirror `validate_client_protocol` exactly — require PKCE and a valid type/auth-method pairing whenever a Client has `authorization_code`, and a valid type/auth-method pairing whenever it has `client_credentials`, but drop the erroneous `refresh_token` presence check. Add a unit/integration test that a legally valid auth-code-only Client cannot flip Realm readiness to `false`.

### 4. Pool self-starvation (realm_oauth_admin.rs, oauth.rs)
Root cause: `onboarding` and `revoke` hold a transaction (`tx`) open while calling helpers (`protocol_issuance_ready`, `verify_realm_jwt`) that independently acquire a second connection via `state.db()`.
Decision: give `protocol_issuance_ready` and `verify_realm_jwt` executor-generic signatures (accept `impl sqlx::PgExecutor` instead of `&AppState`) so callers that already hold a transaction pass `&mut *tx` and callers without one pass the pool. This generalizes the fix rather than special-casing these two call sites, since the same hazard would recur for any future helper reused inside a transaction.

### 5. Strict `security_config` deserialize (realm_oauth_admin.rs, packages/shared)
Root cause: `RealmSecurityConfig` fields lack `#[serde(default)]` except the newest field; a Realm seeded per `docs/deployment.md` with `security_config = '{}'` fails `serde_json::from_value` in the onboarding handler, while `discovery.rs`/`oauth.rs` read the same column leniently via `.get()` with fallbacks.
Decision: add `#[serde(default)]` (backed by the same constants `discovery.rs`/`oauth.rs` already use) to every `RealmSecurityConfig` field in `packages/shared/src/lib.rs`, so every consumer — onboarding included — tolerates partial stored JSON the same way.

### 6. UI misreports successful callback registration (identity.rs, realm_oauth_admin.rs)
Root cause: `add_redirect_uri` returns `201 CREATED` with an empty body; the UI's `add_onboarding_callback`/`add_standalone_onboarding_callback` call `.json()` on that response and surface a decode error.
Decision: reuse the UI's existing no-content response helper (used by other empty-body admin endpoints) instead of the JSON decode path for these two functions. No backend change needed.

### 7. Standalone mode cannot reach Realm User provisioning (routes.rs)
Root cause: the `StandaloneRealm` route was repointed at `RealmOnboardingPage`, and no remaining standalone route lists or creates Realm Users — only detail routes requiring an already-known `realm_user_id` exist.
Decision: add the provisioning action (the same "provision myself / another management User" flow the managed console already exposes) to the standalone onboarding page's "Users" checklist item, and confirm the resulting route is reachable without requiring a pre-known `realm_user_id`. This is scoped inside the still-open `improve-realm-oauth-onboarding` change's own `realm-user-directory` delta (see tasks) since the provisioning requirement itself lives there, not yet in the archived spec.

**Amendment during implementation:** no "provision myself / another management User" UI flow exists anywhere in the console today — not in managed mode either. The managed console's actual Realm User creation screen (`RealmListPage`) only ever calls the plain `create_realm_user`/`create_standalone_realm_user` (display name + email) endpoints; the separate `provision_management_user` API endpoint has no UI caller at all. The real, narrower gap is that standalone has no *route* to reach the existing list/create screen without a pre-known `realm_user_id` (only a detail route exists). The fix actually applied adds a `StandaloneRealmUsers` route mirroring managed mode's `TenantRealmUsers` — both rendering the existing `RealmListPage` — and links it from the onboarding checklist. Wiring `provision_management_user` into either console remains unimplemented and out of scope here.

### 8. Activation delivery failure orphans the created user (realm_identity.rs)
Root cause: `create_user`/`provision_management_user` commit the `realm_users` insert before calling `state.communication().send(...)`; a send failure returns a request error after the row is already durable, and a retry with the same email then hits a uniqueness conflict.
Decision: on a communication failure after commit, do not surface it as a request failure — return success with a `delivery: "failed"` (or equivalent) status the console can use to offer an explicit resend action against the already-created `claim_required` user, rather than forcing the caller to retry the create. Resend reuses the same activation-issuance code path. This is also scoped inside the pending change's `realm-user-directory` delta.

### 9. Checklist ignores credential expiry (realm_oauth_admin.rs)
Root cause: the onboarding checklist's `credential_count` subquery filters `status='active' AND revoked_at IS NULL` but not `expires_at`, while `protocol_issuance_ready` additionally requires `expires_at IS NULL OR expires_at > NOW()`.
Decision: add the same expiry filter to `credential_count` so `machine_ready` cannot disagree with the actual token-issuance readiness check. Scoped inside the pending change's `realm-oauth-onboarding` delta.

### 10. Onboarding's advertised discovery URL uses the wrong path shape (realm_oauth_admin.rs, discovery.rs)
Root cause: `endpoint_list` builds the discovery URL as `{issuer}/.well-known/oauth-authorization-server`, but the registered route is `/.well-known/oauth-authorization-server/realms/{slug}` — a different path shape, since `issuer` already contains `/realms/{slug}`.
Decision: build the discovery URL in `endpoint_list` from the same route-construction helper `discovery.rs`'s router uses (or from the deployment's public origin plus the literal registered path), rather than string-concatenating onto `issuer`, so the two can never diverge again. Scoped inside the pending change's `realm-oauth-onboarding` delta.

## Risks / Trade-offs

- Hoisting DPoP checks into `issue()` (Decision 1) touches the shared token-issuance hot path; mitigate with the existing DPoP unit tests plus a new authorization-code/refresh DPoP-required test.
- Row locks in Decision 2 add a small amount of contention on high-traffic Client updates; acceptable given Client admin operations are low-frequency relative to token issuance.
- Decision 4's executor-generic signature change touches two call sites beyond `onboarding`/`revoke`; audit all callers of `protocol_issuance_ready` and `verify_realm_jwt` during implementation, not just the two known-buggy ones.
- Decision 8 changes the response contract of Realm User creation (adds a delivery-status field); this is additive and non-breaking since no production deployment consumes it yet.
