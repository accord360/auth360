## Why

A recall-biased review of the realm OAuth onboarding change (`improve-realm-oauth-onboarding`, merged but not yet archived) found ten concrete defects spanning a security gap, a data race, two service-reliability hazards, and six correctness bugs that block or mislead onboarding. Several defects sit in requirements that capability already added and has not archived; the rest are gaps in already-archived specs that the new feature exposed. Both need fixing before the realm OAuth onboarding surface is trustworthy enough to archive and ship.

## What Changes

- Enforce DPoP proof-of-possession uniformly across every token grant, not only `client_credentials`, so a Realm or resource that requires DPoP cannot silently issue bearer tokens through authorization code or refresh.
- Make Client protocol-configuration transitions (public/confidential, credential creation) race-safe so a client can never end up public with an active secret.
- Align realm-wide protocol-issuance readiness with the same grant-type/PKCE/auth-method rules Client validation already enforces, so one Client's legally valid configuration cannot silently take down an entire Realm's advertised OAuth endpoints.
- Make reading Realm configuration tolerant of minimal or legacy-shaped stored security configuration instead of failing the request.
- Make the console correctly reflect a successful callback-URI registration instead of misreporting an empty success response as an error.
- Fix the onboarding checklist and quick-start endpoint list so a "ready" state and an advertised discovery URL both match what the protocol plane will actually accept, honoring credential expiry and the registered discovery route path.
- Make provisioning a Realm User's activation resilient to a delivery failure so a created identity can be resent to or replaced rather than becoming a permanently orphaned, unreachable record, and ensure standalone deployments can actually reach that provisioning action from the console.
- Remove a connection-pool self-starvation hazard where an onboarding or revoke request holds a transaction open while acquiring a second pool connection.

Non-goals: revisiting the onboarding UX design, adding new OAuth grants or Client presets, or changing the communication-provider contract.

## Capabilities

### Modified Capabilities

- `oauth-authorization-code`: token issuance for authorization-code and refresh grants must honor DPoP policy the same way the client-credentials grant already does.
- `oauth-client-management`: Client credential and protocol-configuration writes must be race-safe, and the console must correctly reflect a successful redirect-URI registration.
- `authorization-server-discovery`: realm-wide protocol-issuance readiness must use exactly the same per-Client validity rules as Client configuration validation.
- `realm-management`: reading Realm configuration must tolerate minimal or legacy-shaped stored security configuration.

## Impact

- **API:** `apps/auth360-api/src/oauth.rs` (shared token-issuance path gains DPoP enforcement), `apps/auth360-api/src/realm_oauth_admin.rs` (race-safe client/credential writes, onboarding readiness and endpoint-list fixes, connection handling), `apps/auth360-api/src/discovery.rs` (readiness predicate correction), `apps/auth360-api/src/realm_identity.rs` (activation delivery-failure handling), `packages/shared/src/lib.rs` (security-config defaults).
- **UI:** `apps/auth360-ui/src/api/identity.rs` (redirect-URI registration response handling), `apps/auth360-ui/src/routes.rs` (standalone Realm User provisioning route).
- **Database:** no schema change; behavior-only fixes against the migration added by `improve-realm-oauth-onboarding`.
- **Compatibility/rollout:** all changes tighten or correct existing intended behavior; no public contract removals. Since `improve-realm-oauth-onboarding` has not been archived yet, this change also amends that change's own not-yet-archived `realm-oauth-onboarding` and `realm-user-directory` deltas directly (see tasks) rather than re-declaring those capabilities here.
