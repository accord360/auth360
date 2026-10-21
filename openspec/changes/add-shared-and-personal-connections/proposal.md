## Why

Background automation needs configured shared credentials, while user-facing applications need each user's authorized account. Both modes must work for the same provider without confusing ownership with OAuth, API-key, bearer or Basic authentication.

## What Changes

- Add Realm-scoped shared and personal connections, multiple provider accounts and optional Organization restrictions.
- Support OAuth authorization-code/refresh and supported static API-key, bearer and Basic credentials independently of ownership mode.
- Add bound authorization sessions, provider callbacks, token versioning/rotation, reconnect, disable, disconnect and replacement.
- Provide safe connection table/detail/create/edit pages and personal account connection management.
- Non-goals: Runtime secret retrieval without the later broker grants, exporting refresh tokens to browsers, silently using shared credentials for missing personal connections, and implementing provider business-data actions.

## Capabilities

### New Capabilities

- `external-connections`: Shared and personal external application connections.

### Modified Capabilities

None. Existing token issuance and management authorization remain distinct from these additive runtime capabilities.

## Impact

- API/contracts: Add connection directory/detail/create/update/disable/disconnect/test and write-only credential-replacement operations under Realm control APIs. Add user-authorized own-connection operations and bound OAuth start/callback/completion endpoints. Administrative reads return provider/account/status/expiry metadata only.
- Database: Add connections with ownership_mode, realm_id, optional organization_id, provider_config_id and exactly one personal subject reference when personal; shared connections have no personal owner. Store remote account/tenant identity, granted scopes, secret references/versions, authorization sessions and refresh leases separately.
- Web: extend the shared list/detail/create/edit pattern; keep secrets out of loaders, browser caches, notification content and inspectors.
- Runtime/deployment: vault-backed credentials, bounded provider HTTP and background processing with explicit readiness and health; rollout follows implemented dependencies.

## Delivery Order and Dependencies

Implement after [add-external-provider-catalog](../add-external-provider-catalog/proposal.md), [expand-authentication-with-oidc](../expand-authentication-with-oidc/proposal.md), and [add-application-organizations](../add-application-organizations/proposal.md). Dependency links control delivery order; they do not imply implementation is already complete. The dashboard is the first milestone. Personal ownership initially references Realm Users; the broker change adds trusted external subject ownership through an additive migration.

## Code-state reconciliation — 2026-10-21

Blocked on the provider catalog, OIDC and application Organizations. Custody and management notifications are delivered; connections, provider authorization transactions, refresh leases and revocation jobs are not implemented.

Reviewed against commit `07eccbb`. See the implementation baseline in
[design.md](design.md) for concrete reuse boundaries. This is a planning review,
not runtime verification or completion of the unchecked implementation tasks.
