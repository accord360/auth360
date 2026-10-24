## Why
Realm details expose inconsistent deletion controls: groups and roles have actions, while users and OAuth clients have none. Administrators need a predictable, working Delete action on every Realm resource detail page.

## What Changes
- Standardize a visible destructive action and accessible confirmation dialog on Realm user, group, role, OAuth client and resource server details.
- Add Realm user and client deletion APIs with authorization, dependency checks, revocation and transactional audit.
- Preserve existing group, role and resource dependency protections; explain blockers with links to resolve them.
- Support managed and standalone routes equally.
- Non-goals: Tenant deletion, global management identity deletion, provider deletion, bulk deletion or changing retention policy.

## Capabilities
### New Capabilities
- `realm-resource-deletion`: Consistent detail-page deletion and secure lifecycle behavior for Realm assets.
### Modified Capabilities
None.

## Impact
Axum handlers, SQLx persistence, generated OpenAPI/TypeScript, Start server functions and shared Realm UI. Additive API changes; no new environment configuration or deployment topology. Prefer existing retention mechanisms; any necessary tombstone schema is a forward-only migration. Existing audit history and identity-plane isolation must survive deletion.
