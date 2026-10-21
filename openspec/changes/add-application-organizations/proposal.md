## Why

Management Tenants group administrators, not customer-facing application users. SaaS and workforce applications need business Organizations and memberships inside a Realm without granting management authority or duplicating Realm identities.

## What Changes

- Add Realm-owned Organizations, verified invitations and many-to-many Realm User memberships.
- Allow one Realm User to participate in multiple Organizations with explicit active-Organization context.
- Add Organization membership roles and Client availability scoped to the Organization without widening existing Realm authority.
- Provide table/detail/create/edit pages and safe application-facing membership/context operations.
- Non-goals: Renaming management Tenants to Organizations, sharing identities across Realms, automatic domain-based membership, enterprise federation/provisioning, and implicit management access for Organization owners.

## Capabilities

### New Capabilities

- `application-organizations`: Realm-local application Organizations and memberships.

### Modified Capabilities

None. Existing password and Realm-only entry points remain compatible; this capability adds explicitly configured alternatives.

## Impact

- API/contracts: Add Organization directory/detail/create/update/lifecycle and invitation/membership operations under both Realm administration prefixes. Add application membership/context endpoints and bind optional organization context into authorization requests/tokens only for Clients configured to use it.
- Database: Add organizations, organization_user_mappings, organization_invitations and organization_client_mappings with realm_id composite FKs and optimistic revisions. Organization membership roles start as owner/member; they do not become management ConsolePermissions.
- Web: typed Start functions and shared resource/account-security pages; native sensitive forms, safe SSR and both deployment modes.
- Runtime/configuration: explicit provider/origin/policy settings, forward-only migrations and capability-gated rollout. Existing accounts retain their lifecycle and passwords.

## Delivery Order and Dependencies

Implement after [expand-authentication-with-oidc](../expand-authentication-with-oidc/proposal.md), [redesign-console-resource-experience](../archive/2026-10-20-redesign-console-resource-experience/proposal.md). These dependencies are cross-change delivery gates, not implementation approval. The dashboard remains the first delivered milestone.

## Code-state reconciliation — 2026-10-21

Blocked on the active OIDC foundation. The dashboard, Realm scope entitlements and lifecycle safeguards are delivered; application Organizations, memberships and Organization-bound tokens are not implemented.

Reviewed against commit `07eccbb`. See the implementation baseline in
[design.md](design.md) for concrete reuse boundaries. This is a planning review,
not runtime verification or completion of the unchecked implementation tasks.
