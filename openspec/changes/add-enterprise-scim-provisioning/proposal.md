## Why

Enterprise SaaS customers need to provision users and Groups from their identity provider, while workforce deployments need to provision assignments to downstream applications. Both directions require clear source ownership, revocation and reconciliation rather than ad hoc account creation.

## What Changes

- Implement an Organization-bound inbound SCIM 2.0 Users/Groups service with scoped credentials.
- Implement outbound SCIM provisioning targets, explicit application assignments, job status and bounded retries.
- Make source ownership explicit so deprovisioning removes only source-owned membership/access.
- Expose mappings, provisioning status, failures and reconciliation in dashboard resource pages and notifications.
- Non-goals: Provisioning global management identities through customer SCIM credentials, arbitrary vendor business-data synchronization, and taking ownership of manually created grants without explicit mapping.

## Capabilities

### New Capabilities

- `enterprise-provisioning`: Inbound and outbound enterprise SCIM lifecycle.

### Modified Capabilities

None. This introduces explicitly scoped capabilities without replacing existing identity or OAuth operations.

## Impact

- API/contracts: Expose /scim/v2/realms/{realm_id}/organizations/{organization_id}/Users, Groups, ServiceProviderConfig, ResourceTypes and Schemas with SCIM error/list envelopes. Add target configuration, mapping, assignment, dry-run reconciliation and retry operations under Realm administration.
- Database: Add provisioning sources/targets, scoped credential verifiers or protected outbound credential references, external-ID mappings, source-owned memberships/assignments, durable outbox jobs, attempts, checkpoints and reconciliation evidence.
- Web: typed server functions and shared resource pages with safe SSR projections; administrative input never grants runtime access by itself.
- Deployment: additive migrations/configuration, explicit provider credentials and bounded workers where applicable; no third-party account or cloud resource is provisioned by creating this proposal.

## Delivery Order and Dependencies

Implement after [add-enterprise-sso-and-domain-policy](../add-enterprise-sso-and-domain-policy/proposal.md), [add-production-key-and-secret-custody](../archive/2026-10-21-add-production-key-and-secret-custody/proposal.md). Follow these delivery gates even when reviewing proposals together; the dashboard remains first.

This change also requires [Realm Role scope entitlements](../archive/2026-10-21-unify-realm-role-scope-entitlements/proposal.md).
User API entitlements use Resource Server-qualified scopes bundled into Realm
Roles; do not recreate a separate Application Permissions catalog or place Role
names in access tokens. External provider OAuth scopes remain a separate
provider-owned vocabulary and never imply local Realm entitlements.

## Code-state reconciliation — 2026-10-21

Blocked on enterprise SSO and its Organization/authentication prerequisites. Custody, scope entitlements and lifecycle integrity are delivered; SCIM endpoints, source provenance, outbound jobs and reconciliation are not implemented.

Reviewed against commit `07eccbb`. See the implementation baseline in
[design.md](design.md) for concrete reuse boundaries. This is a planning review,
not runtime verification or completion of the unchecked implementation tasks.
