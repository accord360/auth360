## Why

Reusable third-party authentication requires separating a service's capabilities from a customer's configured app registration and individual authorized accounts. A catalog enables consistent Salesforce, Google, Microsoft and standards-compatible custom integrations.

## What Changes

- Add provider definitions and versioned Realm-owned provider configurations with authentication capability metadata.
- Ship Salesforce, Google and Microsoft templates plus configurable standard OAuth/OIDC and static-auth templates.
- Support Auth360-managed and customer-owned OAuth registrations through explicit permitted bindings.
- Declare OAuth grants, endpoints, scopes, credential fields and safe injection behavior; keep login configurations distinct from API connections.
- Non-goals: Replicating Workato's action/trigger library, claiming every vendor supports every grant, arbitrary executable connector plugins, and automatic approval of third-party marketplace registrations.

## Capabilities

### New Capabilities

- `external-provider-catalog`: External authentication provider catalog and app registrations.

### Modified Capabilities

None. This introduces explicitly scoped capabilities without replacing existing identity or OAuth operations.

## Impact

- API/contracts: Add provider catalog read operations and Realm-scoped configuration list/detail/create/update/test/disable operations under both prefixes. Expose managed registration availability and public metadata; customer client-secret inputs are write-only vault references after storage.
- Database: Add versioned provider templates, Realm configuration bindings, registration ownership mode, credential references, allowed scopes/origins/endpoints and typed authentication schemas. Platform-managed registrations have explicit Realm authorization bindings and never expose global credentials.
- Web: typed server functions and shared resource pages with safe SSR projections; administrative input never grants runtime access by itself.
- Deployment: additive migrations/configuration, explicit provider credentials and bounded workers where applicable; no third-party account or cloud resource is provisioned by creating this proposal.

## Delivery Order and Dependencies

Implement after [add-production-key-and-secret-custody](../archive/2026-10-21-add-production-key-and-secret-custody/proposal.md), [redesign-console-resource-experience](../archive/2026-10-20-redesign-console-resource-experience/proposal.md). Follow these delivery gates even when reviewing proposals together; the dashboard remains first.

## Code-state reconciliation — 2026-10-21

Its custody and dashboard prerequisites are delivered, so it is an independent implementation option. Provider templates, registration bindings, endpoint validation and vendor adapters are not implemented; generic credential storage does not supply them.

Reviewed against commit `07eccbb`. See the implementation baseline in
[design.md](design.md) for concrete reuse boundaries. This is a planning review,
not runtime verification or completion of the unchecked implementation tasks.
