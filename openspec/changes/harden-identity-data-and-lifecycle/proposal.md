## Why

Several OAuth references carry Realm/User context but are enforced only by single-ID foreign keys, and expired records have no general cleanup lifecycle. Stronger database invariants and bounded cleanup keep the platform safe as additional identity methods and integrations arrive.

## What Changes

- Enforce same-Realm/User session references and same-Realm/family refresh-token successor references structurally.
- Specify immediate session/family revocation and the limits of independently verified access JWTs.
- Add bounded expiry cleanup for ephemeral authentication and OAuth records while retaining necessary replay and audit evidence.
- Reconcile outdated identity/OIDC documentation and exercise concurrent lifecycle changes.
- Non-goals: Changing identity-plane ownership, editing historical migrations, deleting append-only audit history, and adding external identity methods.

## Capabilities

### New Capabilities

- `identity-lifecycle-integrity`: Identity data integrity and bounded lifecycle cleanup.

### Modified Capabilities

None. Existing behavior remains applicable unless the new capability explicitly adds an authorized operation.

## Impact

- API/contracts: Keep existing credential/session/token HTTP contracts compatible. Add operational cleanup status to internal health/metrics only; do not expose token material or introduce an unauthenticated cleanup endpoint.
- Database: Add composite candidate keys and foreign keys using existing realm_id, realm_user_id, family_id and session context. Validate existing data before enforcing constraints. Add cleanup progress/configuration and supporting indexes only for demonstrated batch queries.
- Web: extend the full-width shell and list/detail/new/edit pattern through typed Start server functions; retain native sensitive documents and safe SSR projections.
- Deployment: additive migrations/configuration and managed/standalone parity; no external deployment is performed by this proposal.

## Delivery Order and Dependencies

Implement after [add-console-operations-and-notifications](../archive/2026-10-21-add-console-operations-and-notifications/proposal.md). These dependencies are cross-change delivery gates, not evidence of implementation approval. The UI redesign remains the first milestone.
