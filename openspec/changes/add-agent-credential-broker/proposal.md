## Why

Applications and agents need one API that obtains authorized third-party credentials or returns a user-authorization URL, without each developer building a token vault or refresh coordinator. Background delegation must survive ordinary browser-session expiry while remaining explicitly scoped and revocable.

## What Changes

- Add authenticated workload/agent identities and explicit connection credential-retrieval grants.
- Support Auth360 Realm Users and verified subjects from configured trusted external login systems without requiring migration.
- Return typed usable credentials, a consent/reconnect URL, pending status or static setup-required status as appropriate.
- Support background user-delegated grants, current-policy checks, expiry/revocation and safe audit evidence; never return provider refresh tokens.
- Non-goals: AI-agent execution, arbitrary OAuth token exchange across issuers, downstream action-level enforcement after releasing a broad credential, browser-accessible credential vaults, and accepting caller-supplied user IDs as proof.

## Capabilities

### New Capabilities

- `agent-credential-broker`: Agent and workload credential retrieval with user delegation.

### Modified Capabilities

None. Existing token issuance and management authorization remain distinct from these additive runtime capabilities.

## Impact

- API/contracts: Add a Realm runtime POST /realms/{slug}/external-access/credentials and authorization-session status/completion operations. Request identifies explicit shared/personal mode, provider configuration or connection, requested scopes/resources and registered return URI. Response is a discriminated union: ready with typed OAuth/bearer/API-key/Basic credential, authorization_required with URL/session ID, pending, or configuration_required for static credentials; unauthorized/outage/rate-limit failures remain errors.
- Database: Add workload identities bound to allowed Clients, connection access grants, trusted external issuer configurations and stable external subject references. Delegated grants bind realm/workload/subject/connection/approved scopes/resources, duration, lifecycle, authorization evidence and revisions. Provider secrets stay in the connection vault.
- Web: extend the shared list/detail/create/edit pattern; keep secrets out of loaders, browser caches, notification content and inspectors.
- Runtime/deployment: vault-backed credentials, bounded provider HTTP and background processing with explicit readiness and health; rollout follows implemented dependencies.

## Delivery Order and Dependencies

Implement after [add-shared-and-personal-connections](../add-shared-and-personal-connections/proposal.md), [add-application-organizations](../add-application-organizations/proposal.md), [add-console-operations-and-notifications](../archive/2026-10-21-add-console-operations-and-notifications/proposal.md). Dependency links control delivery order; they do not imply implementation is already complete. The dashboard is the first milestone.

This change also requires [Realm Role scope entitlements](../archive/2026-10-21-unify-realm-role-scope-entitlements/proposal.md).
User API entitlements use Resource Server-qualified scopes bundled into Realm
Roles; do not recreate a separate Application Permissions catalog or place Role
names in access tokens. External provider OAuth scopes remain a separate
provider-owned vocabulary and never imply local Realm entitlements.

## Code-state reconciliation — 2026-10-21

Blocked on connections and Organizations, transitively catalog/OIDC. Machine Client tokens, scope resolution, custody and console operations are delivered; workloads, trusted external subjects and independent offline delegations are not implemented.

Reviewed against commit `07eccbb`. See the implementation baseline in
[design.md](design.md) for concrete reuse boundaries. This is a planning review,
not runtime verification or completion of the unchecked implementation tasks.
