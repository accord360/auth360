## Why

Realm Roles currently grant a separate Application Permission vocabulary while Resource Servers define OAuth scopes. Token issuance joins these concepts by string equality for optional claims, without using Role entitlements to constrain the scope claim that APIs enforce. One Resource Server-owned capability catalog removes duplicated definitions and makes delegated authority explicit.

## What Changes

- **BREAKING**: Remove the Application Permissions catalog, API endpoints, console pages, and permission-based Role contracts. Realm Roles instead bundle same-Realm Resource Server scope IDs, including scopes from multiple Resource Servers.
- **BREAKING**: Add immutable, Realm-unique Resource Server slugs and immutable local scope names. API scope wire names become `<resource-slug>:<local-name>`, such as `billing:invoices:read`.
- Bound delegated API scopes by effective direct/Group Role entitlements, Client scope grants, and the requested/consented set; retain Client-access assignments as a separate gate. Reject excessive requests rather than silently narrowing them.
- Revalidate current authority at consent, code exchange, and refresh; preserve the original scope-ID ceiling and never expand grants during refresh.
- Keep intrinsic OIDC scopes separate and machine authorization based on explicit Client scope grants without human Role membership.
- **BREAKING**: Use the qualified `scope` claim as API authority, remove `roles` and `permissions` token claims, and add `authz_model: "resource_scopes_v1"` to access tokens.
- Preserve existing Roles and User/Group assignments through explicit reviewed legacy-permission mappings. Require fresh authorization/consent and coordinated downstream rejection of legacy tokens at cutover.
- Non-goals: Application Organizations, object/row-level authorization, external provider scopes or connections, agent delegation, immediate offline JWT revocation, and implementation or deployment as part of this proposal.

## Capabilities

### New Capabilities

- `scope-entitlement-cutover`: Reviewed migration, readiness gates, grant invalidation, and authorization-model compatibility.

### Modified Capabilities

- `realm-application-authorization`: Roles grant Resource Server scopes; remove the separate permission catalog and legacy authority claims.
- `resource-scope-management`: Immutable Resource Server slug and local scope identity, qualified wire names, and deletion protection.
- `oauth-authorization-code`: User-entitlement constraints and current-authority checks across consent, exchange, and refresh.
- `oauth-client-credentials`: Qualified machine scopes and explicit separation from human entitlements.
- `oauth-token-introspection`: Model-version enforcement and qualified scope projections.
- `authorization-server-discovery`: Publish qualified API scope names alongside intrinsic OIDC scopes.
- `console-resource-pages`: Resource slug, grouped Role scope selection, effective scopes, and retirement of permission pages.
- `oauth-resource-server-example`: Require the new token model and enforce qualified scopes.

## Impact

- API/contracts: Add Resource Server `slug` and Scope `qualified_name`; replace Role `permissions` with `scope_ids` and resolved scope summaries; replace effective permission projections with scopes and expose a paginated Role-read scope catalog for composition. Remove both deployment modes' permission routes and generated operations. Qualified scope strings and removed claims are intentional protocol compatibility breaks.
- Persistence: Forward-only staged migrations add slugs, Realm-bound Role/scope memberships, scope-ID grant evidence, and cutover state. Existing migrations remain unchanged. Legacy data is removed only after reviewed mapping and successful cutover.
- Web: Shared managed/standalone Role and resource editors retain SSR, shadcn Field/TanStack Form, optimistic Role revisions, and safe server-function projections. API authorization remains authoritative.
- Tooling/deployment: Add a Python preflight/cutover utility consuming an explicit reviewed mapping manifest, update generated contracts, the independent resource-server verifier, guides, and the roadmap. Coordinated maintenance and fresh consent replace legacy aliases; no cloud resources are provisioned.

## Delivery Order and Dependencies

The [dashboard resource experience](../archive/2026-10-20-redesign-console-resource-experience/proposal.md) is already delivered. This is a foundation prerequisite for expanded authentication and later provisioning/broker authorization models; it does not depend on notifications, external providers, or Organizations. Implement it as a separately approved change, reconcile downstream planning assumptions before applying dependent changes, and preserve the existing dashboard-first milestone history.
