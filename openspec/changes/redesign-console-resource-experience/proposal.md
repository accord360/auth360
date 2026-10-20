## Why

The console mixes creation forms, editable settings and resource directories, uses narrow outer containers, and exposes inconsistent location cues. Administrators need a full-width operational console with predictable navigation and separate resource list, detail, creation and editing experiences before additional identity and integration features arrive.

## What Changes

- Use one full-width responsive console shell with grouped navigation, one sidebar Tenant selector in managed mode, a Realm selector, account controls and top-right breadcrumbs.
- Replace directory cards and inline creation forms with searchable, sortable, filterable tables, explicit Create/Invite actions and linked resource names.
- Give every first-class entity dedicated list, detail, new and edit routes where the API supports those operations. Use one resource-specific form composition for creation and editing; do not invent unsupported operations.
- Cover Tenants, Realms, management Users/Groups/Roles/Resource Sets, Realm Users/Groups/Roles/Permissions, OAuth Clients, Resource Servers and Scopes. Management membership creation remains an invitation rather than an administrator-created global identity.
- Keep detail pages primarily informational, with focused dialogs for memberships, role grants, redirect URIs, scope grants and credential lifecycle actions. Preserve one-time secret presentation rules.
- Preserve SSR, managed/standalone route parity, per-context caches, themes, accessible navigation and optimistic-concurrency errors.
- Non-goals: live notification storage, audit/session APIs, new authentication methods, Organizations and external connections. Later changes extend this same shell and page pattern.

## Capabilities

### New Capabilities

- `console-resource-pages`: Table directories and dedicated resource lifecycle pages with reusable forms and related-record actions.

### Modified Capabilities

- `management-console-usability`: Replace the generic breadcrumb requirement with a full contextual hierarchy in both deployment modes and reconcile creation/navigation requirements with dedicated pages.
- `application-visual-consistency`: Require viewport-width dashboard composition while retaining readable form widths and responsive gutters.

## Impact

- Web: shared console shell, breadcrumb, table and resource-page compositions; thin routes and feature forms under `apps/auth360-web`.
- Contracts/API: add context-scoped paginated directory/detail projections where currently missing; preserve existing unpaginated callers through additive endpoints. The API still owns authorization and sort/filter allowlists.
- Database: only indexes justified by new directory queries; forward-only migrations if needed. No identity data migration.
- Configuration/deployment: no new required settings; preserve Start SSR and both modes. Existing detail URLs remain valid; new/edit routes are additive and former inline actions navigate to them.
- Rollout: deliver shell first, then management resources, then shared Realm resources. Existing capability checks remain authoritative throughout.

## Delivery Order and Dependencies

This is milestone 1 and has no prerequisite change. `add-console-operations-and-notifications` follows it; all later feature changes must add their pages using this resource experience. Do not expose placeholder navigation for unimplemented features.
