## Context

See [proposal.md](proposal.md).  The API already owns authorization and several update operations, while the Dioxus BFF exposes only a subset of them.  Resource Set creation currently asks for raw resource identifiers, custom Role composition asks for comma-separated permission codes, and assignment is discovered only from User and Group detail pages.  The managed shell independently loads Tenant and Realm navigation while route components mount their own async resources; the live console shows repeated reads and Dioxus element-reclamation errors during navigation.

## Goals / Non-Goals

**Goals:**

- Preserve the API as the only authority for Tenant, Realm, Role, and Group mutations.
- Make Resource Set authorization understandable without requiring an administrator to memorize permission codes or infer the sequence of operations.
- Give the console one stable managed-Tenant context and a predictable resource-refresh policy.
- Close safe lifecycle gaps without conflating global management Users with Realm Users.

**Non-Goals:**

- A translated locale system, browser-stored language preference, or external i18n dependency; this change centralizes English copy only.
- Physical deletion of management Users, Realm Users, or Realms; their existing revoke, disable, and recovery paths remain the safety model.
- Tenant ownership transfer, Client CRUD, audit-history browsing, or changing OAuth scopes and token semantics.

## Decisions

### 1. Treat management permissions, Resource Sets, and assignments as three explicit stages

The console will present a guided authorization composer:

```text
Management Permissions ──compose──> Management Role
                                        │
Resource Set ──defines coverage────────┼──assign──> Management User or Tenant Group
                                        │
                                  preview effective authority
```

The API will publish a typed management-permission catalog containing code, title, description, and a caller-specific `composable` flag. The UI exposes the catalog through a searchable picker, matching title, code, and description, and shows chosen permissions as removable chips above it. Unavailable entries remain discoverable but cannot be selected. The API continues to enforce composability inside the transaction, so a stale UI cannot escalate authority.

The Resource Set page becomes the discovery point: after create or while viewing a set, it shows coverage and actions to compose/select a Role and assign it.  Select controls load accessible Tenant resources rather than asking for opaque identifiers whenever a directory is available; unsupported exact targets remain unavailable rather than accepting guessed foreign IDs.  Assignment retains the existing server-side coverage resolution and revision check.

Alternative considered: place a static permission-description map in the UI.  Rejected because permission vocabulary belongs to API-owned domain behavior and a static UI map can drift from authorization rules.

### 2. Use a single sidebar Tenant selector in managed mode

`ManagementShell` owns one Tenant selector at the top of the sidebar, bound to the server-backed selection mutation. It derives its options from the already-authorized Tenant list and disables itself while switching. On success it navigates to the selected Tenant overview; route teardown drops the old context. Tenant selection links and duplicated hero/action controls are removed. The top bar instead renders a semantic breadcrumb: linked `Auth360` and active-Tenant `Management` ancestors, separators, and a non-clickable current-page label. The sidebar remains navigation for the active Tenant only.

Alternative considered: retain selectors in both the sidebar and top bar. Rejected because the screenshot shows multiple competing controls and selection state becomes ambiguous.

### 3. Add typed BFF/API operations for missing lifecycle actions

The API gains typed update/delete routes only for the resources in the proposal:

- Custom management Role update guarded by its version; built-in Roles remain non-addressable.
- Tenant Group delete guarded by an absence of member and Role mappings.
- Managed Realm read/update BFF forwarding around the existing revisioned API operation.
- Realm Group delete guarded by absent User, Client-access, and application-Role mappings.
- Custom Realm Role update guarded by its version and Realm ownership.

Each destructive UI action uses the shared confirmation dialog, reports server errors, refreshes only affected resources after success, and relies on transactional API audit events.  A conflict explains that relationships must be revoked or removed first; the UI never cascades relationships invisibly.

No migration is expected: versions, ownership constraints, and mapping tables already exist.  New serialized request/response shapes remain in the UI/API boundary only when they do not fit existing shared value types; `packages/shared` receives only reusable transport-safe types.

### 4. Stabilize async data ownership and visible copy

The managed shell will hold stable Tenant navigation resources keyed only by active Tenant, and route pages will own their page-specific resources.  Resources restart only after the mutation that changes their result or when a key context changes.  Resource closures will not capture render-time values that trigger reloads on every hydration render.  The implementation will reproduce the reported sequence, verify it stops, and keep the shell/route hierarchy stable.

User-visible application text moves to a small UI-owned English copy module.  This centralizes titles, labels, descriptions, empty states, and action text across landing, authentication, management, Tenant, and Realm surfaces without adding localization configuration or moving presentation copy into the API.

Cards, panels, and action rows use shared UI compositions and responsive CSS regions for headings, descriptions, and actions.  This prevents uneven alignment when copy has different lengths anywhere in the application, while still allowing layouts to stack at narrow widths.

Alternative considered: introduce a general translation framework now.  Rejected because the approved behavior is consistent English copy, not language selection; adding locale persistence and translation fallback would expand SSR and native-client scope substantially.

### 5. Make Dioxus components and semantic design tokens the visual system

Repeated screen structures will use existing or newly extracted Dioxus components for page headers, cards, panels, action rows, section headings, empty states, and destructive-action confirmations.  Components own structural markup and semantic classes; feature modules supply their content and mutations.  Components remain UI-only and never import the API crate or make domain decisions.

`main.css` will define a compact semantic token layer for background, surface, text, muted text, accent, danger, borders, spacing, radius, shadow, and interactive/focus states.  Shared component CSS consumes only those tokens, so a future light/dark or branded theme can override token values in one place.  No runtime theme selector, persisted preference, or CSS framework is introduced in this change.

Alternative considered: keep feature-local CSS and retrofit a theme later.  Rejected because it would preserve the present card/alignment drift and make later theming expensive.  Alternative considered: introduce a component library or CSS framework.  Rejected because Dioxus-native shared components and CSS custom properties meet the approved scope without a dependency or SSR/WebAssembly integration risk.

### 6. Derive stable identifiers while retaining administrator control

Create forms that require a slug will derive a lowercase, URL-safe proposal from the entered name. The slug remains an ordinary editable field: changing the name continues to update it only until the administrator explicitly edits the slug, after which their override is retained. Emptying the override resumes derivation from the name.

Realm creation additionally derives the proposed issuer URL from the local console origin and the current slug. The issuer remains editable; it follows slug changes only until the administrator explicitly edits the issuer, after which their value is preserved. The API remains the authority for slug and issuer validation, uniqueness, and immutability after creation.

This applies to management Group, Realm Group, and Realm creation forms—the existing create flows that require a slug. It reduces repetitive typing without introducing client-side authority or a hidden value that cannot be reviewed before submission.

### 7. Expose the existing Tenant invitation boundary through the directory

The Management User directory will provide an **Invite Management User** action for administrators holding management-User write authority. Its dialog collects an email, optional display name, and intended Tenant membership role. The typed BFF forwards the existing API request and renders whether the invitation is pending verification or immediately activated for an existing verified User. Success refreshes the current Tenant directory; the console does not create, delete, or alter the invitee's global identity directly.

The existing **Revoke Tenant Membership** action remains a Tenant-scoped removal, not a physical deletion control. A platform-wide global User delete requires a separate change because one global User may belong to multiple Tenants.

## Risks / Trade-offs

- [Permission catalog reveals more permissions than the caller can compose] → Publish the global vocabulary only to Role managers, mark unavailable permissions disabled, and keep the transactional composability check authoritative.
- [A delete control can surprise administrators] → Require explicit confirmation and refuse deletion while mappings remain, rather than cascading authority changes.
- [Async-resource changes can regress SSR or Web hydration differently] → Add focused component/state tests and run both server and wasm32 CI-equivalent checks.
- [Token migration leaves an unthemed local override] → Search all UI styles for hard-coded visual values and migrate repeated values to semantic tokens before visual verification.
- [Exact Resource Set target lists may be incomplete for unsupported resource kinds] → Only offer typed choices backed by accessible directories and keep kind-wide scope available; do not expose a free-form foreign-ID escape hatch.
- [A generated identifier overwrites an intentional value] → Track explicit slug and issuer edits independently; once changed by the administrator, automatic derivation stops until that field is cleared.

## Migration Plan

1. Deploy backward-compatible API/BFF additions and UI components together; no data backfill or configuration change is required.
2. Existing Resource Sets, Roles, mappings, and URLs continue to resolve unchanged.
3. If the UI needs rollback, the new API routes can remain unused; no persisted data format changes require reversal.
