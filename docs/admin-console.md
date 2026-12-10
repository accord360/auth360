> Historical Realm references below describe retired applications. For maintained setup, use the root README and current app guides; paths to retired apps are records, not runnable instructions.

# Auth360 admin console

The console is TanStack Start/React/TypeScript SSR with a thin server-only BFF.
Typed functions under `apps/auth360-web-old/src/server` use generated OpenAPI
contracts and forward to the Rust API. The browser never connects to PostgreSQL
or becomes an authorization authority.

## Identity and navigation

Management Users administer Tenants/Realms using an opaque HttpOnly management
session. Realm Users authenticate only to that Realm's OAuth Clients. The two
planes have separate identities, credentials, sessions, permissions and audit
attribution; administering a Realm never creates an application identity there.

Managed routes use `/tenants/:tenant_id/realms/:realm_id/...`. Standalone routes
use `/realm/:realm_id/...` for the configured Realm, with no Tenant fleet
navigation. Both use shared React features in `src/features/realm`. The console
shell separates Management Users/Groups/resource sets from Realm Users/Groups,
Resources, OAuth Clients and application roles. Tenant/Realm switches unmount old
forms and transient secrets before navigation, cancel queries and refresh context.
The console home and resource pages share a viewport-width shell with responsive
gutters. Tenant/Realm controls live in the sidebar, which becomes an accessible
navigation dialog on narrow screens. Managed mode always shows Active Tenant and Active Realm selectors, including
on Overview and Tenant pages. With no Tenant or Realm available, the corresponding
selector remains visible and disabled.

The shadcn inset sidebar footer contains appearance controls and the account menu.
Its navigation uses ScrollArea; the main-pane toggle collapses or expands it. Drag
the right edge to resize between 256 and 400px, or focus the edge and use arrow
keys, Home or End. Width preferences persist on the device. Smooth scrolling
respects reduced-motion preferences. Left-aligned
shadcn breadcrumbs sit at the top of the main content area and use authorized route-loader data.
Ancestor links identify the actual Tenant, Realm and resource hierarchy; the
current page is non-linked. Stored credentials remain absent from these labels.

## Features

| Area | Implementation | Behavior |
| --- | --- | --- |
| Landing, signup, console, Tenant directories | `src/routes` | SSR navigation, managed registration/verification, selection and Realm creation |
| Management Users | `src/features/management/users.tsx` | Tenant memberships, invitations/resend/revoke, direct/inherited role grants; removal affects Tenant membership only |
| Management Groups | `src/features/management/groups.tsx` | Lifecycle, membership and scoped role grants |
| Resource sets and custom roles | `src/features/management/resource-sets.tsx`, `roles.tsx`, `custom-role.tsx` | Explicit exact/all-of-kind selectors, resolved coverage and widening previews, permission catalog and guarded assignments |
| Realm overview | `src/features/realm/overview.tsx` | Trusted connection details, API readiness checklist and token/security settings |
| Resources/scopes | `src/features/realm/resources.tsx` | Immutable Resource Server slug and local Scope name, qualified OAuth names, revision-safe metadata editing and reference-protected deletion |
| OAuth Clients | `src/features/realm/clients.tsx`, `client-detail.tsx` | Four application types, exact callbacks, configuration, scope/access grants and one-time credential create/revoke |
| Integration examples | `src/features/realm/client-quickstart.tsx` | Copyable Python machine-token or S256 PKCE walkthrough from permitted public metadata; no stored secret retrieval |
| Realm Users | `src/features/realm/users.tsx` | Provisioning, identifiers, lifecycle and own-address recovery; no administrator password-setting control |
| Realm Groups | `src/features/realm/groups.tsx` | Lifecycle/membership and inherited application access |
| Realm roles | `src/features/realm/roles.tsx` | Resource Server-grouped Role scope selection, direct/group grants and API effective-scope previews |

Effective-authority displays read the API resolver used by issuance. The UI does
not duplicate escalation or cross-Realm checks. Audit events are transactionally
committed by the API; the console does not invent an audit-history feature.

For upgraded Realms awaiting reviewed scope cutover, the Role editor explains
the pending migration and disables saving. Existing unmapped scopes are not
presented as a missing Resource Server. See the
[scope cutover guide](migrations/scope-entitlements.md) before activating them.

## Authentication and sensitive documents

`src/server/auth.server.tsx` serves `/login`, `/auth/start`, `/auth/authenticate`,
`/logout`, `/auth/logout`, `/signup`, `/recover` and hosted interaction documents.
Verification/recovery/hosted forms remain non-hydrated and no-store, with bounded
failure feedback and validated continuations. Logout preserves CSRF semantics.
Public OAuth, discovery and JWKS remain on the API protocol origin.

## Components, forms and theme

Use shadcn controls, Tailwind semantic tokens and Lucide icons. Every visible
field uses shadcn Field/Label/Description/Error. Interactive forms use TanStack
Form + Zod; sensitive documents use the same Field presentation with native
server-submitted forms. CopyValue supplies accessible exact-value copying and
retryable feedback for identifiers, URLs, code and permitted one-time values.

The pre-paint theme bootstrap in `src/lib/theme.ts` applies validated preferences
to `<html>`. Semantic tokens in `src/styles/app.css` preserve emerald, indigo,
amber and slate palettes in light/dark modes. Production tests cover responsive
375/768/1440 widths, keyboard focus and WCAG text contrast.

## Runtime and verification

Configure `API_URL`, `AUTH360_UI_ACCESS_MODE`, `AUTH360_PUBLIC_UI_ORIGIN` and
`AUTH360_UI_SECURE_COOKIES`; standalone additionally requires its fixed Realm ID.
Non-local deployments require explicit trusted HTTPS origin and secure cookies.
`src/server/security.server.ts` enforces origin checks, bounded mutation bodies,
no-store/security headers, safe correlation IDs and readiness forwarding.

Run `vp check`, `vp run typecheck`, `vp test run`, `vp build`,
`vp run contracts:check`, then the production browser/runtime harnesses in the
[migration runbook](migrations/ui-migration.md). Generated contracts cover all
133 managed and 85 standalone mounted API operations. Route parity checks cover
73 maintained routes (including all dedicated resource lifecycle pages), including standalone redirects and not-found.

OAuth Clients and Resource Servers use server-paginated tables with search, status and sort state
in the URL. Create Resource Server opens a dedicated page; Edit Resource Server
opens the same form composition with current values and the expected revision.
Cancel returns to the collection or details. Unsaved navigation asks whether to
discard changes; stale revisions preserve inputs and show the server error.
Client creation/editing follows the same pattern. Callback creation opens a focused
shadcn dialog. Resource details show a bounded linked Scopes table. Scopes have
their own searchable directory, detail and create/edit pages, with deletion
confirmed in a dialog that explains Role/Client reference conflicts. Realm Roles
select scopes grouped by Resource Server; Application Permissions pages and API
operations are retired. Qualified OAuth names include the immutable resource
slug, while local Scope names remain immutable and descriptions stay editable.

Saved sidebar width and palette presentation apply before hydration. Select labels
render in SSR, including the selected Realm on management pages, so refreshing
preserves the visible context. Restored Realm IDs are checked by the API.

Tenant and Realm directories use bounded server pagination and URL filters. Tenant
overviews show the first Realm page and link to the full directory. Create Realm
opens a dedicated page; saving refreshes the sidebar choices and opens the new
Realm. Tenant creation continues through account signup.

All resource collections now use tables and validated URL filters with bounded
server pagination. Supported creation and editing use dedicated pages; details
remain informational, with focused dialogs for grants, memberships, identifiers,
callbacks and credential creation. Built-in management Roles and Resource Sets
have detail pages without edit actions. Realm Role details show owned scopes and
effective-authority previews; no separate permission definition is needed. Saves show transient
confirmations, while revision conflicts retain the draft and offer explicit reload.

## Operational dashboard

Overviews display permitted live counts and attributed activity. Realm User pages
include session controls. Use the header bell for persistent notifications and the
account menu for My Sessions. See [console operations](console-operations.md) for
permissions, cursor pagination, unread state and revocation behavior.

## Realm Group membership

Realm Group membership requires an active Realm User. The Add Member dialog explains
when Users are awaiting activation and links to their detail pages. In **Activation
and Recovery**, authorized administrators can resend the link; the User completes
activation by opening it and setting their password. Disabled Users and existing
members are excluded from the choices. Directory permission and availability errors
are shown explicitly rather than as empty selectors.
