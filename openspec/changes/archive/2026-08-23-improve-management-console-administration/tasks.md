## 1. Management Authorization and Lifecycle Contracts

- [x] 1.1 Add the typed management-permission catalog contract (code, title, description, composability) and API authorization checks; verify focused API tests cover authorized and unauthorized catalog reads.
- [x] 1.2 Add optimistic custom management-Role updates and safe Tenant Group deletion with atomic audit events and referenced-mapping conflicts; verify focused SQLx/API tests cover success, stale version, built-in Role, and conflict cases.
- [x] 1.3 Add optimistic custom Realm application-Role updates and safe Realm Group deletion with Realm ownership and referenced-mapping checks; verify focused SQLx/API tests cover cross-Realm, stale, and conflict behavior.
- [x] 1.4 Expose the existing managed-Realm read/update contract and all new lifecycle operations through typed UI server functions; verify server-function request construction and error forwarding tests pass.
- [x] 1.5 Expose the existing Tenant invitation API through a typed UI server function and add an authorized Invite Management User flow with pending/activated feedback and directory refresh; verify focused BFF/UI tests cover request construction and Tenant-only removal wording.

## 2. Stable and Guided Management Console

- [x] 2.1 Create or consolidate shared Dioxus page, card, panel, action-row, empty-state, and confirmation components plus semantic theme tokens; verify repeated layouts and interactive states consume tokenized styles without feature-local visual drift.
- [x] 2.2 Centralize application English copy, replace visible Resource Set terminology with title-cased labels, and apply the shared responsive components across landing, authentication, management, Tenant, and Realm screens; verify variable-length content remains aligned at desktop and narrow widths.
- [x] 2.3 Replace duplicated Tenant controls with one sidebar server-backed Tenant dropdown, present a linked-ancestor/current-page top-bar breadcrumb, and stabilize shell/route resource ownership; verify switching Tenant refreshes only the new context and ordinary navigation does not repeat unchanged directory requests or emit Dioxus reclamation errors.
- [x] 2.4 Replace raw permission CSV input with an accessible searchable management-permission picker that filters by code, title, and description; show selected permissions as removable chips and unavailable entries as discoverable but disabled; verify selected permissions form the custom Role request and server validation errors remain visible.
- [x] 2.5 Rework Resource Set creation and detail views into the guided coverage → Role → User/Group assignment flow, using accessible resource selectors and coverage/permission previews; verify role assignment still sends the resolved Resource Set revision.
- [x] 2.6 Add revision-aware edit controls and confirmation-protected delete controls for custom management Roles, Tenant Groups, managed Realms, Realm Groups, and custom Realm Roles; verify successful mutations refresh affected views and conflicts leave current data visible.
- [x] 2.7 Derive editable URL-safe slugs from names in Management Group, Realm Group, and Realm creation forms; derive the editable Realm issuer from the current origin and slug until manually overridden; verify focused UI tests cover derivation and override behavior.

## 3. Documentation and Validation

- [x] 3.1 Update management authorization documentation to explain management permissions, Roles, Resource Sets, assignment coverage, and safe deletion prerequisites; verify it matches the console flow and does not call management permissions OAuth scopes.
- [x] 3.2 Add focused API and UI regression tests for the authorization composer, Tenant context switching, stable resource behavior, and lifecycle controls; verify the targeted tests pass against local PostgreSQL where required.
- [x] 3.3 Run `cargo fmt --all`, API clippy/tests, UI server clippy/tests, and UI wasm32 clippy with `--locked`; record any unavailable environment-specific check and its reason.
- [x] 3.4 Run `openspec validate improve-management-console-administration --strict` and manually verify the managed console journey on the local stack, including top-bar Tenant selection, Role composition, scoped assignment, and safe-delete conflict feedback.
