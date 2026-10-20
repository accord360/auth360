## 1. Full-width shell and navigation

- [ ] 1.1 Unify console home and resource shells, remove outer width caps, and restore sidebar context controls; verify 375/768/1440/1920-width renders in both modes.
- [ ] 1.2 Add route-derived top-right breadcrumb metadata, account menu and active collection navigation; verify direct detail/new/edit links, keyboard access and inaccessible-ancestor suppression.

## 2. Directory and lifecycle infrastructure

- [ ] 2.1 Add scoped paginated directory/detail API projections and required query indexes; verify stable cursor/filter/sort and cross-context HTTP tests while legacy lists remain compatible.
- [ ] 2.2 Add shared table, filter, pagination, page-header, status and empty/error compositions; verify URL restoration and meaningful initial SSR HTML.
- [ ] 2.3 Add create/edit form contracts, navigation blocking and related-record dialog composition; verify cancel, dirty navigation, server errors and revision-conflict behavior.

## 3. Management resource slices

- [ ] 3.1 Migrate Tenant/Realm navigation and Realm creation to dedicated pages; verify creation updates the sidebar selector and opens details.
- [ ] 3.2 Migrate management User invitations/details and Group list/new/detail/edit pages; verify membership-only revocation and last-owner/group-in-use guards.
- [ ] 3.3 Migrate management Roles and Resource Sets; verify immutable built-ins, coverage/widening previews, revision checks and permission-gated actions.

## 4. Realm resource slices

- [ ] 4.1 Migrate OAuth Clients and Resource Servers to table/new/detail/edit pages using reusable resource-specific forms; verify immutable fields, callback rules and one-time secret behavior.
- [ ] 4.2 Add Scope and application Permission entity pages with encoded identifiers; verify foreign-resource rejection and in-use deletion conflicts.
- [ ] 4.3 Migrate Realm Users, Groups and Roles; verify provisioning/recovery, direct/inherited access and focused relationship dialogs under both prefixes.

## 5. Integration and documentation

- [ ] 5.1 Regenerate contracts with `vp run contracts:generate` and verify `vp run contracts:check` and `uv run scripts/test-api-contracts.py`.
- [ ] 5.2 Run `vp check`, `vp run typecheck`, `vp test run`, `vp build` and applicable Rust checks from the validation skill; record actual results.
- [ ] 5.3 Update production browser route inventories and run the fixture-based browser journey, including delayed context switches, read-only identities, themes, focus, contrast and secret-canary checks.
- [ ] 5.4 Update the web README, admin-console guide and route integration documentation; verify links and `git diff --check`.
