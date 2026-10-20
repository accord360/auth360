# Verification evidence

## Full-width shell and navigation slice — 2026-10-20

Implemented the shared full-width console shell, sidebar Tenant/Realm controls,
mobile navigation dialog, account menu and loader-derived top-right breadcrumbs.
Removed the duplicate OAuth Client directory breadcrumb. Resource tables and
dedicated create/edit routes remain pending in tasks.md.

Checks actually run:

- `vp check`: passed formatting, lint and type checks.
- `vp run typecheck`: passed.
- `vp test run`: 8 files and 35 tests passed, including 7 breadcrumb isolation and
  hierarchy cases.
- `vp build`: passed; existing bundler directive warnings remain non-fatal.
- `DATABASE_URL=postgres://postgres:postgres@127.0.0.1:55432/postgres uv run scripts/web-browser-journey.py`:
  managed 14 passed/2 inapplicable skipped; standalone 11 passed/5 inapplicable
  skipped; separate unavailable-upstream checks passed once per mode.
- The new real-API browser case verifies 375/768/1440/1920-width viewport use,
  no page-wide horizontal overflow, mobile navigation, keyboard focus restoration
  and account menu access in both deployment modes.
- Inspected the managed 375px and 1440px screenshots from that browser case.

The harness creates/drops randomly named fixture databases and verifies existing
route coverage, safe SSR, context isolation and synthetic secret canaries. No
customer database was migrated. No Rust implementation changed in this slice;
the harness built the API fixture binary. This is partial-change evidence, not a
claim that all resource-page or future-platform tasks are complete.

## Sidebar and retained context correction — 2026-10-20

Replaced the custom navigation with the official shadcn inset Sidebar, Sheet,
ScrollArea and Tooltip primitives. Breadcrumbs now sit at the top left of main
content. Appearance/account controls live in the fixed sidebar footer, with a
palette icon; collection-level Back to Realm links are removed. The sidebar
supports collapse and pointer/keyboard resizing from 256 to 400px. Smooth scroll
respects reduced motion. Managed context selectors stay visible on all pages.

Shared UI preferences use a per-router Zustand store, not an SSR singleton.
Active Realm preferences are keyed by user and Tenant, and restored identifiers
are checked against authorized Realm choices. Sidebar links use router navigation
to preserve state and avoid document reload flashes.

Checks actually run on this slice:

- `vp check --fix`: formatting, lint and type checks passed.
- `vp run typecheck`: passed.
- `vp test run`: 9 files, 37 tests passed, including request isolation and
  independent user/Tenant Realm selections.
- `vp build`: passed.
- Fixture production browser harness: managed 14 passed/2 inapplicable skipped;
  standalone 11 passed/5 inapplicable skipped; unavailable checks passed in both.
- Browser regression verifies Realm selection survives management navigation
  without document reload, remains after reload, and sidebar width persists.
  Existing theme matrix now opens the mobile sidebar to exercise its controls.

Earlier intermediate browser runs exposed header-based identity selectors and
mobile tests trying to use hidden appearance controls. Those expectations were
updated for the requested layout; the final full harness passed.

## Directory APIs and Resource Server pages — 2026-10-20

Added shared context-bound cursor mechanics and additive OAuth Client/Resource
Server directory and direct-detail APIs. Direct detail reads no longer depend on
the first 100 list entries. Existing API lists remain compatible. A forward-only
migration adds Realm/name/ID indexes for demonstrated keyset queries.

Resource Server collections now render shadcn tables with server search, status,
sort and pagination state in the URL. Dedicated new/edit routes share the same
resource form, with permission checks, cancellation and unsaved-navigation guards.
Resource metadata is informational; Scope actions still await their planned slice.
The route inventory now includes 35 pages and handles multiline/non-nested routes.

Checks actually run:

- `cargo fmt --all --check`, API all-target Clippy with warnings denied, and
  `cargo test --locked --workspace`: passed using isolated SQLx databases.
- HTTP regression traverses 103 resources, reads beyond the old list limit,
  verifies equal-name pagination, filters/sort, invalid/cross-collection cursors,
  foreign Tenant rejection and standalone access.
- `vp run contracts:generate`, `vp run contracts:check` and
  `uv run scripts/test-api-contracts.py`: passed (119 managed/79 standalone operations).
- `vp check --fix`, `vp run typecheck`, `vp test run` (37 tests), and `vp build`: passed.
- Final fixture browser run: managed 14 passed/2 inapplicable skipped; standalone
  11 passed/5 inapplicable skipped; unavailable checks passed in both modes.
  All 35 applicable route inventory entries were covered, including direct SSR
  reloads of Resource Server create/edit pages.
- Inventory generation/check, `git diff --check`, and Ruff format/check passed.
  Ruff excludes EXE001 to retain the existing non-executable Python script convention.

Intermediate browser failures exposed navigation-readiness assumptions before
viewport changes; destination assertions now precede the theme matrix. Sidebar
toggling also reads the current media query at click time.

Task 1.2 is complete. Directory infrastructure and Resource Server work remain
partial toward tasks 2.x/4.1; other first-class entities have not yet migrated.

## OAuth Client pages, conflict recovery and refresh defects — 2026-10-20

OAuth Clients now use the same server-paginated table and separate new/edit
routes. Creation and editing share one ClientForm; obsolete inline settings and
unused legacy BFF collection reads were removed. Callback creation uses the
shared shadcn action-dialog composition. Editors display immutable identifiers,
block stale loader reloads before mounting a draft, preserve revision snapshots,
and offer explicit discard/reload recovery after conflicts.

The recorded full-refresh reset is covered before hydration: the inline
bootstrap applies validated width/palette presentation, mode/palette controls
render stable CSS-selected labels/icons, and SelectValue renders explicit SSR
labels. Authorized Realm context is restored through a bounded, user-bound
HttpOnly preference cookie; IDs are checked by the API and grant no authority.
Zustand remains per-router and seeds its live context from authorized SSR data.

Checks actually run:

- `vp check`, `vp run typecheck`, `vp test run`: passed; 10 files, 38 tests,
  including retained Resource Server revision when newer props arrive.
- `vp build`: passed.
- `vp run contracts:check`: passed; 39 maintained UI routes and unchanged
  119 managed/79 standalone API operations.
- Final production fixture browser run: managed 14 passed/2 inapplicable skipped;
  standalone 11 passed/5 inapplicable skipped; unavailable checks passed in both.
- Browser regressions cover direct SSR new/edit loads, repeated edits, concurrent
  Client revision conflicts, preserved inputs and explicit reload cancellation,
  callback-dialog focus restoration, dirty context cancellation, initial table
  HTML, and one-time credentials. Every applicable inventory route was visited.
- A JavaScript-disabled context verifies Tenant/Realm labels in server HTML.
  With hydration scripts blocked, saved 400px width, Indigo presentation and
  dark-mode controls remain correct. Background query isolation is exercised
  by a stale refresh on focus, since SSR now supplies initial Realm choices.
- Changed documentation relative links, strict OpenSpec validation, inventory
  check and `git diff --check`: passed.

Tasks 2.3 and 4.1 are complete (4/15 overall). Remaining directory APIs,
management resources, Scopes, application Permissions and Realm identity/role
pages remain pending. No Rust behavior changed after the previously verified
API slice; the browser harness rebuilt and migrated only disposable fixtures.


## Scope and application Permission pages — 2026-10-20

Task 4.2 is complete (5/15 overall). Both deployment modes share dedicated Scope
list/new/detail/edit pages and Permission list/new/detail pages. Permission codes
are URL encoded. Resource details show a bounded linked Scope preview; Realm
Roles link to the separate Permission directory. Existing API-supported operations
are preserved without inventing Permission editing/deletion.

Additive API projections include Resource metadata without an unbounded Scope
array, parent-bound Scope pages/details and Realm-bound Permission pages/details.
Existing composite Scope indexes and Permission keys cover these queries; no
schema migration is needed. Legacy operations remain available.

Validation performed for this slice:

- `cargo fmt --all --check`, workspace Clippy with warnings denied, and workspace
  tests passed: 229 API tests, 33 integration tests and 6 example tests.
- The new HTTP regression covers 25+5 pagination, filters/sorting, encoded codes,
  cross-resource cursors and reads, foreign Tenant isolation, standalone access
  and the Scope-in-use deletion conflict.
- `vp check`, `vp run typecheck`, `vp test run` (40 tests), and `vp build` passed.
- Contract generation and drift/coverage passed: 124 managed / 84 standalone
  operations; three Python contract guard tests passed.
- Final production fixture browser run passed: managed 14 / 2 inapplicable
  skipped; standalone 11 / 5 inapplicable skipped; one unavailable-service test
  passed per mode. Every applicable route in the 53-page inventory was visited.
  Scope directory filters survive SSR reloads; create/detail/edit and encoded
  Permission details reload safely; a granted Scope reports its deletion conflict.
- Initial canary build check found no server-only canary in 97 published files/maps.
- Earlier browser attempts exposed a Group test racing refresh; the Group revision
  is now visible and subsequent edits wait for the rendered revision. A later
  attempt passed managed tests but lacked a Scope directory SSR visit; the final
  run includes that visit and passes complete parity.
- Updated documentation links, strict OpenSpec validation and `git diff --check`
  passed. Management and Realm identity/role resource slices remain pending.


## Tenant/Realm directories and Realm creation — 2026-10-20

Task 3.1 is complete (6/15 overall). Tenants and Realms now use server-paginated
tables. Tenant details show a bounded Realm preview with full-directory and
creation links. Realm creation uses a dedicated SSR route and the existing
resource-specific form with dirty-navigation protection. Success refreshes
Realm choices and opens the newly selected Realm. The Realms sidebar destination
stays active on creation; breadcrumbs link to the directory.

Two additive managed API operations preserve the existing capped selector APIs.
Tenant pages include only the caller's active memberships and active Tenants;
Realm pages retain Tenant-wide Realm read authorization. Existing membership and
ownership indexes bound the joins; pagination uses shared stable keyset ordering.
No schema migration or new deployment configuration is required.

Validation performed for this slice:

- New HTTP tests pass for 100+5 Tenant pagination beyond the old list cap,
  revoked memberships/disabled Tenants, foreign-user cursor rejection, 25+5 Realm
  pagination, search/sort/status and cross-Tenant reads/cursors.
- All 47 affected `tenant_` Rust tests pass. Workspace Clippy with warnings
  denied and Rust format checks pass. The full workspace suite passed immediately
  before this slice; it was not rerun for this slice.
- `vp check`, `vp run typecheck`, production build and 41 frontend tests pass.
- Contract generation/drift/coverage passes: 126 managed / 84 standalone operations.
- Final production browser run: managed 14 passed / 2 inapplicable skipped;
  standalone 11 passed / 5 inapplicable skipped; unavailable checks pass per mode.
  Every applicable route in the 55-page inventory was visited. Browser checks
  include Realm creation-page SSR reload, breadcrumb/current navigation, immediate
  active Realm selection and directory filter persistence across reload.
- The canary build check found no server-only canary in 100 published files/maps.
- Updated documentation links, strict OpenSpec validation and `git diff --check`
  pass. Management User/Group/Role/Resource Set and Realm identity/role pages remain
  pending; the overall change is not complete.


## Final resource migration and integration — 2026-10-20

All 15 tasks are complete. The remaining work delivers paginated management
User/Group/Role/Resource Set and Realm User/Group/Role directories; direct member
and Role reads; dedicated invitation, creation and editor routes; informational
details; focused membership/grant/identifier/callback/credential dialogs; immutable
built-in management Roles/Resource Sets; draft guards and revision-conflict reload
recovery. Successful saves show transient non-secret confirmations.

Two forward-only migrations add indexes for the actual scoped directory orderings.
Legacy selector/list APIs remain compatible. Realm features share the same services
and React components under managed and standalone prefixes. Native verification,
recovery and hosted-auth documents remain non-hydrated.

Final verification:

- `vp check`, `vp run typecheck`, and `vp test run`: passed (41 tests, 10 files).
- Production build: passed. Final browser suites: managed 14 passed / 2 inapplicable
  skipped; standalone 11 passed / 5 inapplicable skipped. One unavailable-service
  test passed per mode. All applicable routes in the 79-page inventory were visited.
- Browser coverage includes direct new/detail/edit SSR reloads, scoped grants and
  inherited access, activation/recovery, Context switches with delayed old responses,
  read-only identities, all palettes/modes, responsive layout, focus, contrast,
  one-time credentials and private canary guards. The Sidebar toggle waits until
  hydration before accepting input, avoiding lost early clicks.
- `vp run contracts:check`: passed (136 managed / 88 standalone operations).
  `uv run scripts/test-api-contracts.py`: three tests passed.
- `cargo fmt --all --check`, workspace Clippy with warnings denied and
  `cargo test --locked --workspace`: passed (234 API tests, 33 integration tests,
  6 example tests). New HTTP regressions cover stable pagination, filters/sort,
  foreign context/cursor rejection, direct reads beyond legacy list caps, safe
  membership-only revocation and both runtime modes. Existing tests retain
  last-owner, immutable built-in, revision and in-use guards.
- Intermediate browser runs found superseded collection wrappers, a missing Group
  status display and an early hydration interaction. Explicit Outlet layouts,
  informational status/revision and the hydration guard resolved them. Final
  browser verification is the successful run after those fixes.
- Documentation, independent route inventories and accepted specs are updated.
  No external deployment, container rebuild or notification backend is claimed.

The final-source build-secret guard passed: the synthetic server-only canary is
absent from all 130 published browser files/maps. The final standalone guard was
invoked through the maintained helper after browser completion, so it did not
rebuild output while a browser server was running.

All three delta specs were merged into accepted specs and compared requirement by
requirement, preserving unrelated requirements and scenarios. All 33 accepted
specs pass strict validation. Independent inventories and changed documentation
links pass; `git diff --check` is clean.
