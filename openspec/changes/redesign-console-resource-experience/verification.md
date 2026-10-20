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
