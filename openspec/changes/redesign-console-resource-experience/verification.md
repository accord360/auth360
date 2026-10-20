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
