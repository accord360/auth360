## Context

See [proposal.md](proposal.md). The current ConsoleShell and console home use different capped containers. Realm Clients have a breadcrumb and detail route, but still create inline. Roles and Resource Sets mix directory and editing behavior. Resource details embed Scope editing. Existing accepted specs place Tenant selection in the sidebar, whereas current code puts it in the header; this change restores one sidebar control.

## Goals / Non-Goals

**Goals:** one full-width shell and one predictable resource lifecycle pattern, delivered before feature expansion.

**Non-Goals:** implementing domain operations that do not exist, fabricated dashboard metrics, or retrieving stored credentials for display.

## Decisions

1. **Shell and location.** Put safe breadcrumb metadata into route loaders and pass it to the shared shell. Use shadcn breadcrumbs in the top-left main content region, names from authorized projections, shadcn inset Sidebar context controls and its responsive mobile sheet. Keep appearance and account controls in SidebarFooter, scroll navigation with ScrollArea, and allow keyboard/pointer resizing from 256 to 400 pixels with a persisted preference. Smooth scrolling respects reduced-motion preferences. Keep global console UI state in a per-router Zustand store, never an SSR module singleton. Persist only validated preferences and scope Realm selections by user and Tenant; confirm restored choices against authorized projections. Sidebar links use router navigation to avoid state reset on management pages.
   Apply width/palette presentation before paint and render explicit SelectValue labels
   in SSR. Restore Realm context using a bounded, user-bound HttpOnly preference cookie;
   validate its IDs through the API on every read and seed the request-scoped UI state
   from authorized loader data before restoring browser preferences. Remove only the outer max-width caps; use responsive grids and readable form columns. This avoids fragile pathname parsing and duplicated page-specific headers.
2. **Routes and forms.** Use collection index, `/new`, `/$id` and `/$id/edit` under existing managed/standalone prefixes. Static new/edit routes must not be interpreted as resource IDs. Editor loaders use blocking stale reloads so cached revisions never initialize a new draft; an existing draft retains its original revision until explicit reload. Shared Realm feature components receive resolved context from thin route bindings. A form receives explicit mode, initial values, allowed operations, expected revision and submit/cancel handlers; reuse fields and schemas without forcing unrelated resource forms into a generic schema renderer.
3. **Coverage.** Convert management Users (invite/detail, no invented global edit), Groups, Roles and Resource Sets; Realm creation/directory; Realm Users, Groups, Roles, Permissions, OAuth Clients, Resource Servers and Scopes. Tenant directory/detail is navigable; self-service Tenant creation retains signup semantics. Read-only/built-in resources have detail pages but no fabricated edit route. Use stable URL encoding for permission codes. Where Scope/Role/Resource Set details lack an API route, add a safe detail projection in the owning handler.
4. **Directories.** Use shared shadcn table, empty/loading/error, filter bar and pagination components. Persist query/filter/sort/cursor in validated URL search parameters. Add additive paginated directory operations under each collection's `/directory` path, returning `{ items, next_cursor }`; retain existing list operations for selectors and clients. Use server-side filtering and stable `(name, id)` ordering, an allowlisted sort set and context-bound opaque cursors; page size defaults to 25 and is capped at 100. Resolve all permissions in the API, including counts or omitted columns. This avoids loading unbounded directories into the browser.
5. **Detail behavior.** Move editable entity settings into the dedicated editor. Display related entities as linked tables and perform join/leave/grant/revoke/redirect/credential actions in focused dialogs. Preserve existing last-owner, revision, in-use and inherited-access explanations. Cancel returns to detail or collection; use the router's navigation blocker plus unload handling for unsaved edits.
6. **Boundaries.** API-owned DTO annotations generate both contract modes; typed Start functions validate inputs again. Use TanStack Form, Zod and Field compositions. Loader output contains only safe metadata; secret-bearing documents remain native and non-hydrated. Browser one-time credentials remain explicit transient responses. Context switches clear prior Query/router content before navigation.

## Risks / Trade-offs

- [Many routes change together] → migrate shell, management features and Realm features as independent slices; keep old detail URLs and use redirects for obsolete collection fragments.
- [Directory and detail projections disagree] → share API permission/context resolution and test read-only, disabled and foreign resources through HTTP.
- [Full-width forms become hard to scan] → constrain field columns, not the overall dashboard.
- [New directory endpoints increase contract surface] → keep existing selectors stable and verify mode inventories and drift.

## Migration Plan

1. Add shell/page/table/form compositions and additive APIs with contract generation.
2. Move management collections and then shared Realm features to dedicated routes; remove inline forms only once replacement journeys work.
3. Update browser journey route inventories, README/admin-console guide and affected screenshots or visual assertions.
4. No data transformation is required. UI rollback retains additive APIs; forward-fix any shared database migration. Validate actual browsers at 375/768/1440/1920 widths, both modes and all themes.
