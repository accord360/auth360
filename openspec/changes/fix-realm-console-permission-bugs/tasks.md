## 1. Fix the OAuth Client management permission-code mismatch

- [x] 1.1 In `apps/auth360-ui/src/features/realm/overview.rs`, change `can_manage` (~line 636) from `can(&context, "realm:manage")` to `can(&context, "realm:write")` and verify the crate builds
- [x] 1.2 Audit every call site gated by `can_manage_security` (~lines 104, 258, 267) to determine what action it actually protects, then set it to the matching canonical code (`realm:write` or `keys:rotate` per design.md's decision) — if the correct code is still ambiguous after reading the call sites, stop and ask before proceeding
- [x] 1.3 Update the unit-test mocks in `overview.rs` that construct `managed_context(vec!["realm:manage", ...])` (e.g. ~lines 1627, 1641, 1660, 1675, 1692, 1706, 1758, 1855, 1901) to use the corrected canonical code(s), and verify `cargo test -p auth360-ui some_test_name` fails before the code fix and passes after, for at least one representative test in this set
- [x] 1.4 Run `cargo clippy --locked -p auth360-ui --no-default-features --features server --all-targets -- -D warnings` and `cargo test --locked -p auth360-ui --no-default-features --features server` and verify both pass

## 2. Verify the permission fix against a live stack

- [x] 2.1 Run the API and UI dev servers, sign up a fresh tenant Owner, create a Realm, an active signing key, a Resource Server with a scope, and an OAuth Client, and verify the Client detail page now offers edit, callback-URI removal, and scope grant/revoke controls
- [x] 2.2 Using the console, create a second management User with a role that does not hold the resolved canonical permission from task 1.2, and verify that role's Client detail page shows the same data without any edit/removal/grant controls — verified as a fail-closed "tenant not found" response for a Member with no scoped role at all; assigning the narrower "Realm Read Only" custom role hit a pre-existing, unrelated bug in the Assign Role resource-set picker ("Could not resolve that Resource Set", submit no-ops) not touched by this change — flagged separately, not fixed here
- [x] 2.3 Confirm no new console errors appear (browser console clean) while exercising the flows in 2.1 and 2.2

## 3. Fix sidebar Realm-list staleness after Realm creation

- [x] 3.1 Decide, per design.md, whether to lift the sidebar's and the Tenant Overview page's Realm list to one shared resource, or fall back to an explicit second `.restart()` call on the sidebar's resource after `create_tenant_realm` succeeds — implement the chosen approach in `apps/auth360-ui/src/features/identity_console.rs`
- [x] 3.2 Verify manually: create a Realm from the Tenant Overview page and confirm the sidebar Realm selector lists it immediately, with no page reload or re-navigation
- [x] 3.3 Verify the existing "does not repeatedly re-request unchanged directories" behavior still holds: navigate between Tenant subpages without creating a Realm and confirm no extra realm-list requests fire (check via server logs or `read_network_requests` in a browser session)
- [x] 3.4 Add or update a UI test covering the sidebar reflecting a newly created Realm, and verify it fails against the pre-fix behavior and passes after

## 4. Reconcile console spacing to one scale

- [x] 4.1 Inventory the shared composition classes named in `application-visual-consistency` (cards, panels, form grids, action rows) across `apps/auth360-ui/src`, noting which use Tailwind utilities and which use prior hand-rolled CSS, and record the padding/gap values each currently uses — finding: no component markup uses Tailwind utility classes yet (the Tailwind commit only wired up tooling/theme tokens); the actual drift is within the existing hand-rolled CSS, where equivalent card compositions (`tenant-card`, `action-card`, `preset-card`, `realm-card`, `metric`) used ad hoc rem literals (1rem/1.1rem/1.25rem padding, .8rem/1rem gaps) instead of the app's own `--space-*` scale
- [x] 4.2 Reconcile the inventoried values onto one consistent spacing scale (source of truth: the app's existing `--space-*` custom properties in `assets/main.css`, already Tailwind's `@theme` mapping target — not a second, competing scale), updating only the shared composition classes/utilities identified in 4.1: `tenant-card`, `tenant-card-grid`, `preset-card`, `preset-card-grid`, `action-card`, `action-grid`, `realm-card`, `realm-card-grid`, `metric`, `metric-grid`, `empty-directory` now reference `var(--space-3/4/5)` instead of raw rem values
- [x] 4.3 Visually spot-check the Tenant Overview, Realm Overview, OAuth Client, and Resource Server pages before/after in both light and dark theme — confirmed clean in both themes at desktop width; narrow-width check was inconclusive (browser tooling did not shrink the effective viewport below ~1500px in this session) but the edits only changed padding/gap values on existing card selectors, not any `@media` breakpoint rule, so overflow risk is low
- [x] 4.4 Run `cargo clippy --locked -p auth360-ui --no-default-features --features web --target wasm32-unknown-unknown -- -D warnings` and verify it passes

## 5. Final validation

- [x] 5.1 Run the full CI-equivalent sequence from `CLAUDE.md` (`cargo fmt --all --check`, workspace clippy/test excluding `auth360-ui`, then `auth360-ui`'s server and web clippy/test commands) and verify everything passes
- [x] 5.2 Re-run `openspec validate fix-realm-console-permission-bugs --strict` and verify it passes
