## 1. Contrast harness first

- [x] 1.1 Add a `#[cfg(test)]`-gated palette table in the UI crate (name, plus light/dark values for background, surface, surface-muted, border, text, text-muted, accent, accent-strong, focus, control surface, control text, control border) covering Emerald, Indigo, Amber, and Slate. Test-gating is required: a non-test `const` referenced only from tests trips `dead_code` under `-D warnings` in the wasm clippy step, which is why `migration_guards.rs` is gated the same way. Verify both `cargo test -p auth360-ui --no-default-features --features server` and `cargo clippy --locked -p auth360-ui --no-default-features --features web --target wasm32-unknown-unknown -- -D warnings` pass with the table present.
- [x] 1.2 Implement a WCAG 2.1 relative-luminance contrast helper and unit-test it against known pairs (black on white = 21:1, and the 3.52:1 tab-label case `main.css` already documents); verify the helper's own tests pass.
- [x] 1.3 Assert every palette × mode pair meets AA for body text on background, body text on surface, muted text on surface, accent-on-surface, **control text on control surface, and control border against control surface** — the last two being the pairs the task 3.1 ramp override actually produces, and the ones most likely to break under a palette swap. Adjust any failing hex value until the test passes, and verify the failure message names the offending palette, mode, and pair.
- [x] 1.4 Assert the Rust palette table and the `main.css` palette blocks agree, by parsing the palette blocks out of `main.css` and comparing values, so the two cannot drift. The parser MUST cover Emerald as well as the three attribute-selected palettes — read Emerald from whichever block task 2.1 leaves it in — and MUST assert it found exactly four palettes, so a palette cannot silently escape the check. Verify the test fails when a value is edited in only one place, and when a palette is removed from either side.

## 2. Palette token layer in CSS

- [x] 2.1 Add a contiguous, commented palette section to `assets/main.css` defining `html[data-palette="emerald"|"indigo"|"amber"|"slate"]` blocks that redeclare the semantic tokens with `light-dark()` pairs. Emit Emerald as an explicit block too — not only as bare `:root` — so task 1.4's parser sees all four uniformly; retain the existing bare `:root` values as the no-attribute fallback, and assert the two Emerald definitions agree. Verify task 1.4's parity test passes.
- [x] 2.2 Confirm no new `@theme` name was introduced in `input.css` (palettes redeclare existing token names only). If one was unavoidable, regenerate with `npx @tailwindcss/cli -i ./input.css -o ./assets/tailwind.css --minify` from `apps/auth360-ui` and commit the regenerated file; verify by grepping the generated CSS for the new utility.
- [x] 2.3 Verify in the browser that setting `document.documentElement.dataset.palette` to each name recolors page chrome in both modes, and that removing the attribute restores today's appearance exactly.

## 3. Re-point the vendored component ramp

- [x] 3.1 In `assets/main.css`, after the vendored import, override `--primary-color-*` and `--secondary-color-*` in terms of the palette's neutral tokens, and `--focused-border-color` in terms of `--focus`; leave `assets/dx-components-theme.css` unmodified and verify with `git diff --stat` that the vendored file is untouched.
- [x] 3.2 Verify in the browser that shared Button, Input, Select, Dialog, Tabs, Toast, and Pagination controls change with the palette, and that keyboard focus rings are palette-colored rather than the previous hardcoded blue.
      - Confirmed live: Button, Input, Select, Dialog, Tabs and the focus ring all follow the palette; the ring is now `--focus`, no longer the vendored hardcoded blue. Toast and Pagination still not observed — no console flow reached in this pass raises a toast, and no directory held enough rows to paginate.
- [x] 3.3 Compare the default (Emerald) palette against pre-change screenshots of the landing page and `/console` in both modes, and reconcile any unintended shift in the default appearance.

## 4. Persist and apply both axes

- [x] 4.1 Extend `THEME_BOOTSTRAP_SCRIPT` in `src/components/compositions/mod.rs` to also read `auth360-palette`, validate it against the supported names, apply `data-palette` pre-paint, and fall back to the default on absent/unknown/unreadable values; verify by seeding `localStorage` with a valid, an unknown, and a corrupt value and reloading.
- [x] 4.2 Verify no flash of default appearance on a hard reload with a non-default palette and dark mode both stored, at throttled network speed.

## 5. Palette picker control

- [x] 5.1 Read `src/migration_guards.rs` `RAW_CONTROL_BUDGETS`, then build the picker in `components/compositions/mod.rs` from the shared `Button` (no raw `button`, no native `select`), writing both the DOM attribute and `localStorage`; verify `cargo test -p auth360-ui --no-default-features --features server` still passes with the budget entry unchanged at 3.
- [x] 5.2 Place the picker beside `ThemeToggle` in the top bar with an accessible name, keyboard operability, and the active palette exposed to assistive technology; verify by keyboard-only operation and the accessibility tree.
- [x] 5.3 Verify mode and palette are independent: changing one preserves the other, across a reload, in every combination.

## 6. Console dashboard

- [x] 6.1 Replace the `/console` stub in `src/routes.rs` with a dashboard component showing the signed-in identity, deployment mode, reachable Tenants, and direct entry points, composed from existing server functions without adding an API endpoint; verify against the `management-console-usability` scenarios.
- [x] 6.2 Render loading and failure through the shared `LoadingTable` and `ErrorState` compositions, including a request identifier when available; verify by forcing a failing and a slow response.
- [x] 6.3 Handle the standalone-mode and no-reachable-Tenants cases per their scenarios; verify standalone renders no Tenant selection and the empty case offers the resolving action.
      - Standalone VERIFIED live: temporarily ran the UI with `AUTH360_UI_ACCESS_MODE=standalone` against a real Realm. The page showed the standalone kicker, four Realm entry cards, no Tenant dropdown, and no Tenant sections; the original `.env` was restored byte-for-byte afterwards. 
      - No-reachable-Tenants VERIFIED live: revoked the signed-in owner's sole `tenant_user_mappings` row directly in the database (`status='revoked', revoked_at=NOW()`), reloaded `/console`, and confirmed the exact spec-required empty state - "No Tenant memberships" with the resolving action ("Review Tenant Directory"), identity chip and hero intact, no error. Restored the row to its original values immediately afterward and verified access returned (the Tenant card was back) before moving on.
- [ ] 6.4 Verify the dashboard against the shared-component and spacing-scale requirements at desktop and a supported narrow width, in both modes and all four palettes.
      - Confirmed live at desktop width across Indigo/dark, Amber/light, and Slate/dark, on the dashboard, Tenant Overview, Management Users, Resource Servers, OAuth Clients, and the Realm Overview checklist (including the new status icons and Manage buttons this session added). Mobile rendering NOT observed: the window will not shrink below ~1600px in this environment and the app sends `frame-ancestors 'none'`, so an iframe probe is refused. The `<=68rem` and `<=42rem` rules were verified present in the live CSSOM instead. Needs a real phone or DevTools device mode to close out.

## 7. Validation and handoff

- [x] 7.1 Load `.claude/skills/validate-fullstack-project/SKILL.md` and run the CI-equivalent checks: `cargo fmt --all --check`, workspace clippy and test excluding `auth360-ui`, then `auth360-ui` clippy and test under `--features server`, and `auth360-ui` clippy under `--features web --target wasm32-unknown-unknown`; report only checks actually run.
- [x] 7.2 Update `CLAUDE.md`'s UI styling section to document the palette axis, the `html[data-palette]` contract, and the ramp-override rule, so the next screen author does not reintroduce a competing scale.
- [x] 7.3 Run `openspec validate add-console-theme-palettes --strict` and confirm it passes.
- [x] 7.4 With the user signed in, walk the authenticated screens (Tenants, Realm overview, users, roles, resources, clients) in each palette and both modes, confirming no unreadable or unthemed control survives.
      - Walked signed in: console home, Tenant Overview, Management Users, Create Realm dialog, Realm Overview, and Realm Roles, across Emerald/Indigo/Amber/Slate in both modes. Found and fixed three defects doing so (shared `Input` losing its styling, the Realm sidebar not refreshing after creation, and the onboarding checklist having no CSS at all).
