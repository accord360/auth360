## Why

`apps/auth360-ui` styles most screens with hand-written CSS classes (a 448-line `assets/main.css` plus ad hoc names like `"panel"`, `"field-help"`, `"onboarding-checklist"`, `"form-grid"` scattered across `src/features/**/*.rs`) instead of the Tailwind utility layer Dioxus 0.7 supports natively, and feature code frequently writes raw `button`/`select`/`input` markup inline instead of the `dioxus-primitives`-backed wrapper components already in `src/components/*`. A repo-wide audit of every screen under `src/features/**/*.rs` confirms this is not isolated to one screen:

| File | raw `button {}` | raw `select {}` | raw `input {}` |
| --- | --- | --- | --- |
| `features/identity_console.rs` | 8 | 6 | 3 |
| `features/management/groups.rs` | 7 | 0 | 3 |
| `features/management/resource_sets.rs` | 10 | 7 | 9 |
| `features/management/users.rs` | 5 | 1 | 2 |
| `features/realm/groups.rs` | 3 | 0 | 1 |
| `features/realm/roles.rs` | 9 | 0 | 9 |
| `features/realm/users.rs` | 3 | 0 | 1 |
| `features/realm/client_access.rs` | 4 | 0 | 1 |
| `features/realm/resources.rs` | 10 | 0 | 11 |
| `features/realm/overview.rs` | 12 | 7 | 20 |

Separately, `src/components/*`'s wrapper components (`button`, `select`, `input`, `badge`, `pagination`, `skeleton`, `dialog`, `alert_dialog`, `tabs`, `toast`, `tooltip`, `label`) turn out to match the exact file layout the official `dx components add <name>` CLI (backed by the maintained [DioxusLabs/components](https://github.com/DioxusLabs/components) "Dioxus Components" registry) generates — strongly indicating they originated there and have since drifted from the canonical versions through hand-editing (see design.md Decision 6). This change also resyncs those components against the registry before the reuse migration below builds on top of them.

`dioxus-icons` is already a dependency and already used consistently everywhere the codebase renders an icon (`components/badge/component.rs`, `components/input/component.rs`, `components/select/component.rs`, `components/pagination/component.rs`, `components/compositions/mod.rs`, `auth/server.rs`) — a repo-wide search turns up no hand-drawn inline `svg { ... }` markup today, so icon reuse is a regression to guard against going forward, not a backlog to migrate. Meanwhile the app's own theme tokens in `main.css` respond only to OS `prefers-color-scheme` via CSS `light-dark()`, while the vendored `dx-components-theme.css` already supports an explicit `[data-theme]` toggle that the app never wires up or exposes to the user. The result is growing CSS duplication, inconsistent component reuse, and no way for a user to pick light or dark mode independent of their OS. This change adopts Tailwind, migrates every screen in `apps/auth360-ui` onto the existing component library (and guards the icon library's already-consistent usage against regressing), and finishes the light/dark theme toggle, so the entire UI — not just a subset — is consistent before the surface area grows further.

## What Changes

- Resync every registry-sourced component under `apps/auth360-ui/src/components/*` (`alert_dialog`, `badge`, `button`, `dialog`, `input`, `label`, `pagination`, `select`, `skeleton`, `tabs`, `toast`, `tooltip`) against the official `dx components add <name>` registry output, reconciling any local customization with real call-site dependents on top of the upstream version rather than keeping a drifted fork; `compositions` and `authority` are this app's own bespoke code and stay untouched by this step.
- Add Tailwind CSS to `apps/auth360-ui` per the Dioxus 0.7 Tailwind guide (build tooling, `tailwind.config`, content globs, `dx serve`/`dx build` integration for both the `server` and `web` feature builds).
- Migrate utility-level styling (layout, spacing, typography, simple state variants) in every file under `src/features/**/*.rs`, `src/components/compositions/*`, and the app shell from hand-written classes in `assets/main.css` to Tailwind utility classes applied directly in `rsx!` markup. Retain `assets/main.css` only for the semantic CSS custom-property theme tokens (`--bg`, `--surface`, `--text`, `--accent`, etc.) and any genuinely bespoke rule Tailwind utilities cannot express; retain each component's scoped `style.css` (`css_module`) for its own internal, non-utility styling.
- Audit every file under `src/features/**/*.rs` and `src/components/compositions/*` for hand-rolled markup that duplicates an existing `src/components/*` wrapper (`Button`, `Select`, `Input`, etc.) or an unwrapped `dioxus-primitives` primitive, and replace it with the existing component — across the full UI, not a representative sample. Add a new thin wrapper under `src/components/*` only where `dioxus-primitives` offers a primitive this codebase has no wrapper for yet.
- Add a regression-guard test asserting no hand-drawn inline SVG (`svg { ... }` in `rsx!`) is introduced outside an explicit allow-list, since icon usage is already fully consolidated on `dioxus-icons` today; the allow-list covers only genuinely custom brand assets with no icon-set equivalent (e.g., `ProductMark`'s `lock.png`, which is already a raster asset via `asset!()`, not inline SVG).
- Wire the app's own theme tokens in `assets/main.css` to the same `[data-theme="light"|"dark"]` attribute-based override pattern `assets/dx-components-theme.css` already uses for the vendored component theme, so both systems agree.
- Add a user-facing light/dark theme toggle control that sets `[data-theme]` on the document, persists the choice (e.g., `localStorage`) across sessions, and falls back to OS `prefers-color-scheme` when the user has not chosen.

Non-goals: no change to any OAuth/Realm/management/API behavior, no new routes or server functions beyond what the theme toggle's client-side persistence needs, no redesign of the visual theme's actual color/spacing values, and no change to `apps/auth360-api` or `packages/shared`.

## Capabilities

### New Capabilities
(none)

### Modified Capabilities
- `application-visual-consistency`: extends "Apply a shared visual theme consistently" to require the theme to support an explicit, user-controlled, persisted light/dark mode in addition to OS preference; adds a requirement that shared layout/spacing/typography styling is expressed through Tailwind utility classes rather than duplicated hand-written CSS, and that screens reuse the project's existing component/icon libraries instead of hand-rolling equivalents.

## Impact

- **Affected code**: `apps/auth360-ui` only — `assets/main.css`, `assets/dx-components-theme.css`, every file under `src/features/**/*.rs` (`identity_console.rs`, `management/{groups,resource_sets,users}.rs`, `realm/{overview,groups,roles,users,client_access,resources}.rs`), `src/components/**/*.rs` and `*.css`, `src/auth/server.rs`, `Dioxus.toml`, `Cargo.toml` (new Tailwind build dependency/config), plus any SSR/hydration test fixtures whose rendered HTML asserts on old class names.
- **Dependencies**: adds a Tailwind CLI/build step to the `dx serve`/`dx build` pipeline for both `server` and `web` feature builds; no new Rust crate dependencies beyond what `dioxus-icons`/`dioxus-primitives` already provide. The `src/components/*` resync uses the `dx components add` subcommand of the Dioxus CLI already required by this project (`CLAUDE.md`); it does not add a new tool.
- **Systems**: no `apps/auth360-api` or `packages/shared` changes; no database, migration, or public HTTP contract changes. Purely a presentation-layer, UI-crate refactor plus one small additive client-side preference (theme choice).
- **Risk**: large surface area — every `features/**/*.rs` file is in scope, not a subset — so delivery is sequenced screen-by-screen within this change (tooling and shell first, then each screen in its own reviewable commit) rather than as one unreviewable sweep; SSR snapshot tests that assert on specific class names are updated alongside each migrated screen, and the repo-wide reuse/class-name guard tests only tighten to cover a screen once that screen's migration commit lands.
