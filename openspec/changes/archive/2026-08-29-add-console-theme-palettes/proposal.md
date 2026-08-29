## Why

The console's visual theme offers exactly one accent identity (emerald) and lets a user choose only light or dark within it. Operators running several Auth360 deployments — or several Tenants inside one — have no visual cue distinguishing them, and the single accent is a fixed product decision rather than a preference.

Two structural gaps block simply "adding colors":

- The shared `Button`, `Input`, `Select`, `Dialog`, `Tabs`, `Toast`, and `Pagination` controls take their colors from the vendored `assets/dx-components-theme.css` grayscale ramp (`--primary-color-*`, `--secondary-color-*`), not from the app's semantic tokens. Only 6 declarations across all twelve component stylesheets reference `--text`, `--text-muted`, `--surface-raised`, or `--border-strong`. A new accent token would therefore recolor page chrome while every button and input stayed gray. The same split leaves the component focus ring blue (`--focused-border-color: #2b7fff`) while the app's `--focus` token is green.
- `/console` — the first authenticated screen after login and the console's nominal home — is a stub: a heading, one sentence, and a single "View Tenants" link. It neither orients an administrator nor demonstrates the theme it anchors.

## What Changes

- Add a **palette** axis to the theme, orthogonal to the existing light/dark mode axis: **Emerald** (current colors, default), **Indigo**, **Amber**, and **Slate**. Every palette is defined for both light and dark, so the two axes compose into 8 verified appearances.
- Select the palette with an explicit `html[data-palette]` attribute, persisted to `localStorage` under `auth360-palette`, applied pre-paint by the existing bootstrap script, and falling back to Emerald when unset, unknown, or unreadable. Mode selection and its OS fallback are unchanged.
- Re-point the vendored component ramp onto the semantic palette tokens so a palette reaches every shared control, and drive the component focus ring from the app's `--focus` token instead of a hardcoded blue.
- Add a palette control to the console top bar beside the existing mode toggle, built from shared components.
- Require every palette × mode pair to meet WCAG AA contrast for body text, muted text, and accent-on-surface.
- Replace the `/console` stub with a dashboard that orients an administrator: their identity and authority, the Tenants they can reach, and the console's actual entry points.

Non-goals: no change to the mode toggle's behavior or persistence key; no per-Tenant or server-persisted palette (device-local only); no restyling of Realm or management screens beyond what re-pointing the ramp produces; no new API endpoints, database columns, or configuration.

## Capabilities

### New Capabilities

_None._ Both areas are governed by existing specs.

### Modified Capabilities

- `application-visual-consistency`: the "Apply a shared visual theme consistently" requirement currently mandates a light/dark mode axis only. It gains a palette axis orthogonal to mode, its persistence and fallback rules, a requirement that the shared component library be themed by the same semantic tokens rather than an independent ramp, and a per-palette contrast floor.
- `management-console-usability`: gains a requirement that the console home page orient an administrator with their authority and reachable Tenants, rather than presenting a single navigation link.

## Impact

- `apps/auth360-ui/assets/main.css` — per-palette token blocks on `html[data-palette]`; overrides re-pointing the vendored ramp and `--focused-border-color`.
- `apps/auth360-ui/assets/dx-components-theme.css` — vendored; overridden from `main.css` rather than edited, so the file stays replaceable on upgrade.
- `apps/auth360-ui/src/components/compositions/mod.rs` — `ThemeBootstrapScript` also applies the stored palette pre-paint; new palette picker alongside `ThemeToggle`.
- `apps/auth360-ui/src/routes.rs` and `src/features/` — the `/console` dashboard.
- `apps/auth360-ui/input.css` and the committed `assets/tailwind.css` — regenerated via the Node Tailwind CLI if any `@theme` name is added; the generated file is committed so Rust builds never require Node.
- `apps/auth360-ui/src/migration_guards.rs` — the palette picker must use shared components or the file's `RAW_CONTROL_BUDGETS` entry must be updated; the guard asserts exact counts.
- `apps/auth360-api/src/management_identity.rs` — **added during implementation.** The console dashboard is specified to name who the administrator is signed in as, and the session-resolve response carried only a `user_id`. It now also returns `display_name` and the primary *verified* `identifier`; an unverified or disabled address is never presented as an identity. Two API tests cover both cases. This revises the original "no API changes" scope, agreed with the user before implementing.
- `apps/auth360-ui/src/api/identity.rs` — a `console_identity` server function wrapping that call. The session handle stays server-side and is never exposed to the browser.
- No `packages/shared`, database, migration, or deployment impact. Purely additive for existing users: absent stored theme state, the console renders exactly as it does today.
