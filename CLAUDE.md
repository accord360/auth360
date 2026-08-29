# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

The repo's Agent Skills (`.claude/skills/*/SKILL.md`) cover the OpenSpec spec-driven workflow plus feature work, schema/migration work, and pre-handoff validation — load the matching skill for the task at hand. This file adds the concrete commands and the architecture picture that spans multiple files.

For questions about this codebase's architecture, file relationships, or "where does X live" style queries, use the [Understand Anything](https://github.com/Egonex-AI/Understand-Anything) plugin instead of re-deriving structure from scratch: `/understand` builds/refreshes the knowledge graph at `.ua/knowledge-graph.json` (run it first if that file is missing or stale), `/understand-chat` and `/understand-explain` query it, `/understand-diff` explains what a change actually touches, and `/understand-dashboard` opens the interactive visualization. If the plugin isn't installed in the current session, install it with `/plugin marketplace add Egonex-AI/Understand-Anything` then `/plugin install understand-anything@understand-anything`.

## Commands

Run from the repository root unless noted. All commands require a local PostgreSQL (`docker compose up -d postgres`) and `DATABASE_URL` set (see `apps/auth360-api/.env.example`).

```sh
# Run the API (applies pending migrations on startup)
cargo run -p auth360-api

# Run the Dioxus UI + SSR server (from apps/auth360-ui)
cd apps/auth360-ui && dx serve --web --port 3000

# Format, lint, test — exactly what CI runs, in order:
cargo fmt --all --check
cargo clippy --locked --workspace --exclude auth360-ui --all-targets -- -D warnings
cargo test --locked --workspace --exclude auth360-ui
cargo clippy --locked -p auth360-ui --no-default-features --features server --all-targets -- -D warnings
cargo test --locked -p auth360-ui --no-default-features --features server
cargo clippy --locked -p auth360-ui --no-default-features --features web --target wasm32-unknown-unknown -- -D warnings

# Single test (any crate)
cargo test -p auth360-api some_test_name
cargo test -p auth360-api some_test_name -- --exact --nocapture

# Full suite against an ephemeral, containerized test database
docker compose --profile test run --rm test
```

`auth360-ui` is always excluded from the plain workspace `test`/`clippy` commands and checked separately with explicit features — its `server` (native/SSR) and `web` (`wasm32-unknown-unknown`) builds have disjoint dependency and `cfg` surfaces, so a default-feature build would validate neither. API tests using `#[sqlx::test]` spin up an isolated database per test and need a Postgres role with `CREATEDB`.

Load `.claude/skills/validate-fullstack-project/SKILL.md` before claiming a check passed; only report checks you actually ran.

## Model selection

Default to **Sonnet 5, medium effort** for normal work in this repo: OpenSpec tasks, adding a component/endpoint/tests, straightforward refactors. This covers roughly 80% of work here.

Step up to **Sonnet 5, high effort** for complex bugs, cross-cutting implementation spanning multiple crates/planes, or anything needing deeper reasoning (~15% of work).

Reserve **Opus 5, medium/high effort** for architecture-level issues, cases where Sonnet has repeatedly failed at the task, or very difficult refactors (~5% of work).

Don't reach for a higher tier by default — start at Sonnet 5 medium and escalate only when the task's actual difficulty, or repeated failure, warrants it.

## Architecture

Three crates, one direction of dependency: `apps/auth360-ui` → `packages/shared` ← `apps/auth360-api`. The UI never depends on the API crate — the shared crate's serializable contracts (`ConsolePermission`, ID newtypes, `SecretInput`, OAuth error shapes) are the only compile-time coupling. Everything else — domain rules, SQLx queries, migrations — lives in the API; everything presentation-side plus a small backend-for-frontend (server functions that forward typed calls to the API without exposing server credentials) lives in the UI.

**Two identity planes that never touch.** Management Users (global; `users`, `user_identifiers`, `user_credentials`, `user_sessions`) administer Tenants and Realms via an opaque session cookie from `POST /authenticate`. Realm Users (Realm-local; `realm_users`, `realm_user_*`) authenticate to one Realm's OAuth Clients via `POST /realm/{realm_id}/authenticate`. The same email in two Realms is two unrelated Realm Users. Neither plane's identity, session, or permission model is ever visible to the other — a management User has no application identity in a Realm it administers, and a Realm User has no management authority anywhere. Every Realm-owned table carries `realm_id`, filtered on every query, with composite FKs making cross-Realm references structurally impossible rather than merely checked.

**Standalone vs. managed is a deployment-mode switch over one shared Realm core**, not two implementations. `AUTH360_DEPLOYMENT_MODE` (`standalone` | `managed`) is required at startup; missing/invalid/retired flags fail closed. Standalone = management login + exactly one preconfigured Realm; managed = management login + Tenants + multi-Realm shell. Both mount the same Realm application services (`realm_identity.rs`, `realm_groups.rs`, `realm_roles.rs`, `client_access.rs`) under different route prefixes (`/realm/*` vs `/tenants/{tenant_id}/realms/{realm_id}/*`), and the Dioxus UI mirrors this with self-contained feature modules under `apps/auth360-ui/src/features/realm/*` that take a resolved `RealmContext` rather than branching on mode themselves.

**Authorization kernel.** Management authorization is resource-set scoped (`tenant_resource_sets.rs`): a role is always bound to exactly one resource set, which is either `exact` (one specific resource) or `all_of_kind` (every current and future resource of a kind in the Tenant); granting a custom role requires already holding every permission it carries, checked in-transaction against the caller's current authorization revision. Realm-plane authorization is the same shape one level down (`realm_roles.rs::resolve`, `client_access.rs::resolve`) — the same resolution function a console preview uses is the one issued tokens read from, so they can't disagree. Every mutation across both planes commits its audit event in the same transaction as the change (`plane_audit.rs`); attribution never crosses planes.

**OAuth 2.1/OIDC is issued, not just registered.** `/oauth/authorize`, hosted login/consent, `/oauth/token`, revocation, and introspection are per-Realm and live, gated by protocol readiness (active Realm, usable signing key, a supported Client config) — discovery reports "not ready to issue" rather than advertising endpoints it can't serve (`discovery.rs`). PKCE (S256) is mandatory on every authorization request. Refresh tokens are opaque, rotate on use, and a replayed refresh revokes the whole token family.

**API structure:** `AppState` (`lib.rs`) owns a cloneable `PgPool`; there's no repository layer — query functions live directly in the owning module. Most request/response contracts live locally in their handler module (e.g. `realm_identity::RealmUserSummary`) rather than in `shared`, which is reserved for genuinely cross-cutting transport types. Migrations are embedded in the binary (`apps/auth360-api/migrations/YYYYMMDDHHMMSS_description.sql`) and applied on startup; they are forward-only once shared — fix forward with a new migration, never edit or delete one that may have run.

**Spec-driven changes:** behavioral/architectural work goes through OpenSpec (`openspec/specs` = accepted behavior, `openspec/changes` = in-flight proposals with `proposal.md`/`design.md`/`tasks.md`/spec deltas). Don't implement an active change whose planning artifacts are incomplete or unapproved; small fixes restoring already-specified behavior can proceed directly but still need tests. Use the `openspec` CLI to inspect state directly instead of re-deriving it: `openspec list` / `openspec list --specs` to see active changes and specs, `openspec show <item-name>` to read one, `openspec status <change>` for per-artifact completion, `openspec validate <change>` before implementation and again before archiving, and `openspec archive <change-name>` to fold an accepted delta into `openspec/specs`. Use the propose → apply → sync → archive workflow, loading the matching skill (`openspec-propose`, `openspec-apply-change`, `openspec-update-change`, `openspec-sync-specs`, `openspec-archive-change`) at each step.

Full depth on any of the above — the exact env var contract, readiness diagnostics, bootstrap semantics, the permission/role/resource-set model, CI checks, and deployment topology — lives in `docs/architecture.md`, `docs/development.md`, `docs/management-authorization.md`, `docs/deployment.md`, and `docs/ci-cd.md`.

## UI styling (apps/auth360-ui)

Every screen under `src/pages/**/*.rs`, `src/features/**/*.rs`, and `src/components/compositions/*` follows one three-layer styling split — new screens must start here, not with a fresh hand-rolled CSS class:

1. **Tailwind utility classes** (inline in `rsx!` `class:` strings) for layout, spacing, typography, and simple state/responsive variants — anything context-free that doesn't need a design-system-level name. Arbitrary-value utilities (`text-[0.94rem]`, `gap-[0.38rem]`) are normal here; Tailwind's theme (`apps/auth360-ui/input.css`'s `@theme` block) maps its color scale onto the existing semantic CSS variables in `assets/main.css`, so `bg-surface`, `text-text-muted`, `text-accent-strong`, etc. resolve through the same tokens `main.css` and the vendored `dx-components-theme.css` already use — never introduce a second color literal or a competing scale.
2. **Semantic CSS-variable theme** (`assets/main.css` `:root` tokens) for any value a screen should reference by meaning rather than by number, and for the handful of genuinely reused, bespoke, or `:hover`/`:has()`/pseudo-selector-driven classes Tailwind utilities can't express cleanly in a `class:` string (e.g. `.data-table`, `.console-hero`, the `.tenant-card`/`.action-card` family) — these stay named classes, not inlined.
3. **`css_module` component CSS** (`src/components/*/style.css`) for the shared `Button`/`Input`/`Select`/etc. wrapper components themselves.

**Component/icon reuse:** default to a `dioxus-primitives`-backed shared wrapper under `src/components/*` (`Button` with its `ButtonVariant`, `Input`, `Select`/`SelectOption`, `Checkbox`, etc.) plus Tailwind for any interactive control, instead of raw `button`/`input`/`select` HTML elements, and `dioxus-icons` instead of inline SVG. Build a bespoke, hand-rolled control only when the design is genuinely custom and a shared wrapper's default shape doesn't fit — the worked example is `overview.rs`'s OAuth application-type preset-card radio group: a 2x2 card grid where the whole multi-line card is the click target and the radio input itself is only visually secondary, not a drop-in fit for `dioxus_primitives::radio_group`'s list/segmented shapes. `src/migration_guards.rs` enforces this repo-wide as a `#[cfg(test)]` source scan — a raw `button {}`, `input { class: "text-input" }`, `select {}`, or checkbox/radio `input` (`r#type: "checkbox"`/`r#type: "radio"`) anywhere in `src/pages/**/*.rs`, `src/features/**/*.rs`, or `src/components/compositions/*` fails the build unless it's a documented, counted exception in that file's `RAW_CONTROL_BUDGETS` entry, same as the preset-card radios above.

**Two theme axes, both on `<html>`, both `localStorage`-backed, both applied pre-paint by `ThemeBootstrapScript` (`src/components/compositions/mod.rs`):**

1. **Mode** — `html[data-theme="light"|"dark"]` (`ThemeToggle`, key `auth360-theme`), falling back to `prefers-color-scheme` when unset. It works by setting `color-scheme`, which is what every `light-dark()` token in `main.css` resolves against.
2. **Palette** — `html[data-palette="indigo"|"amber"|"slate"]` (`PalettePicker`, key `auth360-palette`), falling back to Emerald, which is the bare `:root` default. A palette block only redeclares the same token names, so N palettes cost N blocks, not 2N, and every existing `light-dark()` call site keeps working.

Never gate a color behind anything but those tokens. Adding or editing a palette means editing `assets/main.css` **and** the table in `src/theme.rs`; the tests there fail the build if the two disagree, if a palette escapes the WCAG AA contrast audit in either mode, or if the bootstrap script's palette list falls out of sync.

Four hard-won layout rules live in `src/theme.rs`'s tests — read them before touching theme CSS, because every one of these failed *only* in the built asset while the source stayed valid and every test passed:

- The **component colour bridge** (re-pointing the vendored `--primary-*`/`--secondary-*` ramp onto the semantic tokens, so palettes reach `Button`/`Input`/`Select`/`Dialog`/`Tabs`/`Toast`/`Pagination`) must stay in its own `assets/component-bridge.css`, loaded after both the vendored theme and `main.css`. Inside `main.css` the asset pipeline destroys it — as a second `:root` it is merged away, folded into `:root` it makes the pipeline drop that block's whole `light-dark()` group (taking `--sidebar-width` and the spacing scale with it, collapsing the sidebar grid), and as `html:root` it is simplified back to `:root` and dropped.
- The default palette must **not** also get a `html[data-palette="emerald"]` block; duplicating `:root`'s declarations verbatim makes the pipeline delete the `:root` token set.
- `data-palette` must stay on `<html>`: Tailwind's `@theme` maps `--color-*` onto these tokens at `:root`, so a palette set lower in the tree would leave every Tailwind utility on the default while raw `var()` usages switched.
- Never edit `assets/dx-components-theme.css` — it is vendored and replaced on upgrade.

`src/features/realm/overview.rs` is the worked reference for all of the above — read it before styling a new screen.
