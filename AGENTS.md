# AGENTS.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

The repo's Agent Skills (`.agents/skills/*/SKILL.md`) cover the OpenSpec spec-driven workflow plus feature work, schema/migration work, and pre-handoff validation — load the matching skill for the task at hand. This file adds the concrete commands and the architecture picture that spans multiple files.

Each app/package README describes its purpose, setup and checks. Start with
[apps](apps/README.md), [packages](packages/README.md) and the
[documentation index](docs/README.md). Keep affected READMEs and guides current
when ownership, setup, configuration or commands change; link shared procedures
instead of duplicating them. Commands run from the repository root unless stated.

For questions about this codebase's architecture, file relationships, or "where does X live" style queries, use the [Understand Anything](https://github.com/Egonex-AI/Understand-Anything) plugin instead of re-deriving structure from scratch: `/understand` builds/refreshes the knowledge graph at `.ua/knowledge-graph.json` (run it first if that file is missing or stale), `/understand-chat` and `/understand-explain` query it, `/understand-diff` explains what a change actually touches, and `/understand-dashboard` opens the interactive visualization. If the plugin isn't installed in the current session, install it with `/plugin marketplace add Egonex-AI/Understand-Anything` then `/plugin install understand-anything@understand-anything`.

## Commands

Use `vp` for Node/pnpm/frontend tools. Repository automation is Python.
The API needs PostgreSQL and `DATABASE_URL`; see its `.env.example`.

```sh
vp install --frozen-lockfile
vp dev
cargo run -p auth360-api-old
vp check
vp run typecheck
vp test run
vp build
vp run contracts:check
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
DATABASE_URL=postgres://postgres:postgres@localhost:5432/postgres uv run scripts/web-browser-journey.py --verify-build-secrets
docker compose --profile test run --rm test
```

SQLx/browser fixtures require a PostgreSQL role with `CREATEDB`. Browser
verification creates and drops only randomly named fixture databases. Load
`.agents/skills/validate-fullstack-project/SKILL.md` before claiming checks passed;
report only checks actually run. No frontend Rust/WASM toolchain is required.

## Model selection

Default to **Sonnet 5, medium effort** for normal work in this repo: OpenSpec tasks, adding a component/endpoint/tests, straightforward refactors. This covers roughly 80% of work here.

Step up to **Sonnet 5, high effort** for complex bugs, cross-cutting implementation spanning multiple crates/planes, or anything needing deeper reasoning (~15% of work).

Reserve **Opus 5, medium/high effort** for architecture-level issues, cases where Sonnet has repeatedly failed at the task, or very difficult refactors (~5% of work).

Don't reach for a higher tier by default — start at Sonnet 5 medium and escalate only when the task's actual difficulty, or repeated failure, warrants it.

## Architecture

The new platform is composed by `apps/auth360-api` (API plus separate trusted
worker) and `apps/auth360-ui` (Start SSR BFF). Policy/persistence live in
`packages/auth360-platform`, and its independent generated contract is
`packages/auth360-platform-api-client`. Platform principals are validated OIDC
issuer/subject pairs from the dedicated Customer Identity dependency; workspace
roles are Owner, Admin, Developer, Business Analyst and Viewer. Product identities
and administrator sessions never grant platform authority. Only the worker has
Docker access; it registers fixed managed resources in the root Compose override
before external effects. Read `infra/platform/README.md` for actual runtime
ownership and reset behavior. The Realm-based architecture below is preserved
legacy behavior in the `-old` apps.


The deployables are `apps/auth360-api-old` (Axum/PostgreSQL) and
`apps/auth360-web-old` (TanStack Start/React/TypeScript SSR plus a thin server-only
BFF). The API owns cross-cutting Rust definitions in `src/contracts`;
`packages/api-client` contains complete mode-specific OpenAPI and generated
TypeScript. The UI never imports the API crate or connects to the database.
API-owned schema annotations and deterministic export define its typed boundary.

**Two identity planes that never touch.** Management Users (global; `users`, `user_identifiers`, `user_credentials`, `user_sessions`) administer Tenants and Realms via an opaque session cookie from `POST /authenticate`. Realm Users (Realm-local; `realm_users`, `realm_user_*`) authenticate to one Realm's OAuth Clients via `POST /realm/{realm_id}/authenticate`. The same email in two Realms is two unrelated Realm Users. Neither plane's identity, session, or permission model is ever visible to the other — a management User has no application identity in a Realm it administers, and a Realm User has no management authority anywhere. Every Realm-owned table carries `realm_id`, filtered on every query, with composite FKs making cross-Realm references structurally impossible rather than merely checked.

**Standalone vs. managed is a deployment-mode switch over one shared Realm core**, not two implementations. `AUTH360_DEPLOYMENT_MODE` (`standalone` | `managed`) is required at startup; missing/invalid/retired flags fail closed. Standalone = management login + exactly one preconfigured Realm; managed = management login + Tenants + multi-Realm shell. Both mount the same Realm application services (`realm_identity.rs`, `realm_groups.rs`, `realm_roles.rs`, `client_access.rs`) under different route prefixes (`/realm/*` vs `/tenants/{tenant_id}/realms/{realm_id}/*`), and the Start UI shares feature components under `apps/auth360-web-old/src/features/realm/*`, receiving resolved Realm context from thin managed/standalone routes.

**Authorization kernel.** Management authorization is resource-set scoped (`tenant_resource_sets.rs`): a role is always bound to exactly one resource set, which is either `exact` (one specific resource) or `all_of_kind` (every current and future resource of a kind in the Tenant); granting a custom role requires already holding every permission it carries, checked in-transaction against the caller's current authorization revision. Realm-plane authorization is the same shape one level down (`realm_roles.rs::resolve`, `client_access.rs::resolve`) — the same resolution function a console preview uses is the one issued tokens read from, so they can't disagree. Every mutation across both planes commits its audit event in the same transaction as the change (`plane_audit.rs`); attribution never crosses planes.

**OAuth 2.1/OIDC is issued, not just registered.** `/oauth/authorize`, hosted login/consent, `/oauth/token`, revocation, and introspection are per-Realm and live, gated by protocol readiness (active Realm, usable signing key, a supported Client config) — discovery reports "not ready to issue" rather than advertising endpoints it can't serve (`discovery.rs`). PKCE (S256) is mandatory on every authorization request. Refresh tokens are opaque, rotate on use, and a replayed refresh revokes the whole token family.

**API structure:** `AppState` (`lib.rs`) owns a cloneable `PgPool`; there's no repository layer — query functions live directly in the owning module. Most request/response contracts live locally in their handler module (e.g. `realm_identity::RealmUserSummary`) while cross-cutting values live in the API’s `src/contracts` modules (errors, secrets, permissions, Realm settings, OAuth/discovery and onboarding). Migrations are embedded in the binary (`apps/auth360-api-old/migrations/YYYYMMDDHHMMSS_description.sql`) and applied on startup; they are forward-only once shared — fix forward with a new migration, never edit or delete one that may have run.

**Spec-driven changes:** behavioral/architectural work goes through OpenSpec (`openspec/specs` = accepted behavior, `openspec/changes` = in-flight proposals with `proposal.md`/`design.md`/`tasks.md`/spec deltas). Don't implement an active change whose planning artifacts are incomplete or unapproved; small fixes restoring already-specified behavior can proceed directly but still need tests. Use the `openspec` CLI to inspect state directly instead of re-deriving it: `openspec list` / `openspec list --specs` to see active changes and specs, `openspec show <item-name>` to read one, `openspec status <change>` for per-artifact completion, `openspec validate <change>` before implementation and again before archiving, and `openspec archive <change-name>` to fold an accepted delta into `openspec/specs`. Use the propose → apply → sync → archive workflow, loading the matching skill (`openspec-propose`, `openspec-apply-change`, `openspec-update-change`, `openspec-sync-specs`, `openspec-archive-change`) at each step.

Full depth on any of the above — the exact env var contract, readiness diagnostics, bootstrap semantics, the permission/role/resource-set model, CI checks, and deployment topology — lives in `docs/architecture.md`, `docs/development.md`, `docs/management-authorization.md`, `docs/deployment.md`, and `docs/ci-cd.md`.

## Web UI conventions (apps/auth360-web-old)

- Preserve Start SSR and meaningful initial HTML; do not switch to SPA mode.
- Put shared Realm/management components under `src/features`, thin file routes
  under `src/routes`, and credential-bearing functions/config/auth under
  `src/server`. Domain authorization remains in the API.
- Use shadcn controls, Tailwind and Lucide. Every visible form field uses
  shadcn `Field` with its label, description and accessible error composition.
  Interactive forms use TanStack Form and Zod; never React Hook Form.
- Verification, recovery and hosted login/consent remain non-hydrated native
  server forms with the same Field presentation. Never hydrate passwords,
  link tokens, session handles or stored verifiers.
- Map component colors onto semantic tokens in `src/styles/app.css`. Keep
  light/dark and emerald/indigo/amber/slate palettes on `<html>`, applied by
  `src/lib/theme.ts` before paint. Test built output, keyboard focus and contrast.
- Use shared `CopyValue` for permitted identifiers/URLs/code and intentionally
  displayed one-time credentials. Never retrieve a stored secret for display.
- Keep QueryClient/router state per request. Cache keys include context; cancel
  old queries and clear/unmount old content before Tenant/Realm/identity changes.
- `API_URL` is server-only runtime config. Keep origin/CSRF, bounded bodies,
  timeouts, no-store/security headers and compatible HttpOnly management cookies.
- Regenerate contracts with `vp run contracts:generate`; verify drift and full
  mode inventories with `vp run contracts:check`.
- Read `docs/architecture.md`, `docs/development.md`, `docs/deployment.md` and
  `docs/migrations/ui-migration.md` for deployment and verification details.
