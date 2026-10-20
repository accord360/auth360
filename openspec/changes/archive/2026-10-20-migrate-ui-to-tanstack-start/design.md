## Context

See `proposal.md` for motivation and scope. The captured Dioxus migration baseline has 31 route declarations, 151 public async BFF functions, and approximately 15,500 Rust lines including tests and shared controls. Several functions and routes are deployment-mode counterparts, not separate features. These counts are planning inputs, not effort estimates.

The baseline `src/pages` route adapters delegate to shared `features/realm` implementations. `src/api/identity.rs` declares many local wire contracts and forwards requests through `src/api/backend.rs`. `src/auth/server.rs` owns management authentication, cookie policy, signup verification, Realm recovery, and hosted OAuth login/consent. The Rust API composes distinct managed/standalone route surfaces over the same Realm services in `src/lib.rs`.

There is no existing OpenAPI generator in the API manifest. Many wire contracts live outside `packages/shared`; exporting that crate alone is insufficient. The accepted behavior and visual specifications remain the parity baseline. No active change existed when this proposal was scaffolded.

## Goals / Non-Goals

**Goals:** separate frontend iteration from Rust compilation; keep authoritative domain decisions in the API; establish typed, documented HTTP integration; ship production SSR and verifiable customer journeys; finish with one maintained web frontend.

**Non-Goals:** introduce direct database access from TypeScript, duplicate authorization resolution, add a separate identity provider, preserve Dioxus RPC wire compatibility, introduce React Server Components, or redesign all screens. Desktop/mobile application delivery requires a separate decision.

## Decisions

### 1. TanStack Start SSR with a thin server boundary

Use React and strict TypeScript in `apps/auth360-web`. The Start server renders initial route content and safe loader data; React hydrates it for navigation and interaction. Do not configure SPA mode or disable SSR for the authenticated console. Browser-only widgets may mount after hydration without turning the page into a blank client shell.

```text
Browser -> Start SSR / same-origin functions and form routes
        -> private Rust API -> PostgreSQL
External OAuth clients -> existing public protocol origin -> Rust API
```

Start functions handle console RPC calls. Start server routes handle existing HTML forms, emailed verification/recovery links, hosted interactions, cookies, and redirects. Every protected function resolves the caller server-side and forwards only the intended management cookie to the API. Do not accept arbitrary upstream URLs, methods, credential headers, or paths from the browser. Request schemas and safe error mapping belong at this boundary; domain rules remain in Rust. Sanitize upstream transport details and bound timeouts; do not retry non-idempotent mutations automatically.

Alternatives considered: a Vite SPA would still require a separately maintained auth/form server; a TypeScript API rewrite would expand scope into protocol and persistence work. The existing BFF boundary makes Start SSR a direct replacement.

### 2. Vite+ is the frontend toolchain entry point

Use `vp` for environment management, pnpm-backed package management, development, quality checks, tests, and builds. The installed global CLI was verified as `v0.1.14`, with Node `v24.22.0`; local `vite-plus` and a workspace package manager are not configured yet. Do not reinstall or globally reconfigure the user's CLI as part of scaffolding.

Introduce a pnpm workspace for `apps/auth360-web` and `packages/api-client`, a pinned Node version, an exact pnpm `packageManager` field, a committed pnpm lockfile, and a compatible project-local `vite-plus` version. Select and record exact compatible versions during the foundation spike rather than using floating production dependencies. Verify the installed CLI's supported syntax instead of assuming newer documentation applies to it. Carry the selected versions into CI and Docker.

The first build must prove Start's Vite plugin, React, Tailwind, Vite+ checks, Vitest, server-only imports, and Node production output together. Configure Vite+ through its supported interfaces. If the installed global CLI needs a newer project-compatible release, record the concrete incompatibility before changing the toolchain; do not silently switch to bare pnpm or npm commands.

Expected documented workflow once scripts exist:

```sh
vp install --frozen-lockfile
vp dev
vp check
vp test run
vp build
vp run typecheck
vp run contracts:check
vp run test:e2e
```

`typecheck` explicitly verifies application TypeScript, generated route types, and server/client surfaces; do not assume build transpilation implies type checking. Custom tasks run through `vp run`; dependency changes use `vp add`/`vp remove`, and one-off generators use `vp dlx`. Rust commands remain Cargo commands.

Repository automation in `scripts/` is Python, as subsequently requested by the user. Use the standard library for local HTTP fixtures and orchestration; isolate Python-only dependencies with PEP 723 metadata and `uv run` (OpenAPI validation and the legacy Python Playwright utility). Python contract orchestration calls Cargo for API-owned export and `vp exec openapi-typescript` for generated TypeScript. Package tasks remain the frontend entry points. Preserve historical archived evidence, but update maintained documentation and remove superseded shell/JavaScript scripts.

### 3. Shared React features and existing product styling

Organize thin route files under `src/routes`, shared Realm features under `src/features/realm`, Tenant management under `src/features/management`, shared compositions under `src/components`, and server-only configuration/auth/HTTP helpers under `src/server`. Both route prefixes resolve an explicit Realm context into the same Realm feature implementation. Keep management and Realm user types distinct.

Use shadcn/ui controls, Tailwind for layout/spacing/typography, and Lucide React icons. Map shadcn tokens onto the current semantic theme; preserve branding, copy conventions, responsive behavior, shared feedback/copy controls, palettes, and light/dark preferences. Apply validated appearance preferences before paint and verify hydration consistency. The Dioxus-specific component bridge and raw-control source scans do not transfer literally: preserve their observable theme/accessibility guarantees with React/browser checks. Avoid a second color scale or an extensive custom component library.

Use TanStack Form with Zod for interactive forms and shared field/error compositions. Show accessible field errors, pending state, and bounded server errors. Revalidate server-function inputs; the API remains authoritative. Do not use React Hook Form. Sensitive non-hydrated verification/recovery/hosted-auth documents continue as server-rendered forms with server-side validation; using TanStack Form elsewhere does not justify serializing passwords or link tokens into application state.

### 4. API-owned, complete, mode-aware OpenAPI

Use Utoipa schema/operation annotations close to the existing Axum handlers and serializable DTOs. Keep handler-local DTOs local; add optional schema support to genuinely shared types if required without making the Rust shared crate depend on frontend code. Prefer minimal documentation integration over a broad router refactor. Verify the selected Utoipa release supports the API's chosen OpenAPI dialect; use that same dialect for validation and code generation.

Export deterministic `openapi-managed.json` and `openapi-standalone.json` artifacts under `packages/api-client/openapi`. Common public/self-service operations appear in both; only the matching administration surface appears in each. A database-independent exporter must be able to generate both documents without starting a configured API or applying migrations. No new publicly served schema route or Swagger UI is required for launch.

Coverage includes every method/path actually mounted by `identity_router`: health/readiness; management signup/authentication/session/self-service; Tenant onboarding/directory/Groups/Realms/resource sets/roles/effective authorization; Realm Users/Groups/roles/permissions/Client access/OAuth administration; Realm authentication/recovery; OAuth authorization/token/refresh/revoke/introspect/interactions; OIDC userinfo/logout; discovery/JWKS. Inventory the router and helpers, not obsolete module names or unmounted handlers. UI-owned `/login`, `/signup`, `/recover`, and `/auth/*` documents are a separate BFF route inventory and are not falsely documented as API routes.

Document methods, path/query/form/body parameters, response headers, actual success/error status codes, empty bodies, content types, redirects, optional/null fields, timestamp formats, safe integer constraints, ID formats, and permission preconditions. Preserve existing wire names. Model management cookies, Realm authentication/session rules, HTTP Basic/client credentials, and Bearer tokens per operation, including unauthenticated operations. OAuth/discovery errors must retain their protocol shapes rather than being forced into console error envelopes. Use synthetic examples without secrets.

Schema completeness must be checked against an independently derived mounted method/path inventory for each mode. Annotation registration alone cannot prove that undocumented routes do not exist. Add focused router contract tests for high-risk encodings, status codes, and auth schemes. Exporting schemas must not alter endpoint behavior, identity attribution, issuer values, or database state.

### 5. Generated TypeScript contracts, server-only API usage

Use `openapi-typescript` for mode-specific generated types in `packages/api-client`, and `openapi-fetch` with a small server-only wrapper for typed calls. Keep schemas/types importable by the UI; keep credential-bearing HTTP execution in the Start server. No browser API client receives management session handles or upstream credentials. Generate contracts for the entire API even when the console uses only a subset.

Create typed operations for each feature over those contracts; the feature layer must not copy raw endpoint strings throughout components. Use Zod for runtime validation at untrusted input boundaries; generated TypeScript is not runtime validation. Test `204` and empty `201` responses, nullability, error discriminants, date handling, integer precision, and secret-bearing server-only response projections. Preserve the API's current wire representation; raise any incompatible correction as a separately approved contract change.

CI regenerates both schemas and TypeScript outputs and fails on drift, missing route coverage, invalid references, or incompatible generated usage. During migration, add coverage in vertical slices; do not claim the OpenAPI milestone complete until both full inventories are covered.

### 6. Session safety, request isolation, and hydration

Preserve `auth360_management_session`, its format, expiry, path, `SameSite`, `HttpOnly`, and environment-specific `Secure` behavior unless compatibility evidence calls for an explicitly reviewed adjustment. Verify CSRF cookie/form semantics, logout revocation, safe return targets, separate Realm sessions, and emailed links. Do not introduce a new database session vault or independent Start-managed identity authority.

Sensitive credential, verification, recovery, and hosted-interaction routes must avoid hydration and use `no-store`/appropriate referrer policy and redacted logging. Preserve current distinctions between permitted displayed one-time values and prohibited stored secrets; never hydrate raw upstream auth/session responses. Secret canary checks use harmless synthetic values.

Install and verify origin/CSRF protection explicitly for Start server functions and ordinary form/server routes. Account for trusted public origin and proxy behavior; framework defaults are not assumed to cover custom form routes. Preserve the body-size limit and response security headers, adapting CSP for the actual React SSR output without carrying over unnecessary WASM allowances. Public protocol endpoints retain their existing API behavior and origin handling.

Create QueryClient/router state per server request. Hydrate only display-safe projections; authenticated responses are not shared/CDN cached. Keys include identity and applicable Tenant/Realm context. Cancel in-flight prior-context requests before clearing/reloading on selection changes or logout; reject late responses from the old context. Refresh server-derived permission evidence after changes. Access controls in the browser are presentation only.

Alternatives considered: global caches and direct browser calls reduce forwarding code but complicate secret containment and cross-user isolation. Retaining the BFF keeps current security ownership explicit.

### 7. Production runtime and verification

Use a Node SSR container; choose the supported Start production adapter proven by the foundation spike. Preserve `API_URL`, access-mode/standalone-Realm configuration, secure cookie settings, and separate public UI/protocol origins. Validate required runtime configuration before serving affected routes. Secrets are runtime-only and absent from public-prefixed/build-inlined configuration.

Provide UI liveness/readiness routes, upstream timeout/error handling, graceful shutdown, route/release-aware error reporting, and request correlation without sensitive payloads. Update every maintained Compose/deployment surface and image publication workflow. Test production output under a reverse proxy, not just the development server.

Use Vitest for state/validation/transport behavior, React Testing Library for meaningful control/form behavior, and Playwright for SSR/hydration and complete workflows. Preserve the old browser scenarios in `scripts/principal-identity-browser-e2e.py`; that utility still requires retired operator-role fixtures, so its existence does not prove current UI parity. Reuse relevant observable assertions in the replacement UI's browser suite. Preserve API tests, authorization/isolation checks, visual contrast audits, and security assertions; discard Dioxus source-shape tests when their observable replacements exist.

## Risks / Trade-offs

- [Vite+ and Start plugin/runtime compatibility] → prove production SSR, checks, and tests before porting feature pages; pin the working combination.
- [Large API contract surface delays full parity] → deliver schema/client coverage with each vertical slice, while enforcing full route coverage before release completion.
- [Framework migration becomes a redesign] → reuse theme, assets, accepted copy, and workflow semantics; maintain an explicit parity inventory.
- [Secrets leak through SSR serialization, caches, or logs] → use server-only modules and safe projections, retain non-hydrated sensitive routes, and run canary/isolation checks against production output.
- [Stale permissions or prior-Tenant responses appear after switching] → scope cache keys, cancel prior requests, clear state, and resolve permissions server-side again.
- [Sessions or emailed links fail during rollback] → keep API/session keys and public origins stable, test cross-version cookie use, and route an entire browser cohort consistently.
- [Maintaining two UI runtimes expands work] → freeze Dioxus feature work during migration except necessary fixes; retire its source/tooling after the user-directed local cutover and preserve the tested image through the operational rollback window.
- [New frontend stack does not automatically resolve product gaps] → use the accepted specifications and the real application-integration journey as launch gates, not component counts.

## Migration Plan

1. Create a route/operation/journey parity matrix from the current source and accepted specs. Preserve both modes and all accepted capabilities. Select initial verification order and a concrete production rollout/rollback window before deployment; existing-user status affects rollout mechanics, not parity scope.
2. Establish `apps/auth360-web` and `packages/api-client`; prove `vp` tooling and production SSR with a minimal authenticated read. Keep Dioxus runnable and validated.
3. Deliver management login/logout and the managed registration/verification path; select Tenant/Realm, configure a Client/resource/scope and required Realm User/access, and complete hosted login/consent plus authorization-code/PKCE exchange using the example app. Verify the same shared Realm feature path in standalone mode. Preserve existing signing-key/bootstrap prerequisites rather than inventing new issuance behavior.
4. Migrate remaining management and Realm screens, authentication/recovery routes, and full OpenAPI coverage. Verify every row of the parity matrix, including permission-denied and unavailable states.
5. Exercise production images and public-origin configuration in managed and standalone mode; run browser/security/accessibility/contrast/contract checks and rehearse rollback with shared API state.
6. Complete the repository/Compose cutover to Start and verify both production-built modes. The user explicitly scoped external production rollout into a separate operational checklist on 2026-10-20. That later deployment must choose full cutover or consistently assigned cohorts and an observation window; avoid random per-request mixing. Rehearse rollback to the retained Dioxus image with compatible API/session configuration; this migration introduces no destructive database change.
7. After verified local cutover/rollback rehearsal, remove Dioxus source/crate membership/dependencies, obsolete lockfiles/assets/build tooling and UI-only WASM requirements as explicitly requested on 2026-10-20. Retain the tested old image/configuration for operational rollback instead of maintaining its source/build pipeline. Retain any target needed by other crates. Update CI, deployment docs, agent skills, accepted spec explanatory text, and OpenSpec context together. Continue API/shared Cargo checks and the new frontend checks.

## Resolved scope and operational follow-up

- Compatible dependency pins and the Node production adapter are implemented and verified in the workspace lockfile, build configuration and verification record.
- Both deployment modes pass local production verification. External deployment, customer-traffic assessment, cohort sizing and production observation/retention windows are tracked separately in `docs/migrations/production-rollout.md`, per the explicit user decision on 2026-10-20.

## References

- [TanStack Start server functions and same-origin protection](https://tanstack.com/start/latest/docs/framework/react/guide/server-functions)
- [TanStack Start hosting](https://tanstack.com/start/latest/docs/framework/react/guide/hosting)
- [Vite+ package management](https://viteplus.dev/guide/package-management) and [environment management](https://viteplus.dev/guide/env); installed CLI help takes precedence when release syntax differs.
- [shadcn/ui for TanStack Start](https://ui.shadcn.com/docs/installation/tanstack) and [TanStack Form integration](https://ui.shadcn.com/docs/forms/tanstack-form)
- [TanStack Form validation](https://tanstack.com/form/latest/docs/framework/react/guides/validation)
- [Utoipa](https://docs.rs/utoipa/latest/utoipa/) and [openapi-typescript](https://openapi-ts.dev/about)

### User-directed source retirement (2026-10-20)

After full local production verification and fixed-origin cross-version rollback
rehearsal, remove the old UI source and build dependencies as explicitly requested.
Keep the retained Dioxus image/configuration for image-based rollback. The user approved finishing this change at verified repository/Compose cutover,
with public rollout and observation tracked separately. The separate checklist
requires a concrete deployment target and recorded evidence; local source removal
is not proof of that operational step.
