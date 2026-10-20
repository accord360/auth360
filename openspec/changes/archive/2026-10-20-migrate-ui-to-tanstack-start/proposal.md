## Why

Auth360 needs a launch-ready web UI that can evolve using the TypeScript and React ecosystem without continued dependence on Dioxus tooling and component availability. Replacing the presentation and BFF runtime while retaining the existing Rust identity API preserves the domain work already invested and makes frontend delivery independent of Rust/WASM builds.

## What Changes

- Replace the Dioxus web UI and its server-function BFF with TanStack Start, React, strict TypeScript, and server-side rendering with hydration. Preserve existing customer journeys, URLs, and both managed and standalone deployment modes.
- Use the installed Vite+ `vp` CLI for Node environment management, pnpm dependency management, development, checks, tests, and builds; pin compatible versions in the repository and CI. Use shadcn/ui, Tailwind, TanStack Form with Zod, TanStack Query, and Lucide icons.
- Generate mode-specific OpenAPI schemas for the complete currently mounted Rust API, including management, Realm administration, authentication, protocol, discovery, and health/readiness operations. Generate TypeScript API contracts and a server-only client from those schemas with drift detection.
- Move cookie handling, login/logout, verification, recovery, hosted login/consent, safe redirects, and upstream forwarding into the Start server while preserving the API as the identity and authorization authority.
- Prove a complete application-integration journey first, then migrate remaining existing administration capabilities. No existing accepted behavior is silently dropped to accelerate launch.
- Retain Vitest, React Testing Library, and Playwright as the frontend verification stack; retain Rust API/domain checks. Test production SSR, tenant isolation, secret handling, and both deployment modes before cutover.
- Write repository automation under `scripts/` in Python, including migration inventory, API contract generation/validation, HTTP journeys, security checks, and the preserved legacy browser utility. Keep `vp` as the Node/pnpm/frontend toolchain entry point.
- **BREAKING (runtime/tooling):** replace the UI's Rust/WASM/native build targets and Dioxus server-function transport with a Node SSR service and a `vp` workflow. Existing public API endpoints, OAuth issuers, and database contents remain compatible. Native desktop/mobile delivery is outside this web migration.

Non-goals: rewriting the Rust API or database, changing identity-plane separation or authorization semantics, replacing Auth360 authentication with another provider, a comprehensive visual redesign, new product features, or maintaining two frontend implementations after the rollback window.

## Capabilities

### New Capabilities

- `web-console-delivery`: SSR delivery, hydration, reproducible frontend tooling, route compatibility, request isolation, and verifiable cutover for the replacement web console.
- `api-contract-schema`: complete, mode-aware, generated OpenAPI documentation of existing API behavior and reproducible TypeScript contract consumption.

### Modified Capabilities

- `admin-console-users`: make the shared clipboard-control requirement framework-independent while retaining copy behavior and secret exclusions.

All other accepted product and visual requirements remain in force. Framework names in existing explanatory documentation will be updated during implementation without inventing new product behavior.

## Impact

- Presentation/BFF: add `apps/auth360-web` alongside `apps/auth360-ui` during migration; reuse feature boundaries, assets, theme semantics, and route inventory. Retire the old source after verified local cutover/rollback rehearsal as explicitly requested on 2026-10-20; retain the tested prior image/configuration for rollback.
- API/shared: add schema metadata and a deterministic export command in `apps/auth360-api`; annotate local contracts as well as relevant `packages/shared` types. Add a generated TypeScript contracts package. No database migration or change to protocol issuance logic is intended.
- Infrastructure: add a Node SSR image; update Compose profiles, release images, GitOps references, health checks, configuration examples, and CI. Preserve separate public UI and protocol origins and server-only `API_URL` handling.
- Compatibility: preserve auth form routes, emailed links, cookies, and redirect behavior; test cross-version sessions and rollback before choosing a cohort or full cutover. Deployment mode is not browser-controlled.
- Guidance: update repository instructions, UI/fullstack/validation skills, development/deployment docs, and OpenSpec context as the runtime changes. Keep existing Dioxus checks until the old crate is removed.
- Approval: the user approved implementation and subsequently required Python for repository scripts. On 2026-10-20 the user explicitly chose completion at verified repository/Compose cutover, with production rollout tracked separately in `docs/migrations/production-rollout.md`. No external deployment is included.

## Source retirement instruction (2026-10-20)

The user explicitly requested updating all documentation and README and deleting
`apps/auth360-ui` after implementation verification. This authorizes repository
source/tooling retirement after the local production and cross-version rollback
rehearsal, while preserving the tested prior image and configuration as a rollback
artifact. It does not authorize publishing images or changing an unspecified live
deployment. Record actual deployment status separately; never mark an unperformed
production rollout as executed.
