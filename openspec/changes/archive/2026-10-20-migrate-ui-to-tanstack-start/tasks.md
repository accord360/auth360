## 1. Establish the migration baseline

- [x] 1.1 Build a parity matrix of existing UI routes, auth/form routes, customer journeys, and accepted specifications for both deployment modes; verify every current route has an explicit replacement and acceptance case.
- [x] 1.2 Inventory API method/path pairs separately for managed and standalone routers, including merged public and self-service routes; verify the inventory covers `identity_router` and all mounted helper routers without counting test-only or unmounted handlers.
- [x] 1.3 Record initial verification order, existing-user status, and rollback/cutover decision points in the migration runbook; verify that neither mode nor an accepted capability is implicitly removed from scope.

## 2. Prove the Vite+ and Start SSR foundation

- [x] 2.1 Scaffold `apps/auth360-web` and `packages/api-client` in a pnpm workspace using the installed `vp`; pin compatible Node, pnpm, project-local Vite+, Start, and React versions and verify `vp install --frozen-lockfile` in a clean workspace.
- [x] 2.2 Integrate the Start/React/Tailwind plugins and supported Node production adapter with Vite+; verify `vp dev`, `vp build`, and the production server return meaningful initial HTML and hydrate without browser errors.
- [x] 2.3 Configure strict TypeScript, Vite+ checks, Vitest, React Testing Library, and Playwright with `vp` task entry points; verify a meaningful SSR/interaction smoke case and `vp check`, `vp test run`, and `vp run typecheck`.
- [x] 2.4 Add server-only runtime configuration validation, liveness/readiness, bounded upstream timeouts, and sanitized error reporting; verify missing production configuration fails safely and health routes behave against available/unavailable upstream services.
- [x] 2.5 Add an initial Node SSR Dockerfile and documented local `vp` commands; verify the image starts without Rust/WASM frontend tooling and serves hydrated content with runtime configuration.

## 3. Deliver authentication and a typed console read

- [x] 3.1 Add Utoipa integration and a database-independent exporter for both contract documents, initially covering management authentication/session and the first console reads; verify deterministic export without a running API/PostgreSQL and validate all emitted references.
- [x] 3.2 Add `openapi-typescript` outputs, typed server-only `openapi-fetch` wrappers, safe error mapping, and `vp run contracts:generate`/`contracts:check`; verify generated types compile and focused transport tests cover empty responses and management error envelopes.
- [x] 3.3 Port management login/logout, compatible cookies, session resolution, and safe return targets to Start server routes; verify valid/invalid login, expiry, revocation, and cookie attributes against the real API.
- [x] 3.4 Apply origin/CSRF protection, request-size limits, cache/referrer/security headers, and a production-compatible CSP to functions and form routes; verify cross-site writes are rejected and the production SSR page still hydrates.
- [x] 3.5 Build the shared shadcn/Tailwind shell, semantic token bridge, brand assets, and pre-paint mode/palette behavior; verify existing palette/mode choices, keyboard focus, responsive layout, and contrast in the built output.
- [x] 3.6 Add request-scoped router/QueryClient state, safe identity projections, and an authenticated console overview; verify initial HTML has usable content, hydration succeeds, and concurrent sessions cannot share rendered data.
- [x] 3.7 Add shared TanStack Form + Zod field/error components and a real profile-independent input form; verify field errors, pending state, server-side validation, keyboard use, and mutation failure feedback with React Testing Library.

## 4. Prove the complete application-integration journey

- [x] 4.1 Add OpenAPI/client coverage and Start UI for managed signup, resend, and non-hydrated verification; verify accepted signup, successful verification, indistinguishable invalid/expired-link failure, and existing emailed-link compatibility.
- [x] 4.2 Port Tenant selection, Tenant/Realm directories, and managed/standalone Realm context resolution with the corresponding schema/client operations; verify direct deep links and standalone navigation without Tenant selectors.
- [x] 4.3 Port Realm creation and protocol-readiness/onboarding status with relevant contract coverage; verify a configured Realm is usable and existing signing-key/bootstrap failures remain actionable without bypassing readiness gates.
- [x] 4.4 Port OAuth Client onboarding, application-type configuration, redirect URIs, and connection details using shared controls and generated contracts; verify a customer can configure a supported Client and copy permitted integration values.
- [x] 4.5 Port the Resource/scope and Realm User/Client-access operations needed for the example application; verify the configured user has only the intended Realm-local access and required scopes.
- [x] 4.6 Port non-hydrated hosted login/consent server routes and their API contracts; verify success, invalid credentials, denial, expired interactions, and tampered continuation behavior without sensitive hydration data.
- [x] 4.7 Run Playwright through management onboarding/login, Realm/Client setup, and the example application's authorization-code/PKCE flow in managed mode; verify token exchange and application identity through the unchanged protocol API.
- [x] 4.8 Exercise the same shared Realm feature journey in standalone mode with its existing bootstrap prerequisites; verify authorization-code/PKCE exchange and absence of managed fleet navigation.

## 5. Complete Realm administration and recovery

- [x] 5.1 Complete Realm User list/detail/lifecycle, permitted password/identifier/session operations, and associated OpenAPI coverage; verify success, validation, not-found, permission-denied, and identity-plane separation cases from the parity matrix.
- [x] 5.2 Complete Realm Group directories, lifecycle, and membership with contract coverage; verify direct and inherited access update correctly and cross-Realm references are rejected by the API.
- [x] 5.3 Complete Realm roles/permissions, user/group grants, and effective-authority views with contract coverage; verify preview and issued authority continue to use the API's existing resolution behavior.
- [x] 5.4 Complete Realm Resources/scopes and remaining Client configuration/access administration with contract coverage; verify allowed mutations, inherited-access explanations, empty-body successes, and permission refresh.
- [x] 5.5 Port non-hydrated recovery forms and completion handling with contract coverage; verify valid, consumed, expired, and malformed recovery links plus absence of password/token values in hydration and diagnostic logs.
- [x] 5.6 Complete Realm feature loading, empty, validation, unavailable, success, and forbidden feedback states; verify the Realm parity matrix and responsive/keyboard behavior across both route prefixes.

## 6. Complete management administration and API contracts

- [x] 6.1 Port remaining Tenant administration and management User directories/details/roles/session actions with OpenAPI/client coverage; verify management authority never grants a Realm application identity and unauthorized operations remain API-rejected.
- [x] 6.2 Port Tenant Groups, membership, resource sets, custom roles, and grants with OpenAPI/client coverage; verify explicit scope selection, resource previews, escalation prevention, and inherited-authority explanations.
- [x] 6.3 Complete public landing/registration, console navigation, shared copy/feedback controls, and remaining management form states; verify every management/public parity-matrix row, including unknown-route and inaccessible-resource behavior.
- [x] 6.4 Finish contract coverage for OAuth token/refresh/revocation/introspection, OIDC userinfo/logout, discovery/JWKS, Realm authentication/session APIs, health/readiness, and any remaining mounted operation; verify both full mode inventories match their exported documents.
- [x] 6.5 Add an independent mounted-route completeness guard and representative wire-contract tests for authentication schemes, form/query encoding, redirects, error envelopes, nullability, integer handling, and empty bodies; verify a deliberately missing operation or invalid reference fails the guard.
- [x] 6.6 Regenerate both full schema documents and both TypeScript contract surfaces and add drift checks; verify `vp run contracts:check` succeeds after generation and detects a controlled contract/output mismatch without deployment services.

## 7. Verify isolation, production rendering, and launch behavior

- [x] 7.1 Add Playwright cases for logout/login as another user, Tenant/Realm switching with delayed responses, concurrent SSR sessions, and permission changes; verify old-context data and authority cannot appear after the switch.
- [x] 7.2 Run synthetic-secret canary checks against browser bundles, published maps, initial HTML, hydration/function responses, caches, and captured logs; verify protected secrets remain absent while permitted display data still works.
- [x] 7.3 Verify production SSR and hydration on direct links and client navigation at supported viewport sizes, all palettes/modes, keyboard workflows, and mutation feedback; verify no blank-shell regressions, hydration errors, clipping, or contrast failures.
- [x] 7.4 Run the complete application-integration, management administration, Realm administration, verification, recovery, logout, and unavailable/forbidden browser suites against production-built managed and standalone services; verify every parity-matrix row has passing evidence.
- [x] 7.5 Run frontend checks through `vp check`, `vp run typecheck`, `vp test run`, `vp build`, `vp run contracts:check`, and `vp run test:e2e`; verify exit codes and record exact versions/results without treating unexecuted checks as passed.
- [x] 7.6 Run current CI-equivalent Rust checks: `cargo fmt --all --check`; API/shared `cargo clippy --locked --workspace --exclude auth360-ui --all-targets -- -D warnings` and `cargo test --locked --workspace --exclude auth360-ui`; Dioxus server Clippy/tests and web-target Clippy with their existing explicit features; verify all maintained surfaces still pass while both UIs coexist.
- [x] 7.7 Convert all repository scripts to Python, update maintained references, and remove superseded shell/JavaScript scripts; verify syntax/lint, contract generation/drift, managed HTTP onboarding/identity/security journeys, and explicitly record legacy browser and unavailable standalone fixture limitations.

## 8. Prepare deployment and cutover

- [x] 8.1 Integrate frontend contracts/checks/tests, Node SSR image builds, image publication, and pinned `vp`/Node/pnpm setup into CI/CD while retaining current Dioxus gates; verify workflow commands match documented local commands and both UI images build during transition.
- [x] 8.2 Update maintained Compose profiles and deployment/GitOps references for Start SSR, runtime configuration, public origins, readiness, shutdown, and request correlation; verify Compose config and image startup for managed and standalone profiles.
- [x] 8.3 Update environment examples and deployment/runbook instructions, including trusted proxy/origin behavior, secure cookies, `API_URL`, and initial bootstrap prerequisites; verify production-like requests through the configured public hostname and readiness failures for missing configuration.
- [x] 8.4 Record full repository/Compose cutover, local observation criteria and retained rollback image/configuration; rehearse cross-version sessions, emailed links and fixed-origin traffic rollback against unchanged API/database state. Track environment-specific production policy separately as explicitly approved on 2026-10-20.
- [x] 8.5 Complete the verified repository/Compose cutover and observe production-built managed/standalone readiness and customer journeys; record local release/rollback evidence and create a separate production rollout checklist, as explicitly approved on 2026-10-20. No external deployment is included.

## 9. Retire Dioxus and finalize the workflow

- [x] 9.1 After verified local cutover and cross-version rollback rehearsal, remove the old UI crate/source and Dioxus-only dependencies, generated assets, lockfiles, and tooling as explicitly requested on 2026-10-20, retaining the prior image/configuration for rollback; verify workspace/package manifests and remaining deployment references contain no required dependency on the retired frontend.
- [x] 9.2 Replace Dioxus-specific CI/container commands with the permanent frontend gates and retain correct API/shared/example Cargo checks; verify the resulting CI command set and production image builds after crate removal.
- [x] 9.3 Update `AGENTS.md`, applicable UI/fullstack/validation skill sources, OpenSpec context, development/architecture/deployment/CI docs, and framework-specific explanatory spec text; verify commands/paths match the final repository and preserve accepted product requirements.
- [x] 9.4 Run final frontend, contract, API/shared, Compose, container, and production browser checks for both deployment modes using the updated validation guidance; verify a clean checkout can follow the launch/development runbook without Dioxus tooling.
- [x] 9.5 Reconcile planning artifacts with final implementation and run `openspec validate migrate-ui-to-tanstack-start --strict`; verify all tasks have evidence before requesting sync/archive through the repository's workflow.
