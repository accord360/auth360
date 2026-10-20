# Migration verification — 2026-10-20

This records local evidence for the current implementation, not release approval.
The Rust API and database remain authoritative, and Dioxus has not been retired.

## Client onboarding slice

Task 4.4 is implemented with shared managed/standalone route adapters. Client
creation offers all four application presets. Detail pages provide revision-safe
configuration editing, exact callback add/remove, copyable connection details,
credential metadata, and transient one-time credential creation/revocation. All
form controls use shadcn Field with TanStack Form + Zod.

`vp check`, `vp run typecheck`, 15 unit/component tests, production build, and
all 6 real-API browser cases passed. The Client browser case covers SPA and machine
creation, empty callback-success handling, callback removal, two successive
revision-safe saves, clipboard actions, credential revocation, and secret absence
from SSR/storage and after reload. Rust checks passed: 3 OpenAPI tests, 10 Realm
OAuth administration tests, and workspace Clippy excluding Dioxus. Contract drift
checks pass at **24/115 managed** and **15/75 standalone** operations. Complete
standalone browser parity and remaining Client scope/access administration are
still separate pending tasks.

## Tenant route regression

The replacement now handles `/tenants/{tenant_id}`, lists accessible Realms,
offers Realm creation when the API reports `realm:write`, and opens the shared
Realm overview at both managed and standalone route prefixes. Realm names/slugs
are validated against the API's existing byte/length constraints.

Production Playwright: **4 passed**, using `WEB_TEST_URL=http://localhost:3005`,
an isolated API on port 3101 and `AUTH360_E2E_API_LOG`. The opt-in API-backed case
verifies signup, verification, opening a Tenant, reloading it, creating a Realm,
reloading its overview, returning to its Tenant, an inaccessible Tenant, safe SSR
identity, login/logout and no browser page errors. This is managed-mode evidence;
it does not establish complete standalone or administration parity.

After adopting shadcn Field across signup, Realm creation, login and Tenant
selection, `vp check`, `vp run typecheck`, 14 unit/component tests, the production
build and frozen installation passed. The browser rerun passed 4 cases, including
associated signup validation errors and non-hydrated login rendering; the real-API
signup journey was explicitly skipped on this rerun because its isolated API/log
fixture was not supplied.

## Checks executed

- `CI=true vp install --frozen-lockfile`: passed.
- `vp check` and `vp run typecheck`: passed.
- `vp test run`: 14 tests passed.
- `vp build`: passed with production Node SSR output.
- `vp run contracts:check`: passed with both schemas validated and generated output
  unchanged. Coverage remains incomplete: **16/115 managed**, **7/75 standalone**.
- `cargo fmt --all --check`: passed.
- API/shared/example Clippy with `--locked --workspace --exclude auth360-ui
  --all-targets -- -D warnings`: passed.
- `cargo test --locked -p auth360-api tenant_realms::tests --lib`: 5 passed against
  isolated PostgreSQL on port 55432.
- `cargo test --locked --workspace --exclude auth360-ui`: passed (209 API unit
  tests, 33 API integration tests, 52 shared tests and 6 example-server tests).
- `openspec validate migrate-ui-to-tanstack-start --strict`: passed.

## Python automation

All seven maintained files in `scripts/` are Python. Superseded shell and
JavaScript programs were removed; maintained commands now reference Python.

- `python3 -m py_compile scripts/*.py`: passed.
- Pinned Ruff 0.14.14 format/lint: passed.
- `uv run scripts/principal-identity-browser-e2e.py --help`: passed with its pinned
  Python Playwright dependency.
- `realm-oauth-onboarding-journey.py`: **36 checks passed**, including signing key
  activation via the API, PKCE, client credentials and the example resource server.
- `identity-plane-journeys.py`: **91 checks passed**, including scoped grants,
  Realm/management separation, refresh rotation/replay and logout isolation.
- `identity-plane-security-checks.py`: **43 checks passed**, including repository
  scans, enumeration resistance, BFF origin checks, SSR secret exclusions and
  Tenant/resource-set isolation.

The HTTP journeys used task-owned disposable PostgreSQL/API services and a local
signing backend with distinct fixture keys. Standalone HTTP smoke was explicitly
skipped because no standalone API was running. The historical browser utility
was not functionally executed: its retired operator-role database fixtures were
unavailable. Its conversion does not count as replacement UI browser coverage.

## Remaining gates

Complete the remaining routes/forms and full OpenAPI coverage, both-mode browser
parity, concurrent-session/context switching and permission-change checks, visual
and secret-surface audits, deployment/CI integration and a rehearsed rollback.
The existing Dioxus server/web validation and production cutover gates remain
pending. See the active OpenSpec tasks for the full scope.

## Standalone onboarding and Realm Group migration (2026-10-20)

The production-built standalone UI passed its four applicable browser tests
(three managed/signup or disabled-backend fixture cases skipped). The complete
Client journey also passed separately after removing the temporary signing
administrator fixture grant: the actor retained only its bootstrap Realm
Administrator role. The fixture's signing key was provisioned beforehand, as
required by the existing permission model. PKCE code exchange verified Realm
subject, issuer, audience, and scope. The callback listener was test-owned and
loopback-only.

Separate disabled-signing-backend browser runs passed both the ordinary bootstrap
actor's blocked/no-action state and the explicitly privileged synthetic actor's
actionable, retryable configuration error. No API permissions were changed.

The managed browser suite passed six cases (one optional signing fixture case
skipped), including Realm Group creation, membership, revision-aware update,
reload, member removal, and deletion. Group access inheritance enhancements are
being verified separately; this result does not count them as passed.

`vp check --fix`, `vp run typecheck`, and 22 Vitest/component tests passed after
the readiness changes. Existing Realm Group API tests passed all five cases,
including cross-Realm membership rejection and stale-revision protection.
Contracts now cover 51/115 managed and 42/75 standalone operations; full coverage
remains a release gate.

The extended managed production browser journey passed group-derived Client
access: revoking a direct grant retained group access, disabling/re-enabling the
Group removed/restored effective access, and removing membership removed it.
The Group grant was then revoked before deletion. Existing Client access API
tests passed all four cases. `vp run contracts:check` passed at 51/115 and 42/75
operations. Realm Group task 5.2 is complete; overall migration is 19/52 tasks.

## Complete contract coverage and retained Rust gates (2026-10-20)

Both exported documents validate and cover the independent mounted-route
inventory exactly: **115/115 managed**, **75/75 standalone**. The default
`vp run contracts:check` now requires complete coverage. All five OpenAPI tests
passed, including missing-operation fault injection, form/query encoding,
authentication schemes, redirects, empty bodies, nullable versus omitted fields,
and integer/date formats. Explicit reference preflight was added because shape
validation alone accepted a dangling request-body reference. All three maintained
Python reference tests passed. Controlled generated TypeScript drift was rejected
and the original generated file restored; the subsequent normal contract check
passed. There are now eight maintained Python scripts, including the new contract
regression test program.

The complete CI-equivalent Rust sequence passed with `--locked`: formatting,
API/shared Clippy and workspace tests excluding the retained UI, Dioxus server
Clippy/tests, and Dioxus wasm32 web Clippy. The API ran 212 unit tests and the
retained UI ran 138 server tests. These results preserve transition gates rather
than authorizing Dioxus retirement.

Managed and standalone production browser journeys passed Resource/scope editing,
API-guarded scope deletion while granted, grant revocation, and scope/Resource
removal. Realm User profile/identifier/lifecycle controls passed in both modes;
unknown User detail IDs render the unavailable page. Realm roles/permission
definition, revision-safe edit, direct/group grants, preview invalidation and
role removal passed in the managed production browser. All six existing Realm
role API tests and ten Realm OAuth administration API tests passed.

OpenSpec progress is **26/52**. Management administration screens, remaining
security/isolation/visual/browser gates, CI/deployment integration, authorized
cutover and retirement remain outstanding.

## Nitro development request regression (2026-10-20)

Request correlation initially used `new Request(request, ...)`, which fails on
Nitro's wrapped development requests with Undici's private-state error. The
security boundary now constructs from the URL and public request properties,
including the body stream and Node's required duplex setting. Existing origin
checks and bounded mutation-body buffering remain enforced.

An isolated real `vp dev` instance on port 3017 served `/` and `/health` with
HTTP 200; an authentication POST returned HTTP 303 without the runtime error.
Wrapped GET and POST regression tests preserve correlation and request bodies.
`vp check`, `vp run typecheck`, and all 25 frontend unit/component tests passed.
These targeted checks do not establish migration or release completion.

## Final repository migration and source retirement (2026-10-20)

The user explicitly requested removing `apps/auth360-ui` and updating all docs
and README after implementation verification. Its source, crate membership,
Dioxus dependency graph, frontend WASM target, build workflow and launch helper
were removed. The tested prior image was retained with a dated local tag; its
image ID/configuration and fixed-origin rollback procedure are in the runbook.
Public production deployment remains distinct from this repository cutover.

The final browser suite covers every applicable route in the captured 31-page
baseline using recorded navigation evidence. Managed mode passed 13 main tests;
standalone passed 10; each also passed its dedicated unavailable-upstream phase.
Mode-inapplicable tests and the separately configured disabled-signing scenario
are explicitly skipped. Existing prior evidence covers that signing scenario;
it is not silently counted as part of the default harness.

Both modes also passed fixed-origin traffic rollback between production-built
Start and the retained Dioxus image, bidirectional API-owned sessions, and
API-issued recovery links through both versions, without changing API keys,
issuer or persisted state during the switch. Source retirement followed that
rehearsal, not an invented claim of a public production deployment.

Production theme checks cover four palettes, light/dark and 375/768/1440 widths,
including authenticated Resource and management composer screens. The WCAG
calculation includes a black/white 21:1 reference. Shared clipboard denial/retry
is tested. The Client directory breadcrumb screenshot was visually reviewed;
all supplied browser/install icon variants were preserved and served by Start.

The delayed-context tests exposed old content remaining visible at navigation:
context switches now synchronously unmount prior data/forms before cancellation
and navigation. A delayed old-Tenant response cannot populate the new context.
The suite includes logout/login as a different principal and concurrent SSR.
Group form fields are disabled through mutation/refresh to prevent an edit racing
with a revision refresh. Persistent Realm/Management navigation and copyable
Python machine/PKCE quickstarts close the final documentation/parity audit gaps.
Generated example metadata round-trips through Python AST/JSON under adversarial
quoting/newline inputs, with codes/verifiers/tokens/secrets remaining transient.

`vp check`, `vp run typecheck` and all **28 tests in seven frontend test files**
passed. `vp build` and complete contracts/drift passed: **115/115 managed** and
**75/75 standalone** operations. Three Python contract guard tests passed.
All eleven maintained Python scripts pass pinned Ruff lint/format and syntax
checks. The repository secret scan now includes new non-ignored files as well as
tracked files; its four checks pass. All three updated project skills validate.

Permanent Rust checks passed after crate removal: format, workspace Clippy with
warnings denied, and all **303 tests** (212 API unit, 33 integration, 52 shared,
6 example). Both final production images build without a retired-frontend input.
All eight Compose profile aliases validate and both CI/CD workflows pass
Actionlint 1.7.12. All 32 accepted specs and the active change validate.

The Node runtime rehearsal passes managed and standalone TLS-origin, SSR,
Secure/HttpOnly cookie, CSRF, correlation, missing-configuration and graceful
SIGTERM drain checks. Synthetic server-only canaries are absent from all
**66 published browser files/maps**, UI responses, caches/storage and captured
logs. Secrets are never emitted in diagnostics for these guards.

The user explicitly chose verified repository/Compose cutover as the completion
boundary on 2026-10-20. All **52/52 tasks** are complete; accepted specs are synced.
Production deployment remains unexecuted and is tracked separately in the
[production rollout checklist](production-rollout.md). Existing-customer traffic,
external targets and deployment windows must be recorded there before release.
The retained old image supports rollback without restoring retired source.


## Dashboard resource experience — 2026-10-20

The dashboard resource redesign is complete and archived with its
[verification record](../../openspec/changes/archive/2026-10-20-redesign-console-resource-experience/verification.md).
All 79 maintained page routes have production browser coverage in their applicable
mode. Managed: 14 passed / 2 inapplicable skipped; standalone: 11 passed / 5
inapplicable skipped; unavailable-service checks passed in both modes. The final
build-secret guard checks 130 published files/maps.

Frontend lint/types, 41 unit tests, production build, complete contract coverage
(136 managed / 88 standalone), three contract guard tests, Rust formatting,
workspace Clippy and all workspace tests passed (234 API, 33 integration, 6
example). All 33 accepted specs validate. This extends the previous migration
baseline with dedicated resource pages and additive directory/detail APIs; it
makes no production deployment or container-rebuild claim.
