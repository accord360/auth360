# Implementation verification (in progress)

This is partial evidence, not release acceptance. Task completion is tracked in tasks.md; this file records evidence, not release acceptance.

## Legacy preservation

- Recorded path/package/script/CI inventory before rename.
- Renamed apps to auth360-api-old and auth360-web-old; retained Rust library identity for source compatibility.
- Legacy migration files compared byte-for-byte to HEAD: unchanged.
- cargo check --locked -p auth360-api-old passed.
- vp run build:legacy passed (upstream module directive warnings).
- vp run legacy:contracts:check passed: managed 175/175 and standalone 125/125 operations.

## Platform foundation and role refinement

- Added new platform domain/application/adapters crates and API composition root.
- Added five roles: Owner, Admin, Developer, Business Analyst and Viewer.
- cargo test for the three platform crates passed; five domain policy tests cover operation/read boundaries, Owner protection, Admin delegation and parsing.
- New UI production build and typecheck passed; shared theme/presentation reused.
- API readiness intentionally returns unavailable. Login, persistence, worker, generated contracts and provisioning are not connected.
- Task 1.3 remains incomplete because worker composition and complete health integration are pending.

## Compose behavior experiment

Using Compose 5.6.0 and temporary independently named projects with sleep-only containers:

1. Plain down -v with inactive profiles left containers and volumes behind.
2. With COMPOSE_PROFILES=* in the test root .env, explicit --profile app_deps selected only the dependency service.
3. Plain down -v then removed dependency, managed and platform containers, the network and both test volumes.
4. All temporary test resources were cleaned up. No existing user deployment was stopped or reset.

This proves profile-selection behavior, not the final root stack or full-reset acceptance. The root Compose authentication dependency and managed-service generator remain unimplemented.

## Planning checks

Strict OpenSpec validation and git diff --check passed. Role-policy specs/tasks were updated with the user's five-role requirement. That initial checkpoint predates the implementation evidence below. Production acceptance remains incomplete.

## Additional implementation evidence

- Customer schema v32 adds explicit assigned-only/verified-directory admission;
  domain tests and generated contract drift check pass. The real PostgreSQL
  `verified_directory_admission_protocol_and_revocation` journey passes code
  exchange, refresh, policy revocation, unverified-user and disabled-client
  online access denial. Broader policy administration coverage remains pending.
- Platform persistence owns schema, installation UUID, principal/workspace
  enrollment, sessions and audit independently. Real PostgreSQL tests pass fresh,
  concurrent and repeated startup, foreign DB/installation rejection, concurrent
  enrollment, Admin ownership denial and concurrent last-owner protection.
- Root Compose authentication API/UI images built; API, UI, PostgreSQL and local
  mail are healthy. Containerized initialization and API bootstrap completed.
  Rerun preserved OIDC credential bytes; database inventory remained one directory,
  one client and one signing key. UI runtime could read its own key and was denied
  API session keys, database password and bootstrap password.
- Root Compose config validates. Full unqualified app_deps startup, Terraform,
  managed servers, plain full-reset acceptance and platform browser login have
  not yet been verified. Platform OIDC/session implementation is in progress and
  is not exposed by the HTTP router yet.

## Working vertical slices

The root Compose platform API/UI and trusted worker images built and ran. A
synthetic user signed up through the customer API, activated through captured
email, then completed a real browser login/consent/code callback into a personal
Owner workspace. The browser created a managed Customer Identity server; all
four containers (database/API/UI/mail) became healthy in the root project. Browser
stop/start commands completed and the server returned on its stable ports.
Screenshot: `/tmp/auth360-managed-server-ready.png`.

Platform PostgreSQL checks additionally cover payload-bound idempotency,
unsupported Workforce creation, cross-workspace denial, expired-worker fences,
wrong invitation recipient, concurrent one-use acceptance and Admin ownership
limits. The root managed-manifest pure checks cover fixed images/input shape,
UUID naming, retained volume declarations and foreign-installation rejection.

Still pending: complete invitation browser/delivery journey, two-server isolation,
retirement/full-reset/restore rehearsals, drift and cleanup, platform contracts,
complete UI/security/role checks and final documentation/CI acceptance.

## Shared platform PostgreSQL schemas (2026-10-25)

The explicitly requested storage consolidation uses one root `platform-postgres`
container and `auth360` database, with separate restricted `platform` and
`platform_auth` schema owners. Existing separate volumes were not migrated,
deleted, or started by this verification. Legacy material fails closed pending
explicit migration or reset.

Executed successfully:
- `uv run scripts/test-platform-shared-postgres.py`: disposable PostgreSQL 17
  container, real platform and customer migration/restart tests, sibling-schema
  read denial, public/schema creation denial, separate migration histories after
  container restart, and existing customer default-schema migration/concurrency
  regression. Test container and anonymous volumes removed afterward.
- `cargo clippy --locked -p auth360-platform-adapters -p customer-identity-adapters --test schema_namespace -- -D warnings`.
- Root Compose configuration validation for `app_deps` and `apps` profiles.
- `openspec validate rebuild-auth360-platform --strict` and `git diff --check`.

This verifies storage initialization and isolation, not a full platform browser
journey or migration of existing separate-database contents.

## Platform contracts, lifecycle and reset checkpoint (2026-10-25)

Implemented the independent generated platform OpenAPI/TypeScript package and
inventory checker, direct scoped workspace lookup, deployment pagination and
sanitized analyst/operator configuration view. Native invitation/handoff pages
preserve appearance without hydration. Added bounded session cleanup and upstream
revocation retry, periodic runtime drift observation, and atomic image-pin publication.

Executed:
- Platform generated contract write followed by deterministic coverage/drift check.
- Customer contract coverage/drift check; legacy managed 175/175 and standalone
  125/125 inventories remain complete.
- `vp run typecheck`: all three UI applications passed.
- `vp test run`: 24 files, 99 tests passed, including six platform native-page/BFF
  tests for escaping, no hydration, explicit acceptance, origin rejection and cookies.
- Platform UI production build passed; platform/API/worker/auth bootstrap and
  Customer Identity production images built successfully. Later source edits
  still require the final image refresh before release acceptance.
- Real platform PostgreSQL integration passed, now including all five persisted
  role boundaries, cross-workspace detail denial, audit-failure rollback and
  concurrent one-time handoff consumption with encrypted-at-rest canary checks.
- Targeted platform/API Clippy, workspace rustfmt and strict platform Rustdoc passed.
- Shared PostgreSQL schema initializer and both migrators passed again, including
  restricted-role isolation, retained restart and the customer migration regression.
- Pure fixed-template checks and Python Ruff checks passed.
- Strict OpenSpec validation and `git diff --check` passed.

The isolated reset rehearsal found that Compose prunes unreferenced networks AND
volumes even when they remain declared. Retired deployments now retain a fixed
zero-replica inventory service referencing their read-only volume and networks.
It runs no retired product. The rehearsal successfully removed two active real
customer stacks, a third retired stack's retained data, authentication dependencies
and all project-owned resources using plain `docker compose down -v`; unrelated
Compose containers remained. Fresh `app_deps` initialization reconciled the old
override and generated a new installation identity. Fixtures must live under the
repository on this host so their bind mounts are visible to the Docker VM.

`vp check` currently reports formatting issues in existing customer/infra/shared
files; generated OpenAPI and generated operation inventory are now excluded from
formatting to avoid conflict with deterministic generation. No full formatting-gate
pass is claimed. Broader failure injection, end-to-end invitations/product setup,
key rotation, backup/restore rehearsal and final default-command cutover remain
unchecked acceptance work.

## 2026-10-26 acceptance continuation (supersedes earlier pending notes where stated)

- Platform PostgreSQL and session-lifecycle suites passed with real PostgreSQL,
  including invitation expiry and concurrent acceptance, delivery retry, offline
  envelope rotation rollback, 103-workspace HTTP pagination without duplicates,
  and immediate 404 after membership revocation. Fixture container stopped afterward.
- Frontend typechecks passed for all three applications; 103 tests passed.
  `vp check` passed with zero errors and 20 existing warnings.
- Customer UI image rebuilt and deployed. Production native recovery acknowledgment
  exposes the explicitly configured local Mailpit link and contains no scripts.
- Managed API/UI published endpoint checks passed from the worker container on
  Colima. The four fixture containers were stopped immediately afterward.
- Isolated root reset rehearsal passed again, now including new signup, captured
  activation and customer login after fresh bootstrap. Its containers and volumes
  were removed in the cleanup block; the live project was preserved.
- Isolated customer restore previously passed structural/constraint and all-table
  row-fingerprint comparisons. Source data was read-only. The disposable restore
  database and volume were removed. Runbook includes backup, retained-data inventory,
  failure recovery and explicit reviewed image-pin upgrade.
- Optional platform API/worker OTLP export implemented with 64-event bounded queue,
  two-second export timeout and drop-on-outage behavior. Endpoint validation and
  queue/outage unit checks passed; targeted Clippy and strict Rustdoc passed before
  the subsequent safe HTTP-method normalization. Final consolidated checks remain.

The user requested test containers run only during their checks. All new harness
invocations use cleanup blocks. Manual administrator password rotation remains
pending at the user's request to continue other checks first. Do not treat the
full product-browser journey or the whole OpenSpec change as complete yet.

Published-endpoint limitation discovered during failure injection: the active Docker
context is Colima (Ubuntu VM), not Docker Desktop. A native macOS listener on a
published port can shadow the host URL while a worker request through the Colima
host gateway reaches the healthy container. The initial endpoint probe therefore
does not prove host-browser reachability in this collision case. Task 7.3 remains
unchecked; no Docker Desktop or Linux-host acceptance is claimed.

## 2026-10-26 additional verified checks

- API/worker optional OTLP export: a disposable API container pointed at an
  unavailable collector stayed ready, denied an unauthenticated request with 401,
  rejected an unknown query parameter with 400, and logged normalized routes plus
  generated correlation IDs without the header/query secret canary. It was stopped
  and removed immediately after the check.
- Exported filesystems of the API, worker and UI runtime images contained none of
  the installation's actual BFF/session/encryption key bytes. Temporary image-check
  containers were removed. Runtime keys were held in memory, never printed.
- Final targeted Rust formatting, Clippy, library tests and strict Rustdoc passed.
  All three contract inventories passed deterministic drift/coverage checks.
- 103 frontend tests passed after landing-page, redirect, favicon and Motion edits.
- Offline recovery on the network-isolated restored customer copy passed and
  required password rotation; source fingerprint remained unchanged. No platform
  API/UI/database was reachable from that recovery environment. Both temporary
  restore resources and the source fixture database were stopped/removed as appropriate.
- Desktop shell measured 895px for a 895px viewport; mobile shell/document measured
  844px for an 844px viewport with no horizontal overflow at 390px. Appearance was
  verified in the existing header; mobile navigation and Escape dismissal worked.
  Screenshots: `/tmp/auth360-single-header-desktop.png` and
  `/tmp/auth360-single-header-mobile.png`.

The user explicitly accepted documenting the Colima native-host-port limitation
while retaining container-only deployment. This is now reflected in the proposal,
design, provisioning spec, task 7.3 and infrastructure runbook. Container-side
collision/recovery and the remaining full lifecycle/browser tasks still require
completion; the accepted limitation does not count as those checks passing.

### Production landing and Motion verification

- Rebuilt and deployed the platform UI with Motion 14.6.0. Browser verification
  confirmed the public `/` landing and its Open console navigation to `/workspaces`.
- HTTP verification confirmed meaningful server-rendered landing content and the
  SVG favicon returning 200. Screenshot: `/tmp/auth360-motion-landing.png`.
- Typecheck passed (3/3); frontend tests passed (103); strict OpenSpec validation
  and `git diff --check` passed. Reduced-motion handling is implemented with
  MotionConfig and useReducedMotion; OS preference emulation was not exercised.
- Only the seven normal platform dependency/application containers remained
  running. No managed test servers were started for these UI checks.

### Dedicated platform authentication port (October 26)

Per user correction, dedicated platform authentication is root-mounted on port 3112; only managed customer consoles use platform gateway routes. Recreated auth API/mail/UI and gateway without changing data or issuer. HTTP checks: `http://localhost:3112/admin/login` returns 200 with a native login form; old `/customer-identity/platform-auth/admin/login` on port 3000 returns 404; platform landing returns 200. Following `/auth/start` with a fresh cookie jar reaches the directory login on localhost:3112 with status 200. Gateway routing/filter tests passed (2), Compose config validation and strict OpenSpec validation passed. All managed test containers were stopped; eight normal platform/authentication services remain running. This does not complete the deferred administrator password rotation or full OpenSpec acceptance journey.

### Consent and authenticated layout refinements

Implemented native branded consent, readable standard scopes, verbatim unknown scopes, expandable request details and Cancel denial preserving formNoValidate. Real production browser confirmed the card and native detail expansion on port 3112. Compact spacing subsequently reduced card width/padding. Platform workspace selection now renders inside the shared shell; native handoff/invitation documents use a static shell without hydration. Added grouped navigation and contextual role/status-aware setup guidance. Platform typecheck and production builds passed. UI suites passed before final guidance assertions; see final recorded run. Full mobile/theme matrix and broader deferred acceptance remain unchecked. No managed test containers were started for these presentation changes.

Final presentation run: 48 tests passed across platform/customer UI projects, platform typecheck passed, both production UI images built and deployed. Browser checks confirmed workspace selection and workspace detail stay in the dashboard, grouped role-aware navigation appears, and Getting started opens in the right pane. Screenshot: `/tmp/auth360-platform-guidance.png`. All eight normal services are healthy; no managed test containers are running. Mobile/theme matrix and deferred product administrator rotation remain unverified.

### Continued acceptance, October 26

Fresh root typecheck passed 3/3 projects, all UI tests passed 112 tests before the workspace-selector addition, and all three OpenAPI contract inventories passed. Production runtime mount smoke test passed both standalone and UUID-mounted native forms, scoped cookies, CSS/favicon and hydrated landing assets. Gateway filter/routing tests passed 2/2. Prior mounted-browser login/consent/callback plus cookie isolation and mail-link tests cover tasks 13.1/13.2. New selector typecheck initially exposed the changed root appearance shape; fixed the consumer and rebuilt. Mobile browser selector changed from workspace list to the chosen personal workspace, with width 390/document width 390 and viewport/shell height 844. Reset rehearsal initially failed in its host harness because the gateway inventory default points at a container path; cleanup ran, and the harness now uses its isolated temporary directory. Rehearsal is being rerun; initial failure is not counted as a pass.

Fresh PostgreSQL suite passed after adding 51 retained-history records to verify 50+1 scoped pagination and a database-level cross-workspace secret FK rejection (23503). The initial version correctly hit active-server quota; fixture history was changed to retired rows, without weakening quota. The temporary PostgreSQL container was stopped in finally. Legacy production build also passed, completing the three UI build/typecheck/contract boundary checks. Native consent verified with zero script elements, keyboard Enter expands details, light preference reaches consent from platform, and expanded mobile consent remains 390px wide with 316px action buttons. Original dark/indigo preference and viewport were restored.

Two existing managed fixtures were temporarily started together. Both passed same-origin native login form/action, prefixed CSS/favicon, deployment-specific cookie name/path and all eight SSR appearance combinations. Unknown, retired and platform-auth reserved routes returned 404. Both fixture stacks were stopped in finally. Collision injection found Docker can retain a partial network attachment after failed port publication; plain up did not repair it. Worker explicit Retry/subsequent attempts now force-recreate owned runtime containers after ownership/image checks, retaining named data/secret volumes. Targeted Clippy passed; the fault rehearsal is being rerun before claiming recovery coverage.

Latest all-project UI run passed 114 tests in 30 files and root typecheck passed 3/3. Role-navigation assertions passed for all five roles, including Viewer reporting-link denial and Business Analyst reporting navigation. Settings, reports and creation were opened in the selected fixture dashboard; switching between personal and team workspaces cleared the former deployment list. Native-page tests continue to assert no hydration or executable scripts. Eleven affected README/architecture/development/deployment documents had no missing relative links. Python Ruff checks passed. Tasks 8.1/8.4 combine earlier real pending/failed/ready browser evidence with current production shell/native/theme verification; they do not claim the deferred password-rotation journey passed.

Both managed test routes returned safe 503 after their containers stopped, while the platform landing remained 200. Combined with the actual two-prefix form/asset/theme checks, unknown/retired 404 checks, standalone smoke and gateway independent-upstream tests, this completes same-host routing acceptance (13.4). The fresh PostgreSQL suite also passed stale Stop/Retire/Retry revisions, rejecting all without enqueuing jobs.

Production browser lifecycle check: the existing disposable server recovered via Retry to Ready using the rebuilt worker, then Stop reached Stopped. Retirement confirmation explicitly described container removal and retained storage; Escape cancelled and restored focus to Retire. Start confirmation focused Cancel; keyboard Enter cancelled and restored focus to Start without starting containers. Combined with the PostgreSQL stale-revision rejection checks, this completes 8.3. Sidebar workspace selector proof: `/tmp/auth360-workspace-selector.png`.

Fault harness correction: an initial retention fixture added an unsupported table to the protected Customer Identity schema, so restart correctly failed. The fixture now updates an existing administrator display name. Docker collision recovery and retained-row stop/start then passed. The surrounding reset run failed its unrelated-container-ID assertion because a concurrent browser Retry recreated a separate fixture; the reset rehearsal is rerunning serially. Neither failed rehearsal is counted as a complete reset pass. Retry and Start recreate owned runtime containers while preserving named volumes; ownership/image validation still occurs first.

Serial Docker rehearsal passed: injected Docker-side port collision recovered after recreation; an existing administrator row survived stop/start; two active stacks and one retired-data stack were removed by plain root `down -v` with all owned networks/volumes; unrelated container IDs were unchanged. Fresh app_deps initialization generated a new installation and completed signup, captured activation and customer login. Evidence: `/tmp/auth360-final-faults-serial.log`. This completes 7.3 alongside earlier OIDC/API connectivity evidence and the explicitly accepted Colima native-host forwarding limitation. Docker Desktop/Linux remain unverified. It does not complete the broader crash/label-conflict matrix or configured-directory issuer retention journey. Final runtime inventory contains only the eight normal platform/authentication containers; every managed test stack is stopped and disposable reset resources are removed. Strict OpenSpec validation, Rust formatting, Python Ruff lint/format and git diff whitespace checks passed.

### Recovery and reported presentation fixes (October 26, continued)

- `scripts/test-platform-worker-recovery.py` passed against an isolated Compose installation. A worker was SIGKILLed after the API container existed while the job was not Ready. Expired lease reclaim reached Ready with identical encrypted material. A foreign-labeled resource was left intact and rejected. A database containing an unsupported partial-initialization marker failed closed without deleting that marker; explicit operator repair followed by Retry reached Ready. Both deployments retained mandatory administrator rotation. Stop/start preserved a populated directory's issuer; retirement removed runtime but retained its named volume, while the other deployment/authentication services stayed healthy. Final cleanup removed all fixture resources and preserved unrelated container IDs. Log: `/tmp/auth360-worker-recovery-final.log`. Earlier attempts were not accepted: one missed the active crash window, another overlapped the requested UI redeployment and failed the unrelated-ID assertion. Together with persisted stale-fence/revision tests and prior owner-confirmed browser retirement, tasks 7.5/7.6 are complete.
- The real PostgreSQL HTTP suite passed with new Business Analyst 200 / Viewer 403 report checks, a 100-row bound and an exact safe field allowlist. The test database container was stopped. Platform UI tests verify delayed requests remain bound to their original session/workspace even when completed out of order. Combined with browser workspace switching, mobile navigation/settings/reports and full-document context replacement, task 5.5 is complete. This does not claim browser network throttling was emulated.
- Reproduced mobile clipping at 366×864: a resizable panel's auto-height wrapper let its content grow beyond the fixed shell. A definite mobile panel height restores the internal scroller. Production browser scrolling reached the bottom (521px range) with a 752px content pane. Screenshot: `/tmp/auth360-mobile-scroll-fixed.png`.
- Reproduced SSR CSS hash divergence: the requested stylesheet returned HTML 404 while the emitted client CSS had another hash. Source-versioned CSS filenames align server/client builds, following the existing Customer Identity strategy. Deployed CSS now returns 200 text/css. `scripts/test-platform-ui-assets.py` passed against the deployed origin and with `--built`, which starts/stops an isolated production server. The regression check is wired into CI after the platform build; CI itself has not been run remotely.
- Landing-session tests passed for no session, revoked session and valid session, returning only a boolean. Production browser verification follows deployment; no completed end-to-end password rotation is implied.

### Sign-out confirmation and landing session state (2026-10-26)

Production platform UI rebuilt and restarted. In-app browser used the existing platform acceptance account: signed-in landing showed Open console; sidebar sign-out opened the dashboard alert dialog, Cancel restored focus to its trigger, and confirmed native POST returned to `/` showing Sign in/Get started. Direct `/auth/logout` rendered a themed, styled static confirmation. Screenshot: `/tmp/auth360-signout-modal.png`. No test containers were started for these UI checks. Typecheck and UI suite passed before browser verification; the native fallback regression check was then added and rerun. This completes tasks 17.2 and 17.3, not the deferred administrator password-rotation journey.

### Theme failures and fresh-login follow-up (2026-10-26)

The platform catch response previously emitted unstyled HTML. Customer Identity
applied appearance/mount rewriting inside its success try block, so exceptions
reverted to the document's light/emerald defaults. Platform responses now use a
themed static status document; product responses apply the appearance/mount pass
after both success and failure. Consent denial has fixed cancellation copy and
never reflects state, code or provider descriptions. Tests exercise both modes and
four palettes, native CSS references and callback-data non-disclosure.

Platform authorization now requests the supported hosted `prompt=login`. The
product entry clears only the requested directory browser cookie and opens login;
normal relying parties without a prompt retain their previous SSO behavior. This
is not global Google logout or a new authentication-age assurance. Browser
verification is pending the rebuilt API/product images; task 17.5 remains open.

Five local `docker-compose.override.yml.before-routes-*` rollback snapshots were
removed at the user's request. Their pattern is ignored to keep future local
rollback artifacts out of version control; the active override is unchanged.

Task 17.4 verified against rebuilt production UIs: platform cancellation and
invalid callback retained dark/indigo; the Customer Identity stale authorize
error also retained dark/indigo. Screenshots: `/tmp/auth360-themed-cancellation.png`
and `/tmp/auth360-product-error-theme.png`. UI suite: 124 tests passed; all three
frontend typechecks passed; customer contract drift check passed. The platform
adapter library suite passed two tests (telemetry checks, not logout coverage).
The initial container build failed when Colima's Docker disk reached 100%; unused
dangling build images and the failed build container were removed, preserving
running services and volumes. Customer API readiness recovered after recreating
its Mailpit sidecar to attach to the recreated API network namespace.

Task 17.5 completed after production API/product rebuild: the existing acceptance
account signed in, approved its existing platform scopes, reached workspaces,
confirmed sign-out in the modal, returned to the signed-out landing, and clicked
Sign in. The browser showed Identifier/Password and Sign in with Google rather
than consent. Screenshot: `/tmp/auth360-login-after-logout.png`. No managed test
containers were started. The earlier pending image-verification note above is now
superseded for tasks 17.4/17.5; the broader password-rotation acceptance remains open.

### Archive disposition — 2026-10-26

Archived at the user's explicit request with 65 of 71 tasks checked. Tasks 7.4,
8.2, 9.5, 10.4, 10.5 and 10.6 remain unchecked in the archived checklist. Archiving
records the accepted design and implemented state; it does not assert that the
remaining administrator rotation, end-to-end acceptance, fault coverage, default
command cutover or final release verification have passed. Consult this record
and the retained checklist before claiming release acceptance.
