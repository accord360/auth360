# Verification — 2026-10-25

## Console and prerequisite fixes

The redesigned console is implemented in the two shared packages and the existing
SSR host. `coverage.md` and the operation-inventory unit test map all supported
administrator operations to reachable named workflows. Native credential flows
remain outside hydrated presentation.

The intermittent administrator invitation/session failures came from a clock
boundary: host-issued session timestamps could be ahead of PostgreSQL's rounded
seconds. Password session issuance and validation now use the same database clock
source. No expiry, revision or authentication checks were relaxed.

Executed during this implementation:

- `vp install --frozen-lockfile`: passed.
- `vp check apps/customer-identity-ui packages/customer-identity-console packages/identity-console-ui`: 56 files formatted; 47 files lint/type checks passed.
- `vp run --filter @auth360/customer-identity-ui typecheck`: passed.
- Customer UI unit suite: 8 tests across 2 files passed, including alternate-host SSR and package import boundaries.
- Customer UI production build: passed.
- `uv run scripts/customer-api-contracts.py --check --coverage`: generation/drift passed.
- `cargo fmt --all --check` and focused customer adapters/server clippy with warnings denied: passed.
- Customer PostgreSQL integration suite: 35/35 passed twice after the clock fix; final run 87.27 seconds.
- `CUSTOMER_TEST_POSTGRES_CONTAINER=auth360-redesign-test-postgres CUSTOMER_TEST_POSTGRES_PORT=55432 uv run scripts/customer-ui-smoke.py`: 20/20 production browser journeys passed, followed by replica/restart cookies, collector outage, API outage/recovery, missing production key, asset and log checks. The disposable fixture container was removed afterward.
- Visual inspection: directory table, directory overview, narrow navigation, dark indigo and guided application form screenshots. Browser checks cover all eight palettes, contrast, keyboard dialog containment/restoration and mobile overflow.
- Warm-cache browser upgrade: prior `/assets/customer-ui.css` changed to `/assets/customer-ui-60ae85077c6042a9.css`; HTTP 200, immutable caching at a new URL and computed styling verified.

Temporary execution logs include `/tmp/improve-final-browser.log`,
`/tmp/improve-pg-final.log`, `/tmp/improve-unit-final.log`,
`/tmp/improve-check-final.log`, `/tmp/improve-contracts.log` and
`/tmp/improve-cache-upgrade.log`. Inspected screenshots include
`/tmp/customer-console-directories.png`, `/tmp/customer-console-overview.png`,
`/tmp/customer-console-mobile.png`, `/tmp/customer-console-dark-indigo.png` and
`/tmp/customer-console-application-form.png`.

## Docker deployment

API and UI images were built and deployed in the independent customer Compose
project using the existing private configuration. API runtime user is
`65532:65532`; UI runtime user is `node`. API, UI and PostgreSQL report healthy.
The existing private issuer/keyring configuration was retained. Docker had no
previous customer volume in the active Colima context, so this deployment created
a new customer volume; this is not a restoration of the previous database.

Base API-only Compose resolves to exactly customer-postgres/customer-api. A separate disposable API-only project was started with telemetry disabled on port 30322, reached healthy/readiness 200, and was removed with only its test volume. The
optional observability overlay neither introduces platform/workforce dependencies
nor changes public identity contracts.

## Complete observability

The approved scope adds `infra/customer/observability.yml` and its configurations.
Images: Collector 0.163.2, Prometheus 3.15.1, Loki 3.7.9, Grafana 13.2.4 and Jaeger
2.20.0. Live compatibility checks found Jaeger 2.21/2.22 removed legacy query
endpoints needed by Grafana's bundled Jaeger data source. The optional overlay
pins 2.20.0; the base Compose Jaeger version is unchanged.

Executed `uv run scripts/customer-observability-check.py --exercise-outage
--exercise-recreation` with the private Grafana password supplied through the
environment. All assertions passed:

- Real native UI login attempt reached the API; Jaeger contained both services in a shared trace.
- Loki contained both service logs with that trace ID.
- Secret canary in login body, authorization header and query string was absent from collected logs/trace/metric data.
- Prometheus exposed nonzero native API HTTP counters and span-derived UI counters.
- Grafana provisioned all three healthy data sources, the overview dashboard and log-to-trace link; fetching that trace through Grafana's proxy succeeded.
- With the collector stopped, UI/API requests and readiness continued; collector was restored in `finally`.
- After recreating Loki, Prometheus and Grafana, the prior logs, historical metric sample and authenticated Grafana dashboard remained available.
- Grafana dashboard was opened in a real browser and visually inspected (`/tmp/customer-observability-dashboard.png`).

Full output: `/tmp/customer-observability-release.log`. Compose configuration
validation, Python compilation, Ruff lint/format and `git diff --check` passed.
Both OpenSpec changes passed strict validation.

## Limits

This is a loopback-bound single-host deployment, not a production TLS rollout.
Jaeger traces are bounded in-memory and disappear on restart. Loki/Prometheus
retain data in named volumes for seven days (Prometheus also has a 1 GB bound).
UI metrics are span-derived and can undercount when telemetry is dropped.
Structured logs are operational diagnostics, not transactional business audit.
Production SMTP and real vendor OIDC accounts were not used: browser coverage
uses controlled provider/mail fixtures. No real vendor interoperability claim is
made. No commit or archive was performed.

## Form control follow-up

Audited all generated JSON request fields. Missing closed vocabularies were
signup policy (open/invite_only/closed), provider type (google/microsoft/oidc),
editable organization membership role (admin/member), OIDC scope lists and
administrator permission lists. API schema-only helpers now publish these values;
permissions reuse the exact persistence allowlist. Existing client authentication
and group status enums were retained. No accepted wire values or business policies
changed. PKCE's existing mandatory true policy is reflected by a Yes-only control.

Both administrator and customer forms now consume the same presentation controls.
Scalar enums use selects, closed lists use multi-selects, and dynamic IDs/custom
values remain text fields. Labels/descriptions explain choices and edit submits
say Save changes. Server and browser validators reject unsupported scalar/list
values. Regression coverage checks the full catalog and real settings persistence,
provider choices, OIDC scopes and customer organization invitation roles.

Form follow-up checks passed: 10 unit tests; 21/21 production browser journeys
(40.2 seconds), followed by restart/replica, collector/API outage, secret/config
and asset checks; frontend lint/typecheck and build; API contract drift/coverage;
Rust formatting and focused adapters/server clippy with warnings denied. The
browser verified saved signup policy by reading the real API and reopening the
form, plus provider choices, scope multi-selection and role invitations. Screenshot
`/tmp/customer-form-signup-policy.png` was visually inspected. The disposable
PostgreSQL fixture was removed. Logs: `/tmp/form-browser-verified.log`,
`/tmp/form-unit-final.log`, `/tmp/form-drift.log`, `/tmp/form-clippy.log`.

Final API/UI images were rebuilt and deployed with both customer Compose files,
preserving the observability overlay, issuer, keys and existing database volume.
Both applications report healthy; deployed `/openapi.json` publishes the signup
choices. The real-traffic observability probe passed again after deployment
(`/tmp/form-telemetry.log`). Rollout output: `/tmp/form-deploy.log`. No commit or
archive was made.

## Product polish and authentication guidance (2026-10-25)

- Split Deployment and Directory workspace navigation; corrected singleton titles,
  invitation-policy display, empty-state guidance/actions, search recovery and
  dismissible accessible save feedback.
- Added a policy-aware manual authentication guide to directory Overview. It
  covers separate customer sign-in, organization invitations/membership,
  organization-bound application authorization and cleanup. Links respect host
  route namespaces and supplied management navigation. Expected results are
  clearly distinguished from automated verification.
- Frontend formatting/lint/type checks passed (47 files); focused typecheck passed.
  All 13 customer UI unit tests passed, including policy variations, alternate
  host links and absent-permission guidance.
- Production screenshots inspected: desktop and 390px mobile, light and dark,
  including the expanded guide. No horizontal overflow in the mobile assertion.
- Docker UI image `38a3563bc18d` built and deployed using the customer
  observability overlay. API, PostgreSQL and UI are healthy; persistent
  deployment configuration was retained.
- Post-deployment real-traffic observability probe passed for shared UI/API
  traces, correlated logs, secret-canary exclusion, API/UI metrics and Grafana.
  Logs: `/tmp/polish-deploy.log`, `/tmp/polish-telemetry.log`.
- The guide does not execute tests or create identities automatically. This is
  local Docker acceptance, not a public production rollout or security audit.

- Final production browser run: 21/21 passed in 42.6s, followed by passing
  restart/replica cookie, collector outage, API outage/recovery, missing-key,
  assets and log checks (`/tmp/polish-browser-release.log`). Includes keyboard
  guide expansion, clear-search recovery, save-notice dismissal, native customer
  login, invitations, organization ownership and organization-bound consent.
  Intermediate runs were discarded after correcting a theme-navigation test
  assumption and a rebuild that replaced assets during the test run; final
  verification used a stable production build.

## Guided provider setup, reusable controls and browser identity (2026-10-25)

Implemented section 8: provider-specific registration guidance, creation-to-detail
navigation, hosted callback metadata, explicit Add/Replace client secret,
permission-filtered setup actions and native return to provider setup. Stored
secrets are never read back. A real API journey registers a fixture OIDC provider,
verifies it is absent while disabled, saves its secret through the native form,
enables it, and completes customer sign-in using the eligible provider button.
Google/Microsoft instructions link to official documentation; no live customer
Google or Microsoft credentials were used or tested.

Extracted provider setup, appearance/directory controls and shared CopyValue and
SecretInput. Secret inputs are initially masked. A fixed CSP-hashed visibility
script changes only input type and accessible button state; it never reads field
values. Native forms remain non-hydrated and usable with JavaScript disabled.
The previous zero-script assertion now distinguishes these narrowly enhanced
input pages from unchanged one-time secret output pages.

Added SVG favicon to native/console documents and contextual SSR titles. Added
native dark-mode toggle and auto-saving accent selector with saved state,
CSRF and validated same-origin return navigation. Polished directory selection.
Theme preservation exposed an existing mobile table overflow from an absolutely
positioned accessible label; giving the table scroll container a positioning
context fixed the issue without suppressing horizontal table scrolling.

Final checks:
- Formatting/lint/type validation: 51 files pass; focused typecheck passes.
- Unit tests: 14/14 pass.
- Stable production browser run: 22/22 pass in 48.4s, followed by successful
  restart/replica cookie, collector outage, API outage/recovery, missing-key,
  asset and log checks. Evidence: /tmp/provider-release-final.log.
- Inspected desktop provider creation/setup, empty native secret form with eye
  button, appearance toggle and narrow dark provider setup screenshots.
- Docker UI image c52c8e09aeb1 deployed with existing observability overlay and
  persistent configuration retained. UI/API/PostgreSQL healthy.
- Post-deployment logs, shared traces, API/UI metrics, secret-canary exclusion and
  Grafana correlation checks pass: /tmp/provider-telemetry.log.
- OpenSpec strict validation and git diff whitespace check pass.

Intermediate runs were not acceptance evidence: the mobile overflow was fixed,
and a presentation type error caught during final checking was corrected before
rebuilding and executing the complete successful run. No public deployment,
new database migration, or real upstream credential rotation was performed.


## External callback recovery — 2026-10-25

Observed Finsnap signup `closed`, zero linked external accounts, four consumed external
transactions, and UI callback status 401. During this fix the operator changed signup
to `open`; read-only database verification then found one linked external account and
the operator supplied a successful Google-login account screenshot. No token validation
or enrollment safeguard was relaxed, and no database configuration was written directly.

Added fixed allowlisted native callback error messages and restricted-signup guidance;
provider cancellation, invalid/browser-bound/replayed flows and temporary service failure
no longer silently return to login. Raw upstream text/state/codes are never reflected.
Provider setup and the app README explain enrollment versus explicit account linking.

Executed checks:
- `vp check apps/customer-identity-ui packages/customer-identity-console`: passed.
- Customer UI typecheck and production build: passed.
- `vp test run --project customer-ui`: 16 tests passed.
- `CUSTOMER_TEST_POSTGRES_CONTAINER=auth360-callback-test-postgres CUSTOMER_TEST_POSTGRES_PORT=55432 uv run scripts/customer-ui-smoke.py`: 22 tests passed (44.4s), plus runtime restart/replica cookie, collector/API outage recovery, configuration, asset and log checks.
- Browser regression verifies closed-policy denial with visible error and no session, then successful fresh external enrollment after explicit open policy; cancellation, another browser and replay remain denied. Provider error-description canary is absent from HTML. Reviewed `/tmp/customer-external-error.png`.
- Docker UI rebuilt and deployed with the existing observability overlay, persistent configuration and volumes. Image `sha256:abc3b2871aab5820621d51fc2451a648ebf22ca86c4b11ee0284a2bed1eefdf3`.
- Deployed malformed callback redirected to the fixed invalid-flow error, rendered an accessible alert without reflecting supplied text, and API/UI readiness returned 200.

Automated upstream tests use the local OIDC fixture. Real Google success is confirmed
by the operator's screenshot and linked-account state, not an automated Google credential test.
No Rust/API code or public contract changed in this correction.

## Customer self-service and Google branding — 2026-10-25

Replaced the generic customer renderer with shared console presentation and a customer-only
shell. Profile edits, organizations/members/invitations, linked identities, password guidance,
current/all sessions and appearance now use explicit workflows. Native credential forms and
API permission checks remain authoritative. Reviewed desktop light/dark and mobile screenshots,
including horizontally scrollable session data and keyboard navigation.

The reported administrator invitation 503 is caused by absent live mail/challenge configuration
(CUSTOMER_MAIL_TRANSPORT, SMTP_HOST and delivery encryption key). The known delivery_unavailable
code now gives fixed actionable setup guidance; arbitrary API error strings are not reflected.
No live invitation was sent or retried. SMTP/key configuration remains an operator requirement.

Google login uses unmodified pre-approved Google PNG artwork in both themes with an accessible
native submit button. Public authentication options now include provider kind, avoiding brand
inference from arbitrary display names. Provider filtering, CSRF and the external flow are unchanged.
Source: https://developers.google.com/identity/branding-guidelines

Checks executed after the final implementation:
- Focused Vite+ formatting/lint, customer UI typecheck and production build passed.
- Customer UI unit suite: 19 tests passed.
- Customer API contract regeneration and drift check passed; UI catalog regenerated.
- Rust API build and targeted clippy with warnings denied passed.
- Customer real-API browser suite: 23 passed (49.0s), plus runtime restart/replica-cookie,
  collector/API outage recovery, configuration, asset and log checks passed.
- Provider journey asserts public kind metadata, disabled-provider omission, official asset
  serving and native no-JavaScript external sign-in. Unit coverage verifies branding uses
  kind instead of name; real Google credentials were not exercised automatically.
- OpenSpec strict validation and git diff whitespace checks passed.

Deployment completed with the existing customer Compose and observability overlay. API and UI
were rebuilt and recreated (restarted); persistent configuration/volumes retained. API image
`sha256:8d92a93aee32332b67b093b0064951c8c7c040f06506ea4c3045c1fc4942f03e`,
UI image `sha256:544199e4de0fccb79d254e4f25ab1fc3ba4c36203d8d038d155aa7c2c55b885f`.
Both containers healthy and localhost readiness endpoints returned 200. Inspected deployed
Finsnap login in browser: official Google button visible with accessible name Sign in with Google.
Disposable test PostgreSQL container removed after successful validation. No commit or archive.

## Hosted signup polish — 2026-10-25

Directory-specific create-account title, plain-language signup field copy, Create account
submission and a return-to-login link now render natively. Eligible providers use the same
approved Google button component on both login and open signup. Restricted signup remains
blocked before rendering. No API validation or credential handling changes.

Focused lint/format, customer UI typecheck, 19 unit tests and production build passed.
The disposable PostgreSQL fixture initially raced database startup; after pg_isready confirmed
readiness, all 23 real-API browser tests passed (48.4s), with runtime restart/replica-cookie,
outage, configuration, assets and log checks. Browser tests now complete external enrollment
from signup and assert copy, links, and existing restricted-signup behavior.

UI Docker image rebuilt (23d71aa3b6d9). API and UI containers recreated/restarted with the
existing Compose observability overlay. Both readiness endpoints returned 200. Deployed
Finsnap signup was visually inspected; directory title, labels and Google button rendered.
Its sign-in link led to login, where the Google button remained visible. No live signup or
invitation was submitted. No commit or archive performed.

## Organization policy, list filtering and scope navigation — 2026-10-25

Public directory options now include the existing allow_organization_creation flag.
The customer loader resolves it before actions and offers creation only for explicit true;
restricted lists explain invitation-based access. API enforcement is unchanged. No migration
or live directory-policy mutation was performed.

Admin/customer list filters now separate icons from editable text, use Filter loaded results
wording and are omitted for empty loaded lists. Reviewed the populated organization screenshot.
Scope catalog is an explicit permission-filtered directory navigation entry with a consistent
label/icon and remains visible on its own route.

Checks: focused lint/format and UI typecheck passed; 20 unit tests passed; API contract
regeneration/drift, API build and targeted clippy with warnings denied passed. After fixing a
missing required signup_policy in the new test's settings request, the final production-browser
suite passed all 23 tests (44.5s), plus restart/replica cookies, collector/API outages, configuration,
assets and log checks. Tests disable creation, verify hidden action/guidance and API 403, re-enable
and successfully create; verify filtering/clear, empty-list omission, and Scope catalog click/reload.
OpenSpec strict validation and git diff whitespace checks passed.

Final deployment: rebuilt API/UI, then force-recreated both containers using the existing
customer Compose/observability configuration and retained volumes. Both containers healthy;
API/UI readiness returned 200. Deployed public options contain the boolean organization policy.
API image `sha256:305b6de78a5e664e13130064ef600dd79639058f924aca10b1f7d8aafc555f07`;
UI image `sha256:6a4e87723c1d430e5d4dc9f222436d3b3487242dad032cb28c4a6aa46a676fce`.
Disposable test PostgreSQL removed. No live organization or invitation created, no commit/archive.

## Admin readiness guidance — 2026-10-25

Added key/application setup checks to overview and application detail, using existing
authorized metadata reads and permission-filtered links. Missing, registered, incomplete,
forbidden and unavailable evidence are distinct. Discovery remains issuance authority;
no credentials, key material, backend configuration or authorization rules changed.
Guidance covers stage/activate, custody troubleshooting, authorization code with PKCE,
exact callback URLs, openid, public/confidential authentication and machine scopes.

Focused lint/format, UI typecheck, 21 unit tests and production build passed. The real-API
production browser suite passed all 23 tests (47.8s), including missing key/application
messages and setup URLs, plus runtime restart/replica cookies, collector/API outages,
configuration, assets and log checks. Reviewed the full overview screenshot. Unit checks
cover missing, staged, active, disabled/enabled and paginated inventories. OpenSpec strict
validation and whitespace checks passed. No API contract or database change was needed.

Deployment completed: UI rebuilt as `sha256:fd93a8e80d450802b45cd6e733e70cc5d125b7d792b4963176ac4ac046626609`;
API and UI force-recreated/restarted with existing Compose/observability config and volumes.
Both containers healthy, both readiness endpoints returned 200. Test database container
removed. No live configuration changes, commit or archive.
