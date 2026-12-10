# Hosted customer sign-in implementation verification

Verified on 9 December 2026. All 12 implementation tasks are complete. No deployment, production mutation, commit, push, merge, archive or hostname cutover was performed. Existing first-server and entitlement proposals were preserved.

## Delivered behavior

- Customer native documents use non-interactive branding, meaningful task/product titles and neutral missing-context fallbacks. Ordinary, consent, acknowledgment, passkey and error pages no longer link their brand to the administrator service root.
- Customer password and passkey sign-in say Email address or username and preserve non-email lookup input; emailed signup/recovery retain Email address and email constraints. This matches the user's implementation clarification and existing API lookup behavior; no identifier mode or configuration was added.
- Signup, recovery and alternate methods reflect existing policy. Passkey login no longer advertises forbidden signup. Native administrator entry and errors retain their distinct audience; independent API authorization is unchanged.
- Plain-language customer copy, responsive wrapping, accessible labels/help/errors and native no-JavaScript credential forms remain intact. Shared primitives and public API contracts were not changed.
- Updated Customer Identity UI/platform UI/passkey guides and added a reproducible real platform sign-in fixture.

## Checks actually run

| Check | Result |
| --- | --- |
| `vp run --filter @auth360/customer-identity-ui typecheck` | Passed on final source, including new browser and unit tests. |
| `vp run --filter @auth360/customer-identity-ui build` | Passed on final product source. Existing bundle-size/module-directive informational warnings remain; no build failure. Final log: `/private/tmp/auth360-customer-signin-build.log`. |
| `vp test run --project customer-ui` | 18 test files, 127 tests passed on final source. Includes existing native policy, consent, secret and context tests plus 21 presentation regressions. |
| `vp lint` against the changed product TypeScript, new unit/browser tests and platform fixture JavaScript | Passed. |
| `vp fmt ... --check` against all 11 changed/new TypeScript/JavaScript files | Passed. |
| `node --check scripts/platform-hosted-signin-fixture.mjs` | Passed. |
| Ruff check and format check for `scripts/test-platform-hosted-signin.py` | Passed; exact commands in platform-signin-verification.md. |
| Relative file links in all three affected guides | Resolved. |
| `git diff --check` | Passed. |
| `openspec validate clarify-hosted-customer-sign-in --strict` | Passed, zero issues. |

No Rust source or generated contracts changed, so broad Rust tests and contract regeneration were not required. `auth360-api` and platform UI builds were run for the real integration fixture, as recorded separately.

## Production-built browser evidence

All runs used an explicitly task-owned disposable PostgreSQL container, `auth360-signin-browser-fixtures`, on loopback port 32849, and randomly named fixture databases. They did not use installed customer databases. The fixture databases/services were cleaned up and the task-owned container removed; Relay360 containers were untouched.

| Run | Result and local log |
| --- | --- |
| Full standalone `scripts/customer-ui-smoke.py` suite | 35/35 passed; `/private/tmp/auth360-signin-browser-standalone.log`. |
| Focused standalone authentication methods, three passkey cases and hosted presentation | 5/5 passed; `/private/tmp/auth360-signin-browser-final-focused.log`. |
| Mounted gateway authentication methods, three passkey cases and hosted presentation | 5/5 passed; `/private/tmp/auth360-signin-browser-mounted.log`. |
| Final-source mounted hosted presentation regression | 1/1 passed; `/private/tmp/auth360-signin-browser-mounted-final.log`. |

Reproduction commands (create an explicit disposable PostgreSQL container first; the recorded task container has been removed):

```sh
CUSTOMER_TEST_POSTGRES_CONTAINER=auth360-signin-browser-fixtures CUSTOMER_TEST_POSTGRES_PORT=32849 uv run scripts/customer-ui-smoke.py
CUSTOMER_TEST_POSTGRES_CONTAINER=auth360-signin-browser-fixtures CUSTOMER_TEST_POSTGRES_PORT=32849 CUSTOMER_UI_TEST_GREP='customer hosted presentation|authentication methods|passkeys:' uv run scripts/customer-ui-smoke.py
CUSTOMER_TEST_POSTGRES_CONTAINER=auth360-signin-browser-fixtures CUSTOMER_TEST_POSTGRES_PORT=32849 CUSTOMER_UI_TEST_GATEWAY=1 CUSTOMER_UI_TEST_GREP='customer hosted presentation|authentication methods|passkeys:' uv run scripts/customer-ui-smoke.py
CUSTOMER_TEST_POSTGRES_CONTAINER=auth360-signin-browser-fixtures CUSTOMER_TEST_POSTGRES_PORT=32849 CUSTOMER_UI_TEST_GATEWAY=1 CUSTOMER_UI_TEST_GREP='customer hosted presentation' uv run scripts/customer-ui-smoke.py
```

The full suite preceded final neutral-fallback/error-audience and copy refinements. Focused runs and final-source unit/type/build checks verified those changes; the last mounted run used the final production build. No test skipped by an earlier interrupted serial run is counted as passing: the full standalone suite was rerun to 35 passing cases after correcting a stale keyboard test expectation for the now non-interactive brand.

Observed coverage includes password-only/provider/passkey method policy, native signup/email activation/login, verification resend, recovery and replay rejection, ordinary/provider consent, mounted links and cookies, customer/admin isolation, unknown-directory/error fallback, no-store/referrer/CSRF/secret boundaries, restart/replica cookies, collector/API outages and recovery, missing production key rejection and asset/log checks. Existing passkey browser cases use virtual authenticators; external provider scenarios use fixture providers, not live provider registrations.

The new hosted browser regression checks all eight mode/palette combinations at 320 CSS pixels, 200 percent text enlargement, visible keyboard focus, native forms with JavaScript disabled, signup restrictions, recovery/consent/error navigation and direct rejection of customer bearer authority at administrator endpoints. Arbitrary brand/return query values do not create customer-to-administrator navigation. The implementation accepts no brand destination configuration and therefore uses the non-interactive fallback for every destination hint.

Screenshots were preserved in `/private/tmp/auth360-hosted-signin-evidence/standalone-full/`, `standalone-final/`, `mounted/` and `mounted-final/`. Each contains `customer-login-320-light.png`, `customer-login-320-dark.png`, `customer-login-320-text-200.png` and `customer-consent-320.png`. Light/dark login and enlarged-text screenshots were visually reviewed and show readable, wrapping content with visible actions and no root/admin brand link.

## Dedicated platform journey and future hostname

[Platform fixture evidence](platform-signin-verification.md) records real Customer Identity/platform APIs, production UIs, SMTP signup/activation, account-help continuity, OIDC consent/code exchange and `/auth/callback` → `/workspaces` with Personal workspace and an HttpOnly platform session. No API/persistence/token exchange was mocked.

[Future hostname dependencies](cutover-dependencies.md) separately records the browser-origin versus issuer distinction and existing OVH runtime/passkey pins. The intended `https://auth.accord360cloud.com` cutover needs a separately reviewed compatible migration; this UI change works against current configured endpoints. No live production, real-device passkey or future-hostname acceptance is claimed.


## Local language selector follow-up — 2026-12-10

The initial fix was gated by `presentation.signIn`: only password login received
the compact in-header control. Signup/recovery/proof pages retained a separate
max-width language form above their own narrower main layout. Consent and
continuation variants also inherited that detached control. Platform landing had
a separate implementation, and console controls still required explicit submit.

All language control markup now comes from Accord360 UI's `LanguageSwitcher`
through the server-safe package entry. Auth360's LocaleControls is preference
wiring only. The final versioned archive and SHA-256 are recorded in
`vendor/README.md`; it exactly matches the separate shared checkout's final
verified archive. Both Dockerfiles copy it before frozen installation.
No sibling source aliases, publication, commits, pushes or production deployment.

### Layout inventory

- Public platform landing: existing header actions beside Appearance.
- Platform workspaces, guide, settings, creation and deployment console pages:
  shared PlatformShell header actions; changing language retains current path.
- Customer Identity administrator console: ManagementConsole header actions.
- Customer account/organization/security/connection workspace: CustomerWorkspace
  header actions, using the same shared control.
- Ordinary hosted document: customer/admin login, signup, recovery, proof links,
  activation/verification/invitations, acknowledgments/errors, native credential
  forms and passkey variants all use the main header.
- Standard and wide/agent consent: the card's branded header.
- External continuation: its card header, retaining trusted native redirect.
- Native read-only policy review: ManagementConsole header actions, with native
  enhancement and no duplicate selector above the shell.
- Native platform invitation, handoff, logout and status documents have no
  selector; they retain request-local language. The Customer Identity root/error
  app routes have no selector of their own.

Narrow console headers put actions on a second row and constrain long breadcrumbs.
The portable Accord360 stylesheet and Tailwind both translated the arrow; the
Auth360 stylesheet bridge disables the additional Tailwind translation. Served
controls have one centered arrow, 12px inset, 36px label space, a translate icon,
and no visible language-submit button with JavaScript. No-JavaScript submission
remains native. Signup's existing catalog keys now replace six English-only
field-copy overrides noticed during Hindi visual verification.

### Checks run

- `vp test run`: 31 files, 205 tests passed across both maintained UI projects.
- Both maintained UI typechecks and production builds passed.
- `python3 scripts/web-browser-journey.py --verify-build-secrets`: 136 route renders
  across English/Hindi, 320/1280 widths and Asia/Kolkata/Pacific/Honolulu.
  Includes platform landing/workspace/create, administrator and customer console
  layouts, hosted login/signup/recovery/resend/proof/passkey variants and both
  standard/wide consent. Preference changes remain on the current path, persist
  on reload, retain one centered arrow and produce no hydration errors. Native
  fallback checks cover public platform landing, admin login and signup.
- `openspec validate clarify-hosted-customer-sign-in --strict` and
  `openspec validate add-hindi-ui-localization --strict`: passed.
- Focused formatting checks and `git diff --check`: passed.

### Running local stack

Rebuilt and recreated only `auth360-platform-ui-1` and
`auth360-platform-auth-ui-1`, using `--no-deps`. Both are healthy. The APIs,
database, mail, gateway and worker retained their original containers; retained
volumes were untouched.

The actual user URLs were checked after final recreation: localhost:3000 homepage,
and localhost:3112 directory
`a693fc25-a66a-460e-9c77-963b2da54690` signup/login/recovery plus admin/login.
Twenty English/Hindi desktop/mobile checks passed, along with five
JavaScript-disabled fallback submissions and three dark-theme checks. Exact arrow
centering, 12px inset, 36px label padding, header containment and no horizontal
overflow were measured. Hindi signup field labels were checked after rebuilding.
Screenshots are under the ignored `.playwright-mcp/live-*` paths.

### Limits

Authenticated console and consent checks used disposable API fixtures, not the
user's accounts. Native continuation and policy-review placement rely on rendered
document/control tests and the shared composition; real external redirects and
policy submissions were not repeated. No provider login, account creation,
recovery email delivery or passkey ceremony was submitted on the running stack.

Native keyboard focus and visible focus were verified. This host's headless
Chromium did not change selection via synthesized native menu keys; an isolated
plain HTML select showed the same behavior. Key-driven option selection therefore
remains a manual OS/browser check. The implementation retains a labeled native
select with no key interception or custom keyboard model.
