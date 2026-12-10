# Dedicated platform sign-in verification

Verified on 9 December 2026 using isolated local fixtures. This is task 3.3 evidence, not a production or hostname-cutover claim.

## Commands actually run

- `cargo build --locked -p auth360-api` — passed.
- `vp run --filter @auth360/platform-ui build` — passed; existing motion directive/bundler informational warnings remained.
- `CUSTOMER_TEST_POSTGRES_CONTAINER=auth360-signin-browser-fixtures CUSTOMER_TEST_POSTGRES_PORT=32849 PLATFORM_FIXTURE_SCREENSHOT=/tmp/auth360-platform-signin-workspaces.png uv run scripts/test-platform-hosted-signin.py` — passed.
- `UV_CACHE_DIR=/tmp/auth360-signin-uv-cache uv run --no-project --with ruff ruff check scripts/test-platform-hosted-signin.py` — passed.
- `UV_CACHE_DIR=/tmp/auth360-signin-uv-cache uv run --no-project --with ruff ruff format --check scripts/test-platform-hosted-signin.py` — passed.
- `node --check scripts/platform-hosted-signin-fixture.mjs` — passed.
- `openspec validate clarify-hosted-customer-sign-in --strict` — passed.

## Observed acceptance

The new test runner starts the real Customer Identity API, production-built Customer Identity UI, real platform API and production-built platform UI against two randomly named `platform_signin_fixture_*` databases. Its existing bootstrap code registers a dedicated Auth360 platform directory/client/signing key and exact platform callback. A fixture SMTP server captures native activation mail. Both databases and all four service processes are removed by the runner on completion.

The browser runs with JavaScript disabled and performs native customer signup, email activation and a new `/auth/start`. It follows Forgot password to the same directory's recovery page and returns to sign-in, retaining the protected OIDC continuation. After native login and Allow access, the real issuer code exchange and token/session checks return through `/auth/callback` to `/workspaces`. Initial rendered HTML shows Your workspaces and Personal workspace. The browser receives an HttpOnly platform session; workspace HTML contains neither the fixture password nor `access_token`. Opening administrator account with those customer/platform cookies still redirects to independent `/admin/login`.

Screenshot from the successful run: `/tmp/auth360-platform-signin-workspaces.png` (local, disposable fixture).

No API responses, token exchange or persistence were mocked. No issuer/callback/domain configuration of an installed environment was modified. Live production, future `auth.accord360cloud.com`, real-device passkeys and external-provider registrations were not exercised by this task.
