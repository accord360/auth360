# Auth360 platform UI

TanStack Start SSR console for platform sign-in, personal/team workspaces,
five-role membership, invitations, Customer Identity provisioning and lifecycle.
Workforce Identity appears as coming soon. Shared presentation comes from
`@auth360/identity-core-ui`; platform types come from `@auth360/platform-api-client`.

Credential-bearing transport lives under `src/server`. OIDC callback, invitation
acceptance and one-time product password handoff use native server routes. Upstream
tokens stay in the API's encrypted storage; product administrator sessions remain
independent. The UI has no database or Docker connection.

Use `docker compose --profile apps up -d --build` for the configured local stack.
For host development, set `AUTH360_PLATFORM_UI_ENVIRONMENT=local`,
`AUTH360_PLATFORM_UI_ORIGIN=http://localhost:3000`,
`AUTH360_PLATFORM_API_URL=http://localhost:3001` and the installation's BFF key via
`AUTH360_PLATFORM_BFF_KEYS_FILE`. Run `vp run --filter @auth360/platform-ui dev`.
Production origins require HTTPS. Never place BFF keys in client-exposed variables.

Open the exact configured origin when previewing a production build locally.
For example, with `HOST=127.0.0.1` and `PORT=45211`, set
`AUTH360_PLATFORM_UI_ORIGIN=http://127.0.0.1:45211` and open that URL.
Using `localhost` instead produces HTTP 400 even on the public homepage.
Likewise, match `CUSTOMER_UI_PUBLIC_ORIGIN` to the Customer Identity preview
URL so same-origin preference submissions work.

Checks: `vp run --filter @auth360/platform-ui typecheck`, `vp run --filter
@auth360/platform-ui build`, and `vp run platform:contracts:check`.
See [infrastructure](../../infra/platform/README.md) and the
[acceptance record](../../openspec/changes/archive/2026-10-26-rebuild-auth360-platform/verification.md).

For the dedicated identity sign-in fixture, build both APIs and production UIs,
then select a disposable PostgreSQL container and its published port:

```sh
cargo build --locked -p auth360-api -p customer-identity-api-server --bin auth360-api --bin customer-identity-api
vp run --filter @auth360/customer-identity-ui build
vp run --filter @auth360/platform-ui build
CUSTOMER_TEST_POSTGRES_CONTAINER=<disposable-container> \
CUSTOMER_TEST_POSTGRES_PORT=<port> \
uv run scripts/test-platform-hosted-signin.py
```

Replace the two placeholders with the test container's actual values. The fixture
owns its local services and creates/drops only two randomly named fixture
databases. It exercises native signup, captured activation email, account help,
real OIDC through `/auth/start`, hosted login/consent, callback and `/workspaces`,
plus independent administrator access. It does not deploy or test a production
hostname. Set `PLATFORM_FIXTURE_SCREENSHOT` to an absolute output path to retain a
browser screenshot. See the [fixture runner](../../scripts/test-platform-hosted-signin.py).

`/` is the public landing page. It exposes only validated session status for Sign in/Open console links, without returning workspace data. `/workspaces`
is the signed-in workspace overview and the normal post-login destination.
The workspace shell fills one viewport (`100dvh`, with a `100vh` fallback), with
content scrolling inside it. Appearance lives in its existing header; there is
no additional global header above the shell. The landing page has its own public
navigation. Both use the shared appearance preference and Auth360 shield favicon.

Motion for React supplies brief content entrances and pointer/tap feedback. Content
is visible in initial SSR HTML; animations start only after hydration. The shared
MotionConfig follows reduced-motion preferences, and entrance effects are skipped
when reduced motion is enabled. Native invitation, credential and authentication
forms remain non-hydrated and do not load animation code.

Authenticated workspace routes share the platform dashboard shell. `/workspaces/guide` explains setup and product/platform authority boundaries; workspace pages show role-aware next steps from deployment status. Native invitation and handoff documents retain a static dashboard frame without hydration.

Production stylesheet smoke check: `python3 scripts/test-platform-ui-assets.py --built` after `vp run build:platform`. It starts and stops an isolated local production server and checks the SSR stylesheet URLs and MIME types.

Native cancellation and failure pages preserve the appearance cookie in initial
HTML, with the same stylesheet and favicon. Denied consent shows Sign-in cancelled
and clears the pending browser binding; it does not create a platform session.
Callback parameters and provider error descriptions are never reflected in HTML.

New platform sign-in requests ask Customer Identity for `prompt=login`, so a
retained directory browser session does not skip the login screen after platform
logout. External-provider sessions (for example Google) remain independent.

The hosted customer page identifies **Sign in to Auth360 platform** from trusted
identity context and keeps account creation and supported recovery within that
customer flow. Its brand mark does not link to the identity-service landing page
or deployment administrator login. Missing display context receives a neutral
customer title. This presentation preserves the existing OIDC entry, callback and
post-login `/workspaces` destination; it does not change current hostnames or
issuer configuration. Product administrators still use their separate documented
entry and credentials. See the [hosted customer entry guidance](../customer-identity-ui/README.md).

Deployment console links use the API's persisted `ui_origin` and `ui_base_path`, preserving local Compose mounts and public Kubernetes identities. Public delivery is documented in the [k0s runbook](../../infra/kubernetes/README.md).

Public platform authentication uses `__Host-` cookies and rejects legacy
unprefixed production cookies. Customer consoles use isolated per-deployment
subdomains; their requests fail the platform's exact-origin mutation gate. All
mutation bodies are capped at 64 KiB with a ten-second total read deadline.

The public example platform origin is `https://auth360cloud.com`. Its
`/auth/start` and `/auth/callback` are platform routes that redirect through the
independent `https://login.auth360cloud.com` identity UI and
`https://login-api.auth360cloud.com` issuer/API; no identity application is
mounted under the platform `/auth` path. Customer consoles are separate
`<deployment-uuid>.customer.auth360cloud.com` origins. Live DNS/TLS activation
is not implied by the configuration example.

Kubernetes health checks use exact GET `/health/live` and `/health/ready` routes
without the public browser-origin requirement. Liveness checks the UI process;
readiness checks the configured platform API with a bounded timeout and no
credentials. All browser and mutation routes retain the exact-origin gate.

When TLS terminates at a trusted ingress, set
`AUTH360_PLATFORM_UI_TRUST_PROXY=true` only with network policy restricting UI
traffic to that ingress and ingress overwriting `X-Forwarded-Proto`. This opt-in
normalizes HTTP requests only for the exact configured public host with a single
`https` forwarded protocol. Other hosts and browser mutation origins stay blocked.
The default does not trust forwarded headers.

## First server and allowance

Your Personal workspace is created automatically. Additional workspace creation is
currently unavailable; existing teams and invitation semantics are preserved.
Workspace discovery and `/workspaces/$workspaceId/new` load authoritative allowance
and provisioning context through the BFF. Review the server name, independent product
administrator and allowance before explicit Create. Kubernetes uses managed-service
copy; local developer guidance is shown only for Compose. Missing metadata blocks
new creation and offers refresh. Existing pages use each server's persisted backend.

An interrupted create stores only its non-secret payload/request key in tab-scoped
storage and locks editing until the original request is resolved. Successful acceptance
focuses that server's status. No initial password enters this state: the native
handoff stays separate, no-store and one-time, within 15 minutes of readiness. Product
login/password change, directory creation and application registration happen in the
independent product console. Runtime ready never certifies OAuth setup.

See [account allowance and upgrade guidance](../../docs/platform-server-entitlements.md)
for authoritative scope, retained states and operator configuration. Paid server
allowance does not enable additional workspaces.

## Display language

The maintained UI supports English and हिन्दी. The homepage language selector sits beside Appearance in the header and applies a selection immediately, saving the display preference and retaining the current route. On narrow screens these controls share a second header row below the brand and sign-in link. Otherwise supported browser language preferences apply. Authentication routes and user data remain unchanged. Native credential pages retain their explicit language preference form. See [localization guidance](../../packages/auth360-ui-localization/README.md) for catalog and verification details.

The public homepage and workspace header use Accord360 UI's shared LanguageSwitcher,
through Auth360's locale preference adapter. English/हिन्दी changes save immediately,
retain the current route and survive reload; native POST fallback remains available
without JavaScript. The compact outlined control keeps one inset arrow beside the
translate icon. Narrow console headers wrap their actions below the breadcrumb.
Native platform invitation/handoff/logout/status documents do not expose language
selectors; they render in the saved request language.

The versioned local Accord360 UI archive is recorded in [vendor provenance](../../vendor/README.md).
Only the language control is adopted; the existing shared UI imports remain in use.

## Interrupted administrator setup

The platform’s native initial password handoff links to that server’s administrator
sign-in and **Recover administrator access**, using the authorized deployment’s
persisted `ui_origin` and `ui_base_path` (including local Compose mounts). With a
saved password, sign in and complete any required rotation. An unavailable handoff
is never redisplayed or regenerated over an initialized server.

Recovery uses the independent `/admin/recovery` native form and the product
administrator email address. An eligible active administrator can use its one-time
email proof even before initial rotation. Completion sets a fresh password, satisfies
rotation, revokes old sessions and proofs, and requires a separate sign-in.
Responses do not disclose account existence; platform membership grants no product
session or reset authority. Mail delivery must be configured and the intended
administrator must control the inbox. Otherwise contact that server’s operator for
the [offline recovery procedure](../customer-identity-api/README.md#offline-administrator-recovery),
with identity verification outside platform workspace membership.

### Creation request recovery

A possible-commit failure retains the same tab-scoped payload/key across reload and offers Resume same request. A confirmed payload conflict preserves that intent, links to existing servers and requires an explicit Start a new request choice before editing with a fresh key. Clearing that tab intent neither cancels an earlier server nor bypasses account allowance. Conflict handling uses a bounded result flag, independent of translated message text.
