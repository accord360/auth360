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

Checks: `vp run --filter @auth360/platform-ui typecheck`, `vp run --filter
@auth360/platform-ui build`, and `vp run platform:contracts:check`.
See [infrastructure](../../infra/platform/README.md) and the
[acceptance record](../../openspec/changes/archive/2026-10-26-rebuild-auth360-platform/verification.md).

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
