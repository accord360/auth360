> Legacy console preserved during the Auth360 platform rebuild. Run `vp run dev:legacy:web`.

# Auth360 web console

TanStack Start with React, TypeScript and SSR, built with Vite+. The Node server
renders the console and provides a server-only backend-for-frontend (BFF).
Authentication, authorization, OAuth and persistence remain in the
[Rust API](../auth360-api-old/README.md).

## Run locally

From the repository root, install the pinned Node/pnpm workspace through `vp`,
configure the app, and start the API using its README:

```sh
vp install --frozen-lockfile
cp apps/auth360-web-old/.env.example apps/auth360-web-old/.env
vp dev
```

Open `http://127.0.0.1:3002`. Keep that origin consistent with the API's
`AUTH360_PUBLIC_UI_ORIGIN`. The app-local environment file supplies development
configuration; production supplies configuration to the Node process at runtime.

| Setting | Meaning |
| --- | --- |
| `API_URL` | Private API base URL; never a browser build variable |
| `AUTH360_UI_ACCESS_MODE` | `management` for API mode `managed`; `standalone` for API mode `standalone` |
| `AUTH360_PUBLIC_UI_ORIGIN` | Trusted public console origin |
| `AUTH360_UI_SECURE_COOKIES` | `true` for HTTPS; local loopback development may use `false` |
| `AUTH360_UI_STANDALONE_REALM_ID` | Required resolved Realm ID in standalone mode |
| `ENVIRONMENT` | Runtime environment; use `local` for development |

The full settings and readiness rules are in
[development](../../docs/development.md#development-loop) and
[deployment](../../docs/deployment.md). Compose serves managed web traffic on
port 3000 and standalone web traffic on port 3010.

## Extend the console

- Thin file routes in `src/routes` load shared management/Realm features from
  `src/features`. The API owns permission decisions.
- Console home and resource pages use the full-width `ConsoleShell`, with sidebar
  context selectors, a responsive navigation dialog, an account menu and shared
  breadcrumbs at the top left of the main content area, with appearance and account
  controls in the shadcn inset Sidebar footer. Breadcrumb names come from authorized route-loader data;
  resource identifiers from the URL are never used as display names.
- Tenant/Realm, management User/Group/Role/Resource Set, and Realm User/Group/Role/Client/Resource Server/Scope directories use URL-backed server-paginated tables and
  dedicated new/edit routes with shared resource-specific forms. Editor loaders
  block stale reloads before mounting a draft; forms retain their original revision
  and provide explicit discard/reload recovery for conflicts.
- Use shadcn controls and `Field` compositions for every visible form field,
  TanStack Form + Zod for interactive forms, Tailwind semantic tokens and Lucide.
- Keep API calls and credentials in `src/server`. Loaders expose safe display
  projections. Recovery, verification and hosted-auth forms remain native,
  non-hydrated documents.
- Shared console UI state uses a Zustand store created per router instance. Only
  validated device preferences persist; active Realm keys include user and Tenant,
  and authorized Realm choices validate restored selections. Sidebar links use
  router navigation to retain state without a full document reload. The inline
  bootstrap applies width/palette presentation before paint; select controls render
  explicit labels in SSR. A bounded, user-bound HttpOnly context preference cookie
  lets SSR restore authorized Realm selection on management pages. It grants no
  authority; the API validates every restored selection.
- Keep router/query state request-scoped and cancel/clear prior-context state
  before switching Tenant or Realm.
- Theme tokens live in `src/styles/app.css`; pre-paint preferences live in
  `src/lib/theme.ts`. Preserve both modes and all four palettes.

Use generated declarations from
[`@auth360/api-client`](../../packages/api-client/README.md) in typed server-side
API calls. Never import Rust implementation code or connect the web app to SQL.

## Verify and build

Run from the repository root:

```sh
vp check
vp run typecheck
vp test run
vp run contracts:check
vp build
```

Vitest/React Testing Library cover unit and component behavior; Playwright covers
production SSR journeys. For both deployment modes with isolated real-API fixtures:

```sh
DATABASE_URL=postgres://postgres:postgres@localhost:5432/postgres \
  uv run scripts/web-browser-journey.py --verify-build-secrets
```

This requires a local PostgreSQL role with `CREATEDB`; the runner creates and
removes its own fixture databases. See [development](../../docs/development.md#production-browser-verification)
for browser prerequisites and [migration evidence](../../docs/migrations/verification.md)
for recorded coverage. Existing evidence is separate from checks run for a new change.

The production build produces `.output/server/index.mjs` and browser assets.
With production runtime configuration supplied, start it from the root with
`vp run --filter @auth360/web-old start`, or build its container:

```sh
docker build -f apps/auth360-web-old/Dockerfile -t auth360-web .
```

See [deployment](../../docs/deployment.md) for TLS, origins, secure cookies,
readiness and graceful shutdown. Production rollout is tracked in the
[rollout checklist](../../docs/migrations/production-rollout.md).

Scopes belong to Resource Servers and link to dedicated pages. Management membership
creation uses a separate invitation page; account signup retains Tenant creation.
Built-in Roles/Resource Sets are read-only. Relationship actions use focused shadcn
dialogs, and successful saves show transient confirmations. Both runtime modes
share the same Realm feature components and API authorization.

The console and Tenant/Realm overviews show live resource summaries and activity.
The header notification bell links to a persistent inbox, and the account menu
opens My Sessions. Realm User detail pages contain their authorized sessions and
confirmed revocation controls. Initial metadata is SSR-rendered; visible consoles
refresh at 30-second intervals. See [console operations](../../docs/console-operations.md).

Session revocation is enforced by the API across refresh, introspection and
UserInfo. The console session controls keep their existing contracts; lifecycle
cleanup and its aggregate progress are operator-only. See the [identity lifecycle
runbook](../../docs/runbooks/identity-lifecycle.md).

## Keys and credentials

Realm overview links to the shared **Keys and Credentials** directory. Metadata is
SSR-rendered; credential creation and replacement use native, non-hydrated forms.
See the [custody runbook](../../docs/production-custody.md) for backend setup and access.

## Federated account pages

`src/server/federation.server.tsx` serves native provider administration, upstream
callbacks and account security. Credentials and session handles never enter Start
loaders. Management login and Realm hosted login offer external providers; the
console and hosted account pages show independent password-setup reminders. See
[federated authentication](../../docs/federated-authentication.md) for setup and policy.

### Guided Realm setup and audit history

Realm Overview presents the setup guide and readiness checks. Realm settings
owns token/security policy and connection details; Tenant settings links
administrative membership, groups, roles and resource-set configuration. Sign-in providers live in the Realm sidebar and console layout. Provider
setup explains registration, the exact callback, credentials and account policy.
Tenant and Realm audit logs have dedicated `/audit-logs` pages with 25-event cursor
pagination; overview pages display summaries and a link instead of audit tables.
Directory filters use a compact responsive layout, with explicit Details actions
and resource-specific metadata columns. Tenant/Realm selectors stay above the
scrolling sidebar navigation.

### Realm resource deletion

Both deployment modes expose authorized Delete actions for Realm users, clients,
groups, roles and resource servers. Confirmation names the asset; dependency
conflicts preserve it and guide administrators to the assignments to remove.

See [deletion, retention and rollout](../../docs/runbooks/identity-lifecycle.md#console-deletion-and-retention)
for retirement semantics, token expiry and rollback constraints.

Shared shadcn primitives and theme tokens live in
[identity-core-ui](../../packages/identity-core-ui/README.md).
This app's `components.json` routes shared additions there. Local components retain
product workflows, router integration and preference/session persistence.
