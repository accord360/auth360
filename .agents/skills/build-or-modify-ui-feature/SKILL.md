---
name: build-or-modify-ui-feature
description: Build or modify Auth360 web console routes, shared React features, forms and styling in TanStack Start SSR.
---

# Build or modify a web UI feature

Select the owning app: `apps/auth360-ui` for the platform,
`apps/customer-identity-ui` for the independent product, or
`apps/auth360-web-old` for legacy Realm behavior. Read that app’s README first.
Thin routes in `src/routes` resolve loaders into shared
Realm or management features in `src/features`. Preserve the same Realm behavior
under managed and standalone prefixes; API authorization remains authoritative.

- Use shadcn controls, Tailwind semantic tokens and Lucide icons.
- Every visible field uses shadcn Field with FieldLabel/FieldDescription/FieldError
  as appropriate. Interactive forms
  use TanStack Form + Zod. Revalidate server-function input. Do not use React Hook Form.
- Preserve SSR and hydration: browser APIs belong in effects/event handlers or
  the validated pre-paint theme bootstrap, never unguarded server rendering.
- Keep credentials and API execution under `src/server`; loaders return safe
  display projections. Recovery, verification and hosted-auth documents remain
  native, non-hydrated server forms. Never hydrate secret-bearing API responses.
- Use request-scoped router/QueryClient state and context-aware keys. Unmount
  prior forms/transient values before context navigation; clear/cancel caches.
- Use shared CopyValue for permitted transferable data and one-time credentials;
  existing credentials cannot be retrieved. Generate integration examples from
  public metadata using safe encoding rather than executable interpolation.
- Theme tokens are in `src/styles/app.css`; validated pre-paint preferences in
  `src/lib/theme.ts`. Preserve both modes and all four palettes.

Run `vp dev` from the root (default port 3002), or use `vp dev --host 127.0.0.1
--port <free-port>` in the app directory for an isolated task-owned instance.
Use `vp check`, `vp run typecheck`, `vp test run` and a production-built browser
check for affected behavior. The full real-API harness is documented in
`docs/migrations/ui-migration.md`; never use customer databases as test fixtures.
Update the web README and relevant docs when configuration, setup or user flows
change. For new behavior, follow the repository OpenSpec workflow first.
