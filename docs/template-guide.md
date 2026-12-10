> Historical Realm references below describe retired applications. For maintained setup, use the root README and current app guides; paths to retired apps are records, not runnable instructions.

# Using this repository as a template

## Rename the starter

The template's generic identifiers have already been renamed for Auth360. The
current names are:

- Cargo packages: `auth360-api-old` and `auth360-hello-resource-server`; frontend packages are `@auth360/web-old` and `@auth360/api-client`
- Database and Compose names: `auth360` and `auth360_test`
- Container images: `auth360-api-old` and `auth360-web`

The API owns Rust contracts under `apps/auth360-api-old/src/contracts`, while
handler-specific DTOs stay beside their handlers. The independent example
communicates over HTTP and verifies JWTs without importing API implementation
code. The web app consumes generated TypeScript from `packages/api-client`.

## Add a feature

A feature is a vertical slice. The order that keeps each boundary compiling:

1. Define handler-local API DTOs; use API-owned `src/contracts` modules for cross-cutting definitions.
2. Add a forward-only migration in `apps/auth360-api-old/migrations`.
3. Implement the Axum route and SQLx query.
4. Annotate/export OpenAPI, regenerate `packages/api-client` using `vp run contracts:generate`, and add the server-only operation under `apps/auth360-web-old/src/server`.
5. Add the shared React feature and thin Start route, using shadcn Field, TanStack Form, Zod and Tailwind.

The Todo example the template shipped with has been removed; see
`openspec/changes/archive/` for that change.

## Document each app and package

Each application and package has a `README.md` describing its purpose, ownership,
setup/configuration, root-relative commands and relevant checks. Keep the
[app index](../apps/README.md), [package index](../packages/README.md) and
[root README](../README.md) linked to these entry points. Put detailed shared
procedures in [docs](README.md) and link to them instead of copying settings
and migration history into every README.

## Keep the template small

For a mostly solo project, add abstractions in response to actual pressure:

- Start with concrete SQLx functions; add repository traits when there is a second backend or testing need.
- Start with one API crate; split services only when deployment or ownership requires it.
- Keep handler-specific DTOs local and cross-cutting definitions in API contracts modules.
- Keep the Start SSR server as a focused BFF; domain rules remain in the API.
- Authentication is already decided here: management Users and Realm Users with server-side sessions, resolved per request. See [`management-authorization.md`](management-authorization.md).
- Put repeatable maintenance commands in the root `scripts/` directory as they emerge.
