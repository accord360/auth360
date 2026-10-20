# Using this repository as a template

## Rename the starter

The template's generic identifiers have already been renamed for Auth360. The
current names are:

- Cargo packages: `auth360-api`, `auth360-shared`, and `auth360-hello-resource-server`; frontend packages are `@auth360/web` and `@auth360/api-client`
- Database and Compose names: `auth360` and `auth360_test`
- Container images: `auth360-api` and `auth360-web`

`auth360-shared` is imported as `shared` through a rename in each dependent
manifest (`shared = { package = "auth360-shared", ... }`), so source files say
`use shared::...` while the published package name stays namespaced. If you fork
this for another product, rename the packages and keep that aliasing pattern —
it means the import sites do not change.

## Add a feature

A feature is a vertical slice. The order that keeps each boundary compiling:

1. Define handler-local API DTOs; use `packages/shared` only for cross-cutting transport contracts.
2. Add a forward-only migration in `apps/auth360-api/migrations`.
3. Implement the Axum route and SQLx query.
4. Annotate/export OpenAPI, regenerate `packages/api-client` using `vp run contracts:generate`, and add the server-only operation under `apps/auth360-web/src/server`.
5. Add the shared React feature and thin Start route, using shadcn Field, TanStack Form, Zod and Tailwind.

The Todo example the template shipped with has been removed; see
`openspec/changes/archive/` for that change.

## Keep the template small

For a mostly solo project, add abstractions in response to actual pressure:

- Start with concrete SQLx functions; add repository traits when there is a second backend or testing need.
- Start with one API crate; split services only when deployment or ownership requires it.
- Put only HTTP contract types in `shared`; do not turn it into a general dumping ground.
- Keep the Start SSR server as a focused BFF; domain rules remain in the API.
- Authentication is already decided here: management Users and Realm Users with server-side sessions, resolved per request. See [`management-authorization.md`](management-authorization.md).
- Put repeatable maintenance commands in the root `scripts/` directory as they emerge.
