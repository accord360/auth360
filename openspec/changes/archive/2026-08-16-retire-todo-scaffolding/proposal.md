## Why

`todo-management` is scaffolding from the project template. It entered the
repository in `43d4acf Initial commit`, before Auth360 had any identity
behavior, and nothing has depended on it since.

It is not inert. The API still mounts three unauthenticated routes —
`GET`/`POST /api/todos`, `PATCH /api/todos/{id}/toggle`, and
`DELETE /api/todos/{id}` — backed by a `todos` table and `Todo`/`CreateTodo`
contracts in `packages/shared`. An identity product should not ship anonymous
read-write endpoints over arbitrary user-supplied text, and the specification
baseline should not carry a capability that documents them as intended
behavior.

The UI no longer references Todos at all, so the console surface is already
gone; only the API, contracts, storage, and specification remain.

## What Changes

- **BREAKING** Remove the `/api/todos` routes and their handlers from the API.
- **BREAKING** Remove the `Todo` and `CreateTodo` contracts from
  `packages/shared`.
- Drop the `todos` table in a new forward-only migration, leaving the original
  `20260807000001_create_todos.sql` untouched.
- Retire the `todo-management` capability from `openspec/specs`.

The break is nominal: these endpoints are template scaffolding with no known
consumer, no authentication, and no reference from the console.

## Capabilities

### Modified Capabilities

- `todo-management`: Retired. Every requirement is removed with no
  replacement; the capability described template scaffolding rather than
  Auth360 behavior.

## Impact

- **Shared contracts:** remove `Todo` and `CreateTodo` from
  `packages/shared`. Any consumer outside this repository would break, and
  none is known to exist.
- **API/database:** remove three routes, their handlers, and the `TodoRow`
  row type from `apps/auth360-api/src/lib.rs`; add a forward-only migration
  dropping `todos`.
- **UI/BFF:** no change. The console already carries no Todo surface.
- **Risk:** low. The main risk is discovering an undocumented consumer after
  removal, which a repository-wide reference sweep before merge is enough to
  rule out.
