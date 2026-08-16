## 1. Confirm No Consumer

- [x] 1.1 Sweep the repository for `Todo`, `CreateTodo`, `todos`, and `/api/todos` references outside the files this change removes, and confirm each remaining hit is scaffolding rather than a dependency.
- [x] 1.2 Confirm the console and BFF carry no Todo route, server function, or component before removing the shared contracts.

## 2. API

- [x] 2.1 Remove the `/api/todos`, `/api/todos/{id}/toggle`, and `/api/todos/{id}` routes from the router in `apps/auth360-api/src/lib.rs`.
- [x] 2.2 Remove the `list_todos`, `create_todo`, `toggle_todo`, and `delete_todo` handlers and the `TodoRow` row type with its `From` conversion.
- [x] 2.3 Remove the now-unused `shared::{CreateTodo, Todo}` import and any error variant that existed only for Todo handlers.
- [x] 2.4 Remove Todo-specific API tests. There were none; the scaffolding shipped untested, which is part of why it survived this long.

## 3. Shared Contracts

- [x] 3.1 Remove the `Todo` and `CreateTodo` types from `packages/shared/src/lib.rs` and any tests covering their serialization.

## 4. Forward-Only Migration

- [x] 4.1 Add a new migration dropping the `todos` table, leaving `20260807000001_create_todos.sql` unedited so the history stays forward-only.
- [x] 4.2 Add a migration test asserting `todos` is absent after the migration runs and that no query references it.

## 5. Documentation

- [x] 5.1 Remove Todo examples from architecture, development, and API documentation, replacing them with an Auth360 capability where an example is still useful.
- [x] 5.2 Remove Todo entries from environment examples, Compose files, and seeded fixtures if any reference the routes. None did. `tests/unified_identity_legacy_fixture.rs` still applies `20260807000001_create_todos.sql` by name while replaying the pre-unification schema, which is correct and left alone.

## 6. Validation and Acceptance

- [x] 6.1 Run `cargo fmt --all --check`, strict locked Clippy for API and shared, and both Dioxus feature builds.
- [x] 6.2 Run PostgreSQL-backed SQLx tests including the new drop migration.
- [x] 6.3 Confirm the running API returns 404 for every retired `/api/todos` path.
- [x] 6.4 Run `openspec validate retire-todo-scaffolding --strict`, reconcile every failure, and record any environment-dependent skipped validation honestly.
- [x] 6.5 Archive the change and remove `openspec/specs/todo-management` when the deltas are synced.
