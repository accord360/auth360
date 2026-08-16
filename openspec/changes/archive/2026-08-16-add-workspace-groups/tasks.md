## 1. Preconditions

- [x] 1.1 Confirm `unify-workspace-users-and-app-assignments` is archived and synced, so `workspace_users`, `client_user_assignments`, and `realm_user_subjects` exist in `openspec/specs` and in the schema.
- [x] 1.2 Define the `group:read` and `group:write` permission codes and confirm they satisfy the existing `management_permission_definitions.code` pattern, with tests.

## 2. Shared Contracts

- [x] 2.1 Add Group, Group membership, and Group Client assignment DTOs and identifiers to `packages/shared`.
- [x] 2.2 Extend the Client assignment listing contract to distinguish direct from Group-derived access and name the conferring Group.
- [x] 2.3 Add parsing and validation tests for the new permission codes without adding API, SQLx, or Dioxus dependencies.

## 3. Forward-Only Schema

- [x] 3.1 Add `workspace_groups` with `UNIQUE (workspace_id, id)`, slug/name uniqueness within a Workspace, lifecycle, and revision.
- [x] 3.2 Add `workspace_group_members` with composite same-Workspace foreign keys to both the Group and the Workspace User.
- [x] 3.3 Add `client_group_assignments` with lifecycle, revision, metadata, and composite same-Workspace foreign keys to the Group and the Client.
- [x] 3.4 Seed the `group:read` and `group:write` permission codes.
- [x] 3.5 Add SQLx migration tests proving cross-Workspace membership and cross-Workspace Group assignment are rejected by the schema rather than only by application code, plus name uniqueness and retry safety.

## 4. Group Directory API

- [x] 4.1 Implement Group collection, detail, create, update, disable, and enable repositories and Workspace-scoped routes with optimistic revisions.
- [x] 4.2 Implement membership add and remove with authorization, attribution, idempotent re-add, and revision advancement.
- [x] 4.3 Implement Group Client assignment list, create, and revoke with audit evidence.
- [x] 4.4 Reject every cross-Workspace Group, member, and assignment reference with non-disclosing responses.
- [x] 4.5 Add API and PostgreSQL tests for foreign Groups, disabled Groups, duplicate membership, concurrent membership changes, and non-disclosing denials.

## 5. Client Access Resolution

- [x] 5.1 Extend the Client access resolver to a union of direct assignment and active membership of an actively assigned Group, preserving every existing status, Realm, and Workspace predicate on both branches.
- [x] 5.2 Create or resolve the Realm subject inside the authorizing transaction for Group-derived access, converging concurrent first authorizations on one subject via the existing `UNIQUE (workspace_id, realm_id, workspace_user_id)`.
- [x] 5.3 Distinguish direct from Group-derived access in assignment listings and name the conferring Group.
- [x] 5.4 Advance authorization revisions on membership and Group status changes so stale contexts fail closed.
- [x] 5.5 Prove Groups confer no management permission in both directions with tests.
- [x] 5.6 Add tests for membership removal, Group disablement, Group assignment revocation with a surviving direct assignment, and concurrent subject creation.
- [x] 5.7 Measure the resolver under a Workspace with many Groups and members and confirm the indexes carry it. Measured at 20,000 memberships and 10,000 Group assignments: 0.045 ms, 8 shared buffer hits, three index scans and no sequential scan.

## 6. Console BFF and Dioxus UI

- [x] 6.1 Add Group collection and detail views with membership management and lifecycle controls.
- [x] 6.2 Show inherited Client access with its conferring Group, and direct revocation to the correct target rather than silently doing nothing.
- [x] 6.3 Keep Group controls visually and textually distinct from administration role controls.
- [x] 6.4 Validate both the Dioxus server build and the `wasm32-unknown-unknown` web build after each contract change.
- [x] 6.5 Add BFF and component tests proving no secret or management token reaches SSR, hydration, URLs, storage, logs, or raw inspectors in the new views.

## 7. Documentation

- [x] 7.1 Document Groups, membership, and Group-based Client access. There is no separate management-authorization or database document in this repository; the material went into the `Workspace Groups` section of `docs/architecture.md`, alongside the Realm identity plane it extends.
- [x] 7.2 Document the revocation semantics for inherited access, including that removing a direct assignment does not remove Group-derived access.

## 8. Validation and Acceptance

- [x] 8.1 Run `cargo fmt --all --check`, strict locked Clippy for API and shared, and both UI feature builds.
- [x] 8.2 Run PostgreSQL-backed SQLx tests for Groups, membership, Group assignment, and Client access resolution.
- [x] 8.3 Extend `scripts/unified-identity-journeys.sh` with Group creation, membership change, Group Client assignment, and inherited access gain and loss. 49 checks pass.
- [x] 8.4 Extend `scripts/unified-identity-security-checks.sh` with cross-Workspace Group access and non-disclosing denials. 23 checks pass.
- [x] 8.5 Run `openspec validate add-workspace-groups --strict`, reconcile every failure, and record any environment-dependent skipped validation honestly.
