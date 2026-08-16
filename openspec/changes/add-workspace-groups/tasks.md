## 1. Preconditions

- [ ] 1.1 Confirm `unify-workspace-users-and-app-assignments` is archived and synced, so `workspace_users`, `client_user_assignments`, and `realm_user_subjects` exist in `openspec/specs` and in the schema.
- [ ] 1.2 Define the `group:read` and `group:write` permission codes and confirm they satisfy the existing `management_permission_definitions.code` pattern, with tests.

## 2. Shared Contracts

- [ ] 2.1 Add Group, Group membership, and Group Client assignment DTOs and identifiers to `packages/shared`.
- [ ] 2.2 Extend the Client assignment listing contract to distinguish direct from Group-derived access and name the conferring Group.
- [ ] 2.3 Add parsing and validation tests for the new permission codes without adding API, SQLx, or Dioxus dependencies.

## 3. Forward-Only Schema

- [ ] 3.1 Add `workspace_groups` with `UNIQUE (workspace_id, id)`, slug/name uniqueness within a Workspace, lifecycle, and revision.
- [ ] 3.2 Add `workspace_group_members` with composite same-Workspace foreign keys to both the Group and the Workspace User.
- [ ] 3.3 Add `client_group_assignments` with lifecycle, revision, metadata, and composite same-Workspace foreign keys to the Group and the Client.
- [ ] 3.4 Seed the `group:read` and `group:write` permission codes.
- [ ] 3.5 Add SQLx migration tests proving cross-Workspace membership and cross-Workspace Group assignment are rejected by the schema rather than only by application code, plus name uniqueness and retry safety.

## 4. Group Directory API

- [ ] 4.1 Implement Group collection, detail, create, update, disable, and enable repositories and Workspace-scoped routes with optimistic revisions.
- [ ] 4.2 Implement membership add and remove with authorization, attribution, idempotent re-add, and revision advancement.
- [ ] 4.3 Implement Group Client assignment list, create, and revoke with audit evidence.
- [ ] 4.4 Reject every cross-Workspace Group, member, and assignment reference with non-disclosing responses.
- [ ] 4.5 Add API and PostgreSQL tests for foreign Groups, disabled Groups, duplicate membership, concurrent membership changes, and non-disclosing denials.

## 5. Client Access Resolution

- [ ] 5.1 Extend the Client access resolver to a union of direct assignment and active membership of an actively assigned Group, preserving every existing status, Realm, and Workspace predicate on both branches.
- [ ] 5.2 Create or resolve the Realm subject inside the authorizing transaction for Group-derived access, converging concurrent first authorizations on one subject via the existing `UNIQUE (workspace_id, realm_id, workspace_user_id)`.
- [ ] 5.3 Distinguish direct from Group-derived access in assignment listings and name the conferring Group.
- [ ] 5.4 Advance authorization revisions on membership and Group status changes so stale contexts fail closed.
- [ ] 5.5 Prove Groups confer no management permission in both directions with tests.
- [ ] 5.6 Add tests for membership removal, Group disablement, Group assignment revocation with a surviving direct assignment, and concurrent subject creation.
- [ ] 5.7 Measure the resolver under a Workspace with many Groups and members and confirm the indexes carry it.

## 6. Console BFF and Dioxus UI

- [ ] 6.1 Add Group collection and detail views with membership management and lifecycle controls.
- [ ] 6.2 Show inherited Client access with its conferring Group, and direct revocation to the correct target rather than silently doing nothing.
- [ ] 6.3 Keep Group controls visually and textually distinct from administration role controls.
- [ ] 6.4 Validate both the Dioxus server build and the `wasm32-unknown-unknown` web build after each contract change.
- [ ] 6.5 Add BFF and component tests proving no secret or management token reaches SSR, hydration, URLs, storage, logs, or raw inspectors in the new views.

## 7. Documentation

- [ ] 7.1 Document Groups, membership, and Group-based Client access in the management authorization and database documents.
- [ ] 7.2 Document the revocation semantics for inherited access, including that removing a direct assignment does not remove Group-derived access.

## 8. Validation and Acceptance

- [ ] 8.1 Run `cargo fmt --all --check`, strict locked Clippy for API and shared, and both UI feature builds.
- [ ] 8.2 Run PostgreSQL-backed SQLx tests for Groups, membership, Group assignment, and Client access resolution.
- [ ] 8.3 Extend `scripts/unified-identity-journeys.sh` with Group creation, membership change, Group Client assignment, and inherited access gain and loss.
- [ ] 8.4 Extend `scripts/unified-identity-security-checks.sh` with cross-Workspace Group access and non-disclosing denials.
- [ ] 8.5 Run `openspec validate add-workspace-groups --strict`, reconcile every failure, and record any environment-dependent skipped validation honestly.
