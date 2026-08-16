## 1. Preconditions and Mapping

- [ ] 1.1 Confirm `unify-workspace-users-and-app-assignments` is archived and its deltas are synced into `openspec/specs`, so the Workspace User, role-assignment, and Client-assignment relations this change extends exist.
- [ ] 1.2 Define the built-in role catalog and its exact permission composition, and the new `group:*`, `user:*`, and `role:*` permission codes, with tests.
- [ ] 1.3 Define the single-target to resource-set mapping and add fixtures covering Workspace, Realm, Client, and platform targets, duplicate single-binding sets, and disabled resources.

## 2. Shared Contracts

- [ ] 2.1 Add Group, Group membership, resource set, resource-set binding, custom role, and Group role assignment DTOs and identifiers to `packages/shared`.
- [ ] 2.2 Replace the single-target role assignment contract with the resource-set shape and mark the break explicitly.
- [ ] 2.3 Add parsing and validation tests for the new permission codes and binding selector combinations without adding API, SQLx, or Dioxus dependencies.

## 3. Forward-Only Schema

- [ ] 3.1 Add `workspace_groups` and `workspace_group_members` with composite same-Workspace foreign keys, slug uniqueness, lifecycle, and revision.
- [ ] 3.2 Add `client_group_assignments` with lifecycle, revision, metadata, and same-Workspace composite foreign keys.
- [ ] 3.3 Add `workspace_resource_sets` and `workspace_resource_set_bindings` with the selector and target-type CHECK constraints.
- [ ] 3.4 Add `resource_set_id` to `workspace_user_role_assignments`, add `workspace_group_role_assignments`, and add nullable `workspace_id` plus `UNIQUE (workspace_id, code)` to `management_roles`.
- [ ] 3.5 Seed the new permission codes, the built-in role catalog, and one built-in Workspace-wide resource set per Workspace.
- [ ] 3.6 Backfill existing single-target assignments into deduplicated single-binding resource sets and emit bounded parity counts without leaking identifiers.
- [ ] 3.7 Add SQLx migration tests for cross-Workspace rejection, slug uniqueness, binding CHECK coverage, deduplication, and retry safety.

## 4. Group Directory API

- [ ] 4.1 Implement Group collection, detail, create, update, disable, and enable repositories and Workspace-scoped routes with optimistic revisions.
- [ ] 4.2 Implement membership add and remove with authorization, attribution, idempotent re-add, and revision advancement.
- [ ] 4.3 Implement Group Client assignment list, create, and revoke with audit evidence.
- [ ] 4.4 Reject every cross-Workspace Group, member, and assignment reference with non-disclosing responses.
- [ ] 4.5 Add API and PostgreSQL tests for foreign Groups, disabled Groups, duplicate membership, concurrent membership changes, and non-disclosing denials.

## 5. Resource-Set Authorization

- [ ] 5.1 Implement resource set and binding repositories and routes, including `exact` and `all` selectors.
- [ ] 5.2 Implement role assignment to Workspace Users and Groups over a resource set, replacing the single-target path.
- [ ] 5.3 Implement effective-permission resolution as the union of direct and Group-derived assignments over resolved resources, with Workspace predicates on every branch.
- [ ] 5.4 Implement Workspace-defined custom roles and reject any composition or assignment exceeding the acting administrator's own permissions, verified inside the mutation transaction.
- [ ] 5.5 Verify per-User effective `(permission, resource)` parity between the single-target and resource-set paths and gate enabling new reads on equality.
- [ ] 5.6 Advance authorization revisions on membership, Group status, binding, assignment, and role changes so stale contexts fail closed.
- [ ] 5.7 Add database-backed authorization tests for kind-wide sets, newly created resources entering an `all` set, revoked Group roles, overlapping assignments, self-escalation attempts, and built-in role immutability.
- [ ] 5.8 Drop the single-target `target_type`, `realm_id`, and `client_id` columns from role assignments in a later forward-only migration once parity holds.

## 6. Client Access Resolution

- [ ] 6.1 Extend the Client access resolver to a union of direct assignment and active membership of an actively assigned Group, preserving every existing status and Workspace predicate.
- [ ] 6.2 Create or resolve the Realm subject inside the authorizing transaction for Group-derived access, converging concurrent first authorizations on one subject.
- [ ] 6.3 Distinguish direct from Group-derived access in assignment listings and name the conferring Group.
- [ ] 6.4 Prove management roles and Client access remain independent in both directions with tests.
- [ ] 6.5 Add tests for membership removal, Group disablement, Group assignment revocation with a surviving direct assignment, and concurrent subject creation.

## 7. Console BFF and Dioxus UI

- [ ] 7.1 Add Group collection and detail views with membership management and lifecycle controls.
- [ ] 7.2 Add resource set management and show the resolved resource list before a role assignment is submitted.
- [ ] 7.3 Add role assignment to Groups using controls distinct from Client assignment.
- [ ] 7.4 Show inherited Client access with its conferring Group and direct revocation to the correct target.
- [ ] 7.5 Validate both the Dioxus server build and the `wasm32-unknown-unknown` web build after each contract change.
- [ ] 7.6 Add BFF and component tests proving no secret or management token reaches SSR, hydration, URLs, storage, logs, or raw inspectors in the new views.

## 8. Documentation

- [ ] 8.1 Document Groups, resource sets, custom roles, and the built-in catalog in the management authorization and database documents.
- [ ] 8.2 Document that an `all` selector widens with newly created resources, and the revocation semantics for inherited access.

## 9. Validation and Acceptance

- [ ] 9.1 Run `cargo fmt --all --check`, strict locked Clippy for API and shared, and both UI feature builds.
- [ ] 9.2 Run PostgreSQL-backed SQLx tests for Groups, membership, resource sets, role resolution, parity, and Client access.
- [ ] 9.3 Measure the access resolver under a Workspace with many Groups and assignments and confirm the indexes carry it.
- [ ] 9.4 Run browser journeys on API port 3001 and UI port 3000 for Group creation, membership change, Group Client assignment, inherited access gain and loss, resource-set role assignment, and revocation.
- [ ] 9.5 Run security tests for cross-Workspace access, self-escalation through custom roles, stale revisions after membership change, and non-disclosing denials.
- [ ] 9.6 Run `openspec validate add-workspace-groups-and-resource-set-roles --strict`, reconcile every failure, and record any environment-dependent skipped validation honestly.
