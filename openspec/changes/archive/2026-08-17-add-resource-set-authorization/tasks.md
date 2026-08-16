## 1. Preconditions and Mapping

- [x] 1.1 Confirm `add-workspace-groups` is archived and synced, so `workspace_groups` and `workspace_group_members` exist and a role can be granted to a Group.
- [x] 1.2 Define the compositions for the two new built-in roles, `client_admin` and `group_admin`, from existing canonical codes, and verify the seven already-seeded roles need no change. No new permission codes are required: `user:*` and `role:*` came with unified identity, `group:*` with `add-workspace-groups`.
- [x] 1.3 Define the single-target to resource-set mapping and add fixtures covering Workspace, Realm, Client, and platform targets, duplicate single-binding sets, and disabled resources.

## 2. Shared Contracts

- [x] 2.1 Add resource set, resource-set binding, custom role, and Group role assignment DTOs and identifiers to `packages/shared`.
- [x] 2.2 Replace the single-target role assignment contract with the resource-set shape and mark the break explicitly.
- [x] 2.3 Add parsing and validation tests for binding selector combinations and resource-set contracts without adding API, SQLx, or Dioxus dependencies. No permission codes are added, so there are none to cover.

## 3. Forward-Only Schema

- [x] 3.1 Add `workspace_resource_sets` and `workspace_resource_set_bindings` with the selector and target-type CHECK constraints.
- [x] 3.2 Add `resource_set_id` to `workspace_user_role_assignments` and add `workspace_group_role_assignments` with composite same-Workspace foreign keys.
- [x] 3.3 Add nullable `workspace_id` plus `UNIQUE (workspace_id, code)` to `management_roles` so custom roles are Workspace-owned.
- [x] 3.4 Seed `client_admin` and `group_admin` and one built-in Workspace-wide resource set per Workspace. Seed no permission codes; they all already exist.
- [x] 3.5 Backfill existing single-target assignments into deduplicated single-binding resource sets and emit bounded parity counts without leaking identifiers.
- [x] 3.6 Add SQLx migration tests for cross-Workspace rejection, binding CHECK coverage, deduplication, and retry safety.

## 4. Resource-Set Authorization

- [x] 4.1 Implement resource set and binding repositories and routes, including `exact` and `all` selectors.
- [x] 4.2 Implement role assignment to Workspace Users and Groups over a resource set, replacing the single-target path.
- [x] 4.3 Implement effective-permission resolution as the union of direct and Group-derived assignments over resolved resources, with Workspace predicates on every branch.
- [x] 4.4 Implement Workspace-defined custom roles and reject any composition or assignment exceeding the acting administrator's own permissions, verified inside the mutation transaction.
- [x] 4.5 Verify per-User effective `(permission, resource)` parity between the single-target and resource-set paths and gate enabling new reads on equality.
- [x] 4.6 Advance authorization revisions on binding, assignment, role, Group membership, and Group status changes so stale contexts fail closed.
- [x] 4.7 Add database-backed authorization tests for kind-wide sets, newly created resources entering an `all` set, revoked Group roles, overlapping assignments, self-escalation attempts, and built-in role immutability.
- [x] 4.8 Drop the single-target `target_type`, `realm_id`, and `client_id` columns from role assignments in a later forward-only migration once parity holds.

## 5. Independence from Client Access

- [x] 5.1 Prove an administration role over a Client confers no ability to authenticate to it, and a Client assignment confers no management permission, with tests in both directions.
- [x] 5.2 Prove a Group that grants Client access grants no management permission, and a Group holding an administration role grants no Client access.

## 6. Console BFF and Dioxus UI

- [x] 6.1 Add resource set management and show the resolved resource list before a role assignment is submitted.
- [x] 6.2 Add role assignment to Groups using controls distinct from Client assignment. Roles and resource sets live on their own page reached from Workspace navigation; the resource-set feature reaches no Client-assignment server function at all, asserted by test.
- [x] 6.3 State plainly where an `all` selector is chosen that the set will widen to cover resources created later.
- [x] 6.4 Validate both the Dioxus server build and the `wasm32-unknown-unknown` web build after each contract change.
- [x] 6.5 Add BFF and component tests proving no secret or management token reaches SSR, hydration, URLs, storage, logs, or raw inspectors in the new views.

## 7. Documentation

- [x] 7.1 Document resource sets, custom roles, and the built-in catalog. No separate management-authorization or database document exists; the material went into `docs/architecture.md` beside Workspace Groups.
- [x] 7.2 Document that an `all` selector widens with newly created resources, and the revocation semantics for role assignments held through a Group.

## 8. Validation and Acceptance

- [x] 8.1 Run `cargo fmt --all --check`, strict locked Clippy for API and shared, and both UI feature builds.
- [x] 8.2 Run PostgreSQL-backed SQLx tests for resource sets, role resolution, parity, and custom roles.
- [x] 8.3 Measure effective-permission resolution under a Workspace with many Groups, sets, and assignments and confirm the indexes carry it. Measured at 2,000 role assignments, 200 resource sets and bindings, 500 Users, 50 Realms, and 500 Clients: 0.051 ms, 6 buffer hits, assignment lookup served by `workspace_user_role_assignments_active_set_uq`. The binding table is scanned sequentially at this size, which is the planner choosing correctly for 200 rows — the join key `resource_set_id` already leads `workspace_resource_set_bindings_set_idx`, so no further index was added.
- [x] 8.4 Extend `scripts/unified-identity-journeys.sh` with resource-set creation, resolution, built-in immutability, custom-role composition and refusal, and role assignment over a set. 59 checks pass.
- [x] 8.5 Extend `scripts/unified-identity-security-checks.sh` with custom-role self-escalation, non-persistence of a refused role, non-disclosing refusal, and foreign resource-set isolation. 29 checks pass.
- [x] 8.6 Run `openspec validate add-resource-set-authorization --strict`, reconcile every failure, and record any environment-dependent skipped validation honestly.
