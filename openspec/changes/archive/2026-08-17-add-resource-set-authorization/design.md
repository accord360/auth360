## Context

See `proposal.md` for motivation. After `add-workspace-groups`, Auth360 has Workspace Groups that bundle Users for Client access. Administration authority is still bound to exactly one resource through `workspace_user_role_assignments.realm_id` / `.client_id`, and Groups cannot hold roles at all.

This change is breaking in the role-assignment contract, because a single-target assignment has no faithful representation once targeting becomes set-based. It is separated from `add-workspace-groups` precisely so that break, and the parity gate it requires, do not hold up shipping Groups.

## Goals

- Express "administer these four Clients" as one assignment.
- Grant administration roles to Groups with the same targeting as Users.
- Let a Workspace define custom roles without exceeding the granting administrator's own permissions.
- Preserve the independence of administration from Client access in both directions.

## Non-Goals

- Changing how Client access resolves. That is `add-workspace-groups` and stays as it is.
- Cross-Workspace resource sets. A set and every resource it binds belong to one Workspace.

## Decisions

### 4. Replace single-target assignment with resource sets

```sql
CREATE TABLE workspace_resource_sets (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rsc\_%' ESCAPE '\'),
    workspace_id TEXT NOT NULL REFERENCES customer_workspaces(id) ON DELETE RESTRICT,
    name TEXT NOT NULL,
    description TEXT NULL,
    built_in BOOLEAN NOT NULL DEFAULT FALSE,
    revision BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (workspace_id, name),
    UNIQUE (workspace_id, id)
);

CREATE TABLE workspace_resource_set_bindings (
    id TEXT PRIMARY KEY CHECK (id LIKE 'rsb\_%' ESCAPE '\'),
    resource_set_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    target_type TEXT NOT NULL
        CHECK (target_type IN ('workspace', 'realm', 'client', 'group')),
    selector TEXT NOT NULL CHECK (selector IN ('exact', 'all')),
    realm_id TEXT NULL,
    client_id TEXT NULL,
    group_id TEXT NULL,
    FOREIGN KEY (workspace_id, resource_set_id)
        REFERENCES workspace_resource_sets(workspace_id, id) ON DELETE CASCADE,
    -- Each nameable resource is validated by a composite foreign key, so a binding cannot name a
    -- resource that does not exist or belongs to another Workspace.
    FOREIGN KEY (workspace_id, realm_id) REFERENCES realms(workspace_id, id),
    FOREIGN KEY (workspace_id, realm_id, client_id)
        REFERENCES oauth_clients(workspace_id, realm_id, id),
    FOREIGN KEY (workspace_id, group_id) REFERENCES workspace_groups(workspace_id, id),
    CHECK (
        (selector = 'all' AND realm_id IS NULL AND client_id IS NULL AND group_id IS NULL)
        OR (selector = 'exact' AND target_type = 'realm'
            AND realm_id IS NOT NULL AND client_id IS NULL AND group_id IS NULL)
        OR (selector = 'exact' AND target_type = 'client'
            AND realm_id IS NOT NULL AND client_id IS NOT NULL AND group_id IS NULL)
        OR (selector = 'exact' AND target_type = 'group'
            AND group_id IS NOT NULL AND realm_id IS NULL AND client_id IS NULL)
    )
);
```

`workspace_user_role_assignments` gains `resource_set_id`; a new `workspace_group_role_assignments` mirrors it. After backfill, the single-target columns `target_type`, `realm_id`, and `client_id` are dropped from the assignment tables — targeting lives in the set.

A `selector = 'all'` binding resolves to current and future resources of its kind, which is what makes "Workspace administrator" expressible without re-editing the set as Realms are added. That also means adding a Realm can widen an existing grant, which is intended and must be stated in the console rather than discovered.

Alternative: allow a role assignment to carry many targets directly. Rejected because the collection would be duplicated per assignment and could not be named, reviewed, or edited in one place.

### 5. Backfill single targets into single-binding sets

Each existing assignment maps to one resource set:

- `target_type = 'workspace'` maps to the built-in Workspace-wide set with `selector = 'all'` bindings.
- `target_type = 'realm'` or `'client'` maps to a generated set with one `exact` binding.
- `target_type = 'platform'` is preserved unchanged; the reserved platform Workspace remains the only source of platform-target assignments and does not gain resource sets.

Identical single-binding sets are deduplicated by content so the backfill does not create one set per assignment.

The gate on enabling resource-set reads is an effective-permission parity check: for every Workspace User, the set of `(permission, resource)` pairs resolved by the old single-target path and the new resource-set path must be equal. This reuses the parity approach already established for the permission-code mapping rather than inventing a second one.

### 6. Bound custom roles by the assigner's authority

`management_roles` gains `workspace_id TEXT NULL` — `NULL` for built-in roles, `NOT NULL` for custom — with `UNIQUE (workspace_id, code)` replacing the global unique code. Creating or assigning a custom role requires the acting administrator to already hold every permission the role carries over the target resource set, checked inside the mutation transaction. Without that rule a Group administrator could compose a role granting Realm write and assign it to itself.

The built-in catalog is extended, not replaced. `management_roles` already carries seven built-in roles — `platform_administrator`, `workspace_owner`, `realm_administrator`, `security_administrator`, `developer`, `agent_operator`, and `auditor` — and the earlier draft of this change proposed `workspace_admin`, `realm_admin`, and `read_only_admin` alongside them. Those are the same roles under different names; seeding both would leave two catalogs meaning nearly the same thing and no rule for choosing between them.

Only the genuinely missing roles are added: `client_admin`, scoped to Client administration, and `group_admin`, scoped to Group administration. Existing roles keep their codes and compositions and simply become assignable over a resource set.

No new permission codes are required. `user:read`, `user:write`, `role:read`, and `role:write` were seeded by the unified identity migration, and `group:read` and `group:write` by `add-workspace-groups`. This change composes existing codes rather than extending the vocabulary.

## Risks

- **[Privilege widening]** → An `all` selector silently covers resources created later. This is the intended behavior, but it must be stated in the console before submission and documented, not discovered.
- **[Self-escalation through custom roles]** → Composition and assignment must both be checked against the acting administrator's own effective permissions inside the mutation transaction, not at request validation time.
- **[Parity drift during backfill]** → Compare effective `(permission, resource)` pairs per User before enabling new reads and fail the rollout on any difference.
- **[Stale authority]** → Binding, assignment, role, and Group membership changes must all advance the authorization revision so in-flight contexts fail closed.

## Migration Plan

1. Add resource set, binding, and Group role assignment tables, plus `resource_set_id` on existing role assignments and `workspace_id` on `management_roles`, without changing reads.
2. Seed `client_admin` and `group_admin`, and one built-in Workspace-wide resource set per Workspace. No permission codes are seeded; every code this change composes already exists.
3. Backfill each existing single-target assignment into a deduplicated single-binding resource set and emit bounded parity counts.
4. Verify effective-permission parity per Workspace User between the single-target and resource-set paths.
5. Enable resource-set reads, then writes.
6. Drop the single-target columns in a later forward-only migration once parity holds.

Step 6 is deliberately last and deliberately separate. Until it runs, both representations exist and the old one remains authoritative, so a parity failure is recoverable by not advancing rather than by restoring data.
