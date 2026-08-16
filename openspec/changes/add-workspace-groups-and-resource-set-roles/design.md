## Context

See `proposal.md` for motivation. After `unify-workspace-users-and-app-assignments`, Auth360 has one human identity per Workspace and explicit per-User Client assignment. Two scale limits remain: access is granted one User at a time, and an administration role binds to exactly one resource through `workspace_user_role_assignments.realm_id` / `.client_id`.

This change adds the two concepts that lift both limits. It is additive in storage but breaking in the role-assignment contract, because a single-target assignment has no faithful representation once targeting becomes set-based.

## Goals / Non-Goals

**Goals:**

- Bundle Workspace Users into Groups and grant Client access to a Group.
- Target an administration role at a named collection of resources rather than one resource.
- Assign administration roles to Groups as well as Users.
- Allow Workspace-defined custom roles that cannot exceed the assigner's own authority.
- Preserve Workspace isolation, non-disclosure, revision invalidation, and the independence of administration from Client access.

**Non-Goals:**

- Dynamic group rules or membership derived from profile expressions.
- Nested Groups or group hierarchies.
- SCIM, group push, or any external directory synchronization.
- An automatic all-Users Group.
- Changing how a Realm issues tokens, which remains unimplemented.

## Decisions

### 1. Own Groups at Workspace scope with composite foreign keys

```sql
CREATE TABLE workspace_groups (
    id TEXT PRIMARY KEY CHECK (id LIKE 'grp\_%' ESCAPE '\'),
    workspace_id TEXT NOT NULL REFERENCES customer_workspaces(id) ON DELETE RESTRICT,
    slug TEXT NOT NULL,
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 200),
    description TEXT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    built_in BOOLEAN NOT NULL DEFAULT FALSE,
    created_by_account_id TEXT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    created_by_workspace_user_id TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at TIMESTAMPTZ NULL,
    UNIQUE (workspace_id, slug),
    UNIQUE (workspace_id, id)
);

CREATE TABLE workspace_group_members (
    workspace_id TEXT NOT NULL,
    group_id TEXT NOT NULL,
    workspace_user_id TEXT NOT NULL,
    added_by_workspace_user_id TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (group_id, workspace_user_id),
    FOREIGN KEY (workspace_id, group_id)
        REFERENCES workspace_groups(workspace_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, workspace_user_id)
        REFERENCES workspace_users(workspace_id, id) ON DELETE RESTRICT
);
```

The `UNIQUE (workspace_id, id)` plus composite foreign keys make cross-Workspace membership unrepresentable in the schema rather than merely rejected in code — the same technique `realm_user_subjects` already uses. Cross-Workspace protection therefore does not depend on every future query remembering a predicate.

Alternative: a single `group_members(group_id, user_id)` with application-level Workspace checks. Rejected because one missing predicate becomes a cross-tenant disclosure.

### 2. Model Group-derived Client access as a parallel relation

```sql
CREATE TABLE client_group_assignments (
    id TEXT PRIMARY KEY CHECK (id LIKE 'aga\_%' ESCAPE '\'),
    workspace_id TEXT NOT NULL,
    realm_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    group_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    revision BIGINT NOT NULL DEFAULT 1,
    assignment_revision BIGINT NOT NULL DEFAULT 1,
    metadata JSONB NULL,
    created_by_account_id TEXT NULL,
    created_by_workspace_user_id TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,
    FOREIGN KEY (workspace_id, group_id)
        REFERENCES workspace_groups(workspace_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (workspace_id, realm_id, client_id)
        REFERENCES oauth_clients(workspace_id, realm_id, id) ON DELETE RESTRICT
);
```

A parallel table rather than a subject-type discriminator on `client_user_assignments` keeps that table's existing exact-active-uniqueness partial index meaningful — a discriminator would force the index to become conditional and weaken the guarantee that a User has at most one active direct assignment per Client.

The access resolver becomes a union of the direct and Group paths. Both branches must retain the Workspace, Realm, and status predicates the direct path already enforces; the Group branch adds active Group status and active membership.

Alternative: materialize Group-derived rows into `client_user_assignments` on membership change. Rejected because it makes membership edits O(members × assignments), and revocation correctness then depends on a fan-out completing.

### 3. Create Realm subjects just in time

`client_user_assignments` currently carries `realm_subject_id`, so a subject exists before access does. Group-derived access has no such row, so the resolver must create or resolve the subject inside the authorizing transaction, relying on the existing `UNIQUE (workspace_id, realm_id, workspace_user_id)` on `realm_user_subjects` to make concurrent first authorizations converge on one subject. Decision 2 of the preceding change already specifies create-or-resolve semantics; this change is where the resolver has to implement them.

Alternative: require an administrator to pre-create subjects before assigning a Group. Rejected because it reintroduces the per-User step Groups exist to remove.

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

Built-in roles to seed, composed from canonical codes: `workspace_admin`, `realm_admin`, `client_admin`, `group_admin`, and `read_only_admin`, alongside the existing `workspace_owner`. New permission codes `group:read`, `group:write`, `user:read`, `user:write`, `role:read`, and `role:write` all satisfy the existing `management_permission_definitions.code` pattern.

## Risks / Trade-offs

- **[Privilege widening through `selector = 'all'`]** → Show the resolved resource list before an assignment is submitted, and re-resolve at authorization time rather than caching the expansion.
- **[Escalation through custom roles]** → Require the assigner to hold every permission being granted, verified in-transaction, and test the self-escalation path explicitly.
- **[Stale Group-derived access]** → Advance authorization revisions on membership, Group status, and assignment changes, and re-check authorization inside mutation transactions.
- **[Cross-Workspace disclosure through Groups or sets]** → Enforce composite foreign keys in the schema and keep Workspace predicates on every query, including the union branches of the access resolver.
- **[Parity drift during backfill]** → Compare effective `(permission, resource)` pairs per User before enabling new reads and fail the rollout on any difference.
- **[Resolver cost]** → The access check becomes a union with a membership join. Index `workspace_group_members(workspace_user_id)` and the assignment tables on their Workspace and Client columns, and measure before enabling.

## Migration Plan

1. Add Group, Group membership, Group Client assignment, resource set, binding, and Group role assignment tables, plus `resource_set_id` on existing role assignments and `workspace_id` on `management_roles`, without changing reads.
2. Seed the new permission codes, the built-in role catalog, and the built-in Workspace-wide resource set per Workspace.
3. Backfill each existing single-target assignment into a deduplicated single-binding resource set and emit bounded parity counts.
4. Verify effective-permission parity per Workspace User between the single-target and resource-set paths.
5. Enable resource-set reads, then writes; drop the single-target columns in a later forward-only migration once parity holds.
6. Add the Group-derived branch to the Client access resolver together with just-in-time subject creation, behind the same readiness gate.
7. Add console surfaces for Groups, membership, resource sets, and Group role assignment.

Before step 5, rollback is disabling readiness and deploying the previous API/UI with the additive tables intact. After step 5, rollback requires re-enabling the single-target path, which remains readable until its columns are dropped in step 5's follow-up migration.
