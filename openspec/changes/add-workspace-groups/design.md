## Context

See `proposal.md` for motivation. After `unify-workspace-users-and-app-assignments`, Auth360 has one human identity per Workspace and explicit per-User Client assignment. Access is still granted one User at a time, which is what this change fixes.

This change is deliberately additive. It adds three tables and widens one resolver; it changes no existing contract's shape and drops no column. The breaking half of the original combined proposal — replacing single-target role assignment with resource sets — is now `add-resource-set-authorization`, so Groups can ship without waiting on a permission-model migration and its parity gate.

## Goals

- Bundle Workspace Users into Groups and grant Client access to a Group.
- Resolve effective Client access as the union of direct assignment and Group membership.
- Preserve Workspace isolation, non-disclosure, and revision invalidation on every new path.

## Non-Goals

- Granting administration roles to Groups. That needs resource-set targeting and belongs to `add-resource-set-authorization`.
- Dynamic membership rules, nested Groups, SCIM or group push, and automatic all-Users membership.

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

## Risks

- **[Stale access after membership change]** → Membership and Group status changes must advance the authorization revision the same way assignment changes already do, so in-flight contexts fail closed rather than retaining access.
- **[Cross-Workspace disclosure]** → Composite foreign keys make foreign membership unrepresentable, but every listing and resolver branch still carries an explicit Workspace predicate.
- **[Resolver cost]** → The access check becomes a union with a membership join. Index `workspace_group_members(workspace_user_id)` and `client_group_assignments` on their Workspace and Client columns, and measure before enabling.

## Migration Plan

1. Add `workspace_groups`, `workspace_group_members`, and `client_group_assignments` without changing reads.
2. Seed the `group:read` and `group:write` permission codes.
3. Add Group management routes and console views; Groups exist and are manageable but confer nothing yet.
4. Add the Group-derived branch to the Client access resolver together with just-in-time Realm subject creation.
5. Surface inherited access in assignment listings and the console, naming the conferring Group.

Steps 1-3 are inert with respect to existing access. Only step 4 changes what an authorization request resolves to.
