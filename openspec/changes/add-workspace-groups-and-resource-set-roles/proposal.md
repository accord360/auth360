## Why

Auth360 can only grant access one person at a time, and only over one resource at a time. Both limits bite at the scale customers actually operate at.

An administrator onboarding a team must assign every engineer to every Client individually, and remove each one by hand when someone leaves — the operation that most needs to be atomic is the one most likely to be done partially. Meanwhile an administration role binds to exactly one target: `workspace_user_role_assignments` carries a single `realm_id` or `client_id`, so "administer these four Clients" is not expressible. The delegation an administrator wants either does not exist or has to be approximated by over-granting at Workspace scope.

The identity model Auth360 is aligning to solves both with two concepts: a Group that bundles Users for assignment, and a resource set that lets one role assignment cover a named collection of resources. Adding them now, while the unified Workspace User model is fresh and unreleased, avoids reworking assignment storage a third time.

**Sequencing:** this change applies after `unify-workspace-users-and-app-assignments`. It uses OAuth 2.1 Client vocabulary throughout: the registered object is a Client, as in the specification, and `client_id` / `client_secret` are its protocol credentials.

## What Changes

- Add Workspace Groups: named, Workspace-owned collections of Workspace Users with lifecycle, revision, and attributed audit evidence. A Group and its members always belong to one Workspace.
- Grant Client access through Group assignment as well as direct assignment. Effective access becomes the union of an active direct assignment and active membership of an assigned Group.
- Create a Realm subject just in time when a User first exercises Client access earned through a Group, rather than requiring the subject to exist before access is granted.
- **BREAKING** Replace the single-target administration role assignment with a resource set: a named, Workspace-owned collection of resource bindings. A binding selects either one exact resource or every resource of a kind in the Workspace.
- Grant administration roles to Groups as well as to individual Users, with the same resource-set targeting.
- Allow Workspace-defined custom roles alongside the built-in catalog, composed only from permissions the assigning administrator already holds.
- Seed a built-in role catalog covering Workspace administration, Realm administration, Client administration, Group administration, and read-only administration.
- Add `group:read`, `group:write`, `user:read`, `user:write`, `role:read`, and `role:write` management permission codes.
- Keep administration and Client access independent: a Group that grants Client access grants no management permission, and an administration role over a Client grants no access to it.
- Defer dynamic group rules, nested Groups, SCIM and group push, and automatic all-Users membership.

## Capabilities

### New Capabilities

- `workspace-group-directory`: Workspace-owned Groups, membership lifecycle, Group-based Client assignment, and non-disclosing enforcement across Workspace boundaries.
- `resource-set-authorization`: Named resource sets, their bindings, role assignment to Users and Groups over a resource set, and Workspace-defined custom roles.

### Modified Capabilities

- `management-authorization`: Effective permissions resolve through resource sets and Group role assignments rather than a single target, and the permission vocabulary gains Group, User, and role administration codes.
- `client-user-assignment`: Client access resolves through direct assignment or Group assignment, with just-in-time Realm subject creation.
- `admin-console-users`: The console presents Groups, Group membership, resource sets, and role assignment to Groups without implying that any of them grants the others.

## Impact

- **Shared contracts:** add Group, Group membership, resource set, resource-set binding, custom role, and Group role assignment DTOs to `packages/shared`. Breaking for role assignment contracts, which lose their single-target shape.
- **API/database:** add `workspace_groups`, `workspace_group_members`, `client_group_assignments`, `workspace_resource_sets`, `workspace_resource_set_bindings`, and `workspace_group_role_assignments`; add `resource_set_id` to existing role assignments and retire their single-target columns after backfill; add a nullable `workspace_id` to `management_roles` so custom roles are Workspace-owned. The Client access resolver and every effective-permission query change shape from single-target lookup to set membership.
- **UI/BFF:** add Group collection and detail, membership management, resource set management, and Group role assignment; extend Client assignment views to show whether access is direct or inherited.
- **Risk:** privilege widening through an over-broad resource set or a Group that unexpectedly confers administration; stale access after Group membership changes; cross-Workspace disclosure through Group or resource-set references; and permission drift during the single-target-to-resource-set backfill. Each requires effective-access parity checks and revision invalidation rather than review alone.
