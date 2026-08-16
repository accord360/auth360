## Why

An administration role binds to exactly one target. `workspace_user_role_assignments` carries a single `realm_id` or `client_id`, so "administer these four Clients" is not expressible. The delegation an administrator wants either does not exist or has to be approximated by over-granting at Workspace scope — which is how least privilege quietly stops being practiced.

A resource set fixes that: name a collection of resource bindings, and assign a role over the set.

**Sequencing:** applies after `add-workspace-groups`. Groups must exist before a role can be granted to one. Splitting this out of the original combined proposal keeps Groups shipping on their own timeline, because this change is breaking and gated on an effective-permission parity check that Groups do not need.

## What Changes

- **BREAKING** Replace the single-target administration role assignment with a resource set: a named, Workspace-owned collection of resource bindings. A binding selects either one exact resource or every resource of a kind in the Workspace.
- Grant administration roles to Groups as well as to individual Users, with the same resource-set targeting.
- Allow Workspace-defined custom roles alongside the built-in catalog, composed only from permissions the assigning administrator already holds.
- Seed a built-in role catalog covering Workspace administration, Realm administration, Client administration, Group administration, and read-only administration.
- Add `user:read`, `user:write`, `role:read`, and `role:write` management permission codes.
- Keep administration and Client access independent in both directions: a role over a Client grants no ability to authenticate to it, and a Client assignment grants no management permission.
- Drop the single-target `target_type`, `realm_id`, and `client_id` columns only after per-User effective-permission parity holds.

## Capabilities

### New Capabilities

- `resource-set-authorization`: Named resource sets, their bindings, role assignment to Users and Groups over a resource set, and Workspace-defined custom roles.

### Modified Capabilities

- `management-authorization`: Effective permissions resolve through resource sets and Group role assignments rather than a single target, and the permission vocabulary gains User and role administration codes.
- `admin-console-users`: The console requires an explicit resource set for role assignment and shows which resources an assignment will cover before submission.

## Impact

- **Shared contracts:** add resource set, resource-set binding, custom role, and Group role assignment DTOs to `packages/shared`. **Breaking** for role assignment contracts, which lose their single-target shape.
- **API/database:** add `workspace_resource_sets`, `workspace_resource_set_bindings`, and `workspace_group_role_assignments`; add `resource_set_id` to `workspace_user_role_assignments`; add a nullable `workspace_id` to `management_roles` so custom roles are Workspace-owned. Every effective-permission query changes shape from single-target lookup to set membership.
- **UI/BFF:** add resource set management and Group role assignment, and show the resolved resource list before a role assignment is submitted.
- **Risk:** privilege widening through an over-broad resource set, self-escalation through custom roles, and permission drift during the single-target-to-resource-set backfill. Each requires effective-access parity checks and revision invalidation rather than review alone.
