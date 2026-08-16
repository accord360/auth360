## Why

Auth360 can only grant Client access one person at a time. An administrator onboarding a team assigns every engineer to every Client individually, and removes each one by hand when someone leaves — the operation that most needs to be atomic is the one most likely to be done partially.

A Group fixes that directly: name a collection of Workspace Users, assign the Group to a Client, and membership becomes the unit of granting and revoking.

**Sequencing:** applies after `unify-workspace-users-and-app-assignments`, which is archived. This change is additive — it introduces no breaking contract and changes no existing read path's meaning. `add-resource-set-authorization` follows it and is where Groups gain the ability to hold administration roles.

## What Changes

- Add Workspace Groups: named, Workspace-owned collections of Workspace Users with lifecycle, revision, and attributed audit evidence. A Group and its members always belong to one Workspace.
- Grant Client access through Group assignment as well as direct assignment. Effective access becomes the union of an active direct assignment and active membership of an assigned Group.
- Create a Realm subject just in time when a User first exercises Client access earned through a Group, rather than requiring the subject to exist before access is granted.
- Distinguish direct from Group-derived access in assignment listings and name the conferring Group.
- Add `group:read` and `group:write` management permission codes.
- Keep Groups strictly out of administration: a Group confers Client access only and no management permission. Granting administration roles to Groups arrives with `add-resource-set-authorization`.
- Defer dynamic group rules, nested Groups, SCIM and group push, and automatic all-Users membership.

## Capabilities

### New Capabilities

- `workspace-group-directory`: Workspace-owned Groups, membership lifecycle, Group-based Client assignment, and non-disclosing enforcement across Workspace boundaries.

### Modified Capabilities

- `client-user-assignment`: Client access resolves through direct assignment or Group assignment, with just-in-time Realm subject creation.
- `admin-console-users`: The console presents Groups, Group membership, and inherited Client access without implying that any of them grants administration.

## Impact

- **Shared contracts:** add Group, Group membership, and Group Client assignment DTOs and identifiers to `packages/shared`. Additive; no existing contract changes shape.
- **API/database:** add `workspace_groups`, `workspace_group_members`, and `client_group_assignments`. The Client access resolver changes from a single lookup to a union with a membership join.
- **UI/BFF:** add Group collection and detail with membership management; extend Client assignment views to show whether access is direct or inherited.
- **Risk:** stale access after Group membership changes, and cross-Workspace disclosure through Group references. Both need revision invalidation and Workspace predicates on every branch rather than review alone.
