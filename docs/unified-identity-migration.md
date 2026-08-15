# Unified Account and Workspace User migration

This document is the implementation inventory for the active OpenSpec change
`unify-workspace-users-and-app-assignments`. It records the compatibility
surface that must move from the legacy Operator/Realm User split to Account,
Workspace User, Realm subject, and Client assignment records. The active
change's proposal, specs, and design remain the behavior authority.

## Identity ownership before migration

| Concern | Current authority | Unified authority | Compatibility action |
| --- | --- | --- | --- |
| Console human identity | `operator_principals` | `accounts` | Backfill one Account per Operator and retain legacy ID provenance. |
| Console email/password | `operator_email_identifiers`, `operator_credentials` | Account identifiers/credentials | Copy only verified identifiers and existing Argon2id verifiers. |
| Application human identity | Realm `principals` + `users` | Workspace User + Realm subject | Preserve `usr_` IDs as Realm subject IDs; never merge by email alone. |
| Application email/password | `user_identifiers`, `user_password_credentials` | Account identifier/credential or claim-required migration Account | Require proof before linking to an existing Account. |
| Customer membership | `customer_workspace_memberships.operator_id` | Workspace User | Create at most one User for an Account in a Workspace. |
| Administration | `operator_roles`, `operator_role_permissions`, `operator_role_assignments`, `management_access_grants` | User roles and scoped grants | Rebind assignments and compare effective access before cutover. |
| Application access | Realm User existence | `client_user_assignments` | Require an explicit active assignment independently of administration. |

## Persistence inventory

The following existing records contain identity ownership, authentication, or
authorization state and must be migrated or retained for bounded compatibility:

- Operator root and security: `operator_principals`, `operator_credentials`,
  `operator_email_identifiers`, `operator_auth_attempts`, `operator_sessions`,
  `operator_access_tokens`, `operator_refresh_families`, and
  `operator_refresh_tokens`.
- Operator authorization/bootstrap: `operator_roles`,
  `operator_role_permissions`, `operator_role_assignments`,
  `operator_bootstrap_state`, `management_permissions`, and
  `authorization_state`.
- Console OAuth/BFF state: `oauth_authorization_interactions`,
  `oauth_authorization_codes`, `console_login_attempts`, and
  `console_bff_sessions`.
- Realm human identity/security: `principals`, `users`, `user_identifiers`,
  `user_password_credentials`, `user_authentication_interactions`,
  `user_auth_attempts`, and `user_sessions`.
- Workspace/onboarding/sharing: `customer_workspaces`,
  `customer_workspace_memberships`, `pending_operator_signups`,
  `operator_signup_attempts`, `management_access_grants`,
  `management_access_grant_permissions`, `pending_management_invitations`, and
  `pending_management_invitation_permissions`.
- Attribution: `created_by_operator_id` on Realms, OAuth Clients, Resource
  Servers, and Scopes; `actor_operator_id` and `actor_session_id` on audit
  events; inviter/creator Operator references on grants and invitations.

Existing Realm, Client, Resource, Scope, signing-key, redirect, and credential
tables remain Realm-owned. Their Workspace keys are the database boundary used
to validate new User, subject, role, and assignment relationships.

## API and domain inventory

| Module | Current responsibility | Unified change |
| --- | --- | --- |
| `operator.rs` | Bootstrap, authentication context, Operator lifecycle/sessions, permission resolution | Split Account authentication from Workspace User authorization; delete after compatibility cutover. |
| `protocol.rs` | Operator Authorization Code/PKCE and management tokens | Bind console grants to Account sessions and selected Workspace authorization revision. |
| `console_session.rs` | API-owned BFF vault bound to Operator sessions | Bind to Account session plus selected Workspace User. |
| `onboarding.rs` | Operator signup/verification and first Workspace | Create Account, Workspace User, Workspace, and owner role atomically. |
| `sharing.rs` | Operator grants and email invitations | Create Workspace membership/role grants; keep Client application assignment separate. |
| `identity.rs` | Realm User profile, identifiers, and password administration | Move directory/profile lifecycle to Workspace User and retain Realm subject links. |
| `user_auth.rs` | Realm User password interactions and sessions | Resolve Account credentials plus active Workspace User, Realm subject, and Client assignment. |
| `control.rs`, `collections.rs` | Realm resource writes/reads filtered by Operator authority | Resolve selected Workspace User and canonical scoped permissions. |
| `audit.rs` | Operator/session/client actor attribution | Record Account and Workspace User while preserving historical legacy references. |
| `config.rs`, `lib.rs` | Capability readiness, routers, middleware, and environment validation | Add disabled-by-default unified readiness and remove Operator publication at final cutover. |

Legacy public/management routes include `/operator-signups*`,
`/operator-access/*`, `/operator-context`, `/operator-session*`,
`/operators/*`, `/operator-console/sessions/*`, Realm `/users*`, Realm User
`/sessions*`, and Realm/Client `/access-grants*`. Replacement management
resources are Workspace-scoped; old writes are disabled before old reads.

## Shared contract inventory

`packages/shared` currently exposes Operator signup, principal, session, role,
context, access mode, Realm access, ownership attribution, and bootstrap DTOs.
It also exposes Realm-owned User/profile/identifier/password/session DTOs and
management grant DTOs. `ConsolePermission` uses legacy underscore codes.

The compatibility contract keeps legacy types only while API and UI can still
exchange a verified old session. New contracts use Account, Workspace User,
Workspace context, Realm subject, role/grant, invitation, and Client assignment
types. Permission mapping is one-to-one: legacy `*_read` becomes `*:read`,
legacy `*_manage` becomes `*:write`, and explicit actions such as `revoke`,
`revoke_all`, and `rotate` retain their action names after the colon.

## UI/BFF and documentation inventory

- BFF auth state and routes in `apps/auth360-ui/src/auth/server.rs` use Operator
  configuration, Operator OAuth interactions, and Operator-backed BFF cookies.
- Server functions expose Operator signup/context and Realm/Client access-grant
  endpoints.
- Root state, navigation, Realm/Client/User features, sharing panels, fixtures,
  labels, CSS class names, and error messages use Operator terminology.
- Operator/Realm User separation is documented in `architecture.md`,
  `operator-access.md`, `principal-identity.md`, `user-authentication.md`,
  `customer-onboarding.md`, `admin-console.md`, `development.md`, and
  `deployment.md`.
- Environment examples expose Operator bootstrap, credential pepper, UI access
  mode, console Client, signup, and session-vault readiness values.

## Migration fixtures and acceptance evidence

The deterministic legacy seed at
`apps/auth360-api/tests/fixtures/unified_identity_legacy.sql` covers one
Operator in multiple Workspaces, Realm Users in multiple Realms, duplicate
email text across identity planes, an unknown-email invitation, disabled
identity state, and existing session/audit references. Database tests load it
after legacy migrations and before the unified migration, then assert backfill,
isolation, retry, and provenance behavior.

Use these searches before final Operator removal:

```sh
rg -n "Operator|operator_|operator\\b|opr_" apps packages docs
rg -n "Realm User|realm_id.*user|user_password_credentials|user_sessions" apps packages docs
rg -n "created_by_operator_id|actor_operator_id|operator_id" apps/auth360-api
```
