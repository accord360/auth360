## Why

Auth360 currently models the same human twice: as a global control-plane Operator and as a Realm-owned application User. This creates duplicate credentials, sessions, invitations, authorization rules, and database terminology, while preventing an administrator from using the applications they manage without a second identity.

Auth360 will adopt an Okta-inspired model: a person signs in through one Auth360 Account, becomes a User in one or more Workspaces, receives administration privileges through roles, and receives application access through explicit Client assignments.

## What Changes

- **BREAKING** Remove Operator as a product identity. Console administrators, Workspace owners, delegated managers, and application users are all Users; administration is granted through role and permission assignments.
- Introduce one global Account for sign-in credentials and verified identifiers, plus one Workspace-scoped User membership/profile for each Workspace the account joins. The same Account can switch between Workspaces without maintaining another password.
- Make the Workspace the customer directory and ownership boundary. A Workspace contains Users, Realms, Clients, Resources, Scopes, roles, grants, and audit evidence; a Realm remains an issuer, signing-key, session, and token security boundary.
- Make signup atomically create an Account, verified identifier, personal Workspace, Workspace User, and owner/admin role assignment. Login restores the Account and its visible Workspace memberships.
- Convert invitations into Workspace membership invitations. Existing verified Accounts receive membership immediately; unknown emails receive an expiring invitation that activates after verification, without requiring a separate acceptance step.
- Add explicit User-to-Client assignments, optionally constrained by Realm membership, so a User may authenticate only to assigned applications. Administration authority and application access remain independent relationships.
- Preserve the existing management permission families using public scope names such as `realm:read`, `realm:write`, `client:read`, `client:write`, `resource:read`, and `resource:write`; assign them through Workspace-, Realm-, or Client-scoped roles/grants.
- Enforce server-authoritative ownership and visibility. Workspace owners can see their Workspace; other Users see only explicitly granted management targets and application assignments. Cross-Workspace identifiers, counts, and objects remain non-disclosing.
- Replace Operator-specific routes, contracts, tables, foreign-key names, audit actor fields, console copy, and documentation through a forward-only migration and compatibility rollout. Existing operator data remains recoverable during migration and is never silently merged with a Realm User solely because email values match.
- Keep communication delivery behind the existing adapter and development logging behavior. Email/SMS provider implementation is not part of this change.
- Defer groups, federation, general-user OIDC token issuance, SCIM, organization discovery, and entitlement governance beyond the minimum explicit Client assignment model.

## Capabilities

### New Capabilities

- `workspace-user-directory`: Global Accounts, Workspace-scoped Users, memberships, lifecycle, verified identifiers, and Workspace switching without a separate Operator identity.
- `customer-account-onboarding`: Public signup, verification, login, personal Workspace creation, invitation activation, and safe account-recovery boundaries.
- `application-user-assignment`: Explicit Workspace User access to Realm Clients, assignment lifecycle, non-disclosing enforcement, and separation from administration roles.

### Modified Capabilities

- `operator-identity`: Retire Operator as a distinct human identity and remove its externally visible contracts after compatibility migration.
- `principal-identity-core`: Replace Realm-owned human User identity with a Workspace User plus Realm-scoped subject/membership references where protocol isolation requires them.
- `human-user-lifecycle`: Move human User lifecycle and lookup ownership from Realm to Workspace.
- `user-password-credentials`: Bind human password credentials to the global Account while retaining server-private verifier and lifecycle protections.
- `admin-console-users`: Present Workspace Users, roles, memberships, and Client assignments without Operator/User duplication.
- `management-authorization`: Grant management permissions to Users through roles and target-scoped assignments, including Workspace ownership and creator/grant filtering.
- `realm-management`: Keep Realms Workspace-owned and authorize creation/read/write through the current Workspace User's effective permissions.
- `oauth-client-management`: Add User assignment management and require effective assignment for interactive application access.
- `oauth-authorization-code`: Authenticate the console as a User Account and derive management authority from the selected Workspace User rather than an Operator principal.
- `security-audit`: Attribute management, membership, invitation, role, and application-assignment events to Accounts and Workspace Users without leaking identifiers or secrets.

## Impact

- **Shared contracts:** replace Operator-named authentication and authorization DTOs with Account/User/Workspace contracts; add Workspace switching and Client assignment request/response types. This is a breaking management API transition.
- **API/database:** add forward-only Account, Workspace User, membership, role/grant, invitation, assignment, credential, session, and migration behavior; migrate compatible operator-era data; keep all authorization and linking decisions server-authoritative.
- **UI/BFF:** replace Operator login/copy/state with Account login, Workspace selection, User administration, role management, invitations, and Client assignments while preserving HttpOnly BFF session handling and SSR/hydration secret boundaries.
- **Compatibility:** the migration must preserve current customer data and audit attribution, provide a bounded transition for old console sessions/routes, and never merge unrelated identities by email alone. Rollout requires database, API, and UI coordination.
- **Deployment/configuration:** retain API on port 3001 and Dioxus web UI on port 3000 for local development; update environment examples and readiness checks for the unified identity capability.
- **Risk:** account takeover through unsafe linking, cross-Workspace disclosure, stale role or assignment state, migration ambiguity, session confusion during cutover, and accidentally coupling administration permission to application access.
