## Why

Auth360 currently merges management customers and application users through a
global Account and Workspace User model, which prevents a Realm from operating
as a self-contained OAuth authorization server and has produced overlapping
identity implementations. Auth360 needs an explicit two-plane model: management
users administer Tenants and Realms, while Realm users authenticate to customer
applications with independent identifiers and credentials.

## What Changes

- **BREAKING** Rename the customer ownership boundary from Workspace to Tenant
  across persistence, contracts, routes, authorization, audit data, and UI copy.
- **BREAKING** Keep management identities and application identities deliberately
  separate. Unprefixed `users`, `groups`, and their satellites belong to the
  management plane; `realm_users`, `realm_groups`, and their satellites belong
  to the application plane. Neither identity may be substituted for the other.
- Allow one global management User to administer multiple Tenants through
  `tenant_user_mappings`, without copying credentials or identifiers per Tenant.
- Scope management Groups to a Tenant and Realm Users, Realm Groups,
  identifiers, credentials, sessions, roles, and application access to exactly
  one Realm.
- Adopt `*_mappings` for every physical many-to-many relationship, including
  Tenant membership, Group membership, role assignment, role permission, Client
  scope, and resource-set relationships.
- Make a Realm the complete OAuth authorization-server boundary: issuer,
  signing keys, Clients, resource servers, scopes, Realm Users, Realm Groups,
  credentials, sessions, hosted login, consent, and token issuance.
- Ship the IdP core as a self-hostable single-Realm product containing its API,
  Realm administration UI, and hosted login/consent UI. A standalone deployment
  does not require Tenant concepts at runtime.
- Keep Auth360 managed and self-hosted deployments on the same IdP and UI code.
  Managed Auth360 adds the Tenant and multi-Realm control plane rather than a
  second identity provider implementation.
- Require management and Realm administration to use authenticated sessions or
  explicit API credentials plus live authorization checks; management
  authorization remains separate from OAuth scopes carried by application
  tokens.
- Bootstrap the first management administrator from Docker environment or
  `_FILE` secret inputs exactly once, store only an Argon2 verifier, require
  rotation, and permanently close bootstrap after successful initialization.
- Share authentication mechanics such as password verification, identifier
  normalization, throttling, verifier-backed sessions, and safe failure shaping
  without sharing identity tables, sessions, authorization contexts, or
  permissions between the two planes.
- Preserve all published migrations and perform the change through new
  forward-only expand, backfill, cutover, and cleanup migrations.

Explicit non-goals are passkeys, MFA, social or enterprise connections,
machine-to-machine OAuth, agent delegation, organizations inside customer
applications, and commercial edition or licensing policy.

## Capabilities

### New Capabilities

- `management-user-directory`: Global Auth360 management Users, identifiers,
  credentials, sessions, lifecycle, and strict separation from Realm Users.
- `tenant-management`: Tenant ownership, multi-Tenant User mappings, Tenant
  Groups, Tenant-owned Realms, and managed control-plane isolation.
- `realm-user-directory`: Realm-local application Users with independent
  identifiers, credentials, sessions, lifecycle, and uniqueness.
- `realm-group-directory`: Realm-local Groups and memberships used only for
  application access and authorization.
- `realm-application-authorization`: Realm-defined roles, permissions, User and
  Group role mappings, and resolved application claims.
- `standalone-idp-deployment`: The self-hostable single-Realm API and UI product
  boundary and its relationship to managed Auth360.
- `first-admin-bootstrap`: One-time environment and secret-file provisioning of
  the initial management administrator.
- `hosted-login-consent`: Realm-local application login and consent interactions
  required by the authorization-code flow.

### Modified Capabilities

- `workspace-user-directory`: Retire the unified Account and Workspace User
  identity requirements in favor of management Users and Tenant mappings.
- `workspace-group-directory`: Retire Workspace Groups in favor of distinct
  Tenant management Groups and Realm application Groups.
- `principal-identity-core`: Replace credential-free Realm subjects backed by
  Workspace Users with independent Realm Users.
- `customer-account-onboarding`: Create a management User, Tenant, and Tenant
  mapping without creating or reusing a Realm User.
- `management-authorization`: Resolve management Users, Tenant mappings, and
  Tenant Groups independently of Realm identities and OAuth scopes.
- `admin-console-users`: Separate management directory screens from Realm user
  directory and Realm administration screens.
- `client-user-assignment`: Assign Realm Users and Realm Groups directly to
  Clients without Workspace User or management Group bridges.
- `realm-management`: Make Realms Tenant-owned in managed mode and independently
  configured single authorization servers in standalone mode.
- `resource-set-authorization`: Apply management roles to management Users and
  Tenant Groups through mapping relationships under Tenant ownership.
- `oauth-authorization-code`: Authenticate Realm Users, collect consent, and
  issue authorization codes and tokens rather than using management Accounts.
- `authorization-server-discovery`: Advertise active authorization and token
  endpoints when the Realm is ready to issue.
- `security-audit`: Attribute management and application events to separate
  identity types while preserving historical evidence.
- `service-health`: Include deployment-mode, bootstrap, single-Realm, and issuer
  readiness in health reporting.

## Impact

- **Database:** new forward migrations replace `accounts`, `workspace_users`,
  Workspace Groups, and `realm_user_subjects` with separate management and Realm
  identity families; rename associative tables; backfill Tenant ownership and
  audit attribution; and restore Realm login, consent, session, authorization
  code, and token storage.
- **Contracts and routes:** Workspace identifiers and `/workspaces` paths become
  Tenant equivalents; management and Realm login/session/user/group contracts
  become distinct; Realm OAuth endpoints become active public contracts.
- **API:** split `unified_identity.rs`, compose standalone and managed routers,
  add the Realm authentication and OAuth runtime, and share authentication
  mechanics behind plane-specific repositories and authorization contexts.
- **UI:** separate the management control-plane shell from reusable Realm admin
  screens and hosted login/consent pages while preserving Dioxus SSR and web
  feature boundaries.
- **Configuration and deployment:** add explicit standalone/managed modes,
  single-Realm configuration, bootstrap environment and `_FILE` inputs, and
  Docker documentation for a complete self-hosted IdP.
- **Compatibility and rollout:** the rename and identity cutover are breaking and
  must land atomically at the contract boundary. Existing Account, Workspace,
  assignment, session, and audit data require parity-checked forward migration;
  old migrations remain immutable.
- **Documentation:** rewrite architecture, onboarding, management authorization,
  admin console, deployment, threat-model, and unified-identity migration docs
  to describe the two-plane model and product boundary.
