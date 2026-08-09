## Why

The admin console is usable only through a server-held development bootstrap
bearer because Auth360 cannot yet authenticate an operator, maintain a secure
operator session, or authorize individual management actions. Production
console access requires a first-class identity and authorization path before
the bootstrap credential can be retired.

## What Changes

- Add a bounded operator-principal and credential model for human console
  administrators, including lifecycle state and auditable credential changes.
- Implement the OAuth Authorization Code flow with mandatory PKCE for the
  registered console client, exact redirect validation, short-lived codes,
  access tokens, refresh-token rotation, and standards metadata for only the
  endpoints that exist.
- Add revocable server-side operator sessions and refresh families without
  persisting access-token plaintext or exposing durable credentials to the
  browser.
- Add explicit platform- and realm-scoped management permissions, composable
  operator roles, realm assignments, and action-level enforcement on every
  existing `/v1` management operation; no `is_admin` shortcut is introduced.
- Add a bounded operator-context endpoint returning identity, realm
  assignments, effective permissions, capability revision, and session
  revision for console rendering while preserving API-side enforcement.
- Replace permanent bootstrap-wide access with an auditable first-operator
  handoff: bootstrap provisions the first operator and Platform Administrator
  assignment, verification is required, and bootstrap can then be disabled.
- Attribute successful and denied privileged operations to the authenticated
  operator and correlation context without recording credentials or secret
  inputs.
- Keep general user administration, external identity providers, MFA,
  password-reset/self-service flows, arbitrary policy evaluation, Agents,
  Delegations, and Approval workflows out of this change.

## Capabilities

### New Capabilities

- `operator-identity`: Operator principals, credential lifecycle, secure
  authentication sessions, refresh families, logout, and session revocation.
- `oauth-authorization-code`: Realm-scoped Authorization Code with mandatory
  PKCE, exact redirects, token issuance/refresh, and safe protocol errors for
  the console client.
- `management-authorization`: Explicit management permissions, role
  composition, realm assignments, operator context, per-handler enforcement,
  and first-operator bootstrap transition.

### Modified Capabilities

- `realm-management`: Replace bootstrap-only protection of `/v1` operations
  with authenticated operator authorization while retaining a bounded,
  disableable initialization path.
- `authorization-server-discovery`: Advertise authorization and token endpoints
  only after their protocol behavior is enabled for the realm.
- `security-audit`: Attribute privileged actions and safe denial evidence to an
  operator and session/correlation context.

## Impact

- **Shared contracts:** add transport-safe login/protocol errors,
  operator/session summaries, permission/role/assignment types, operator
  context, and revision fields; secret-bearing values use redacted wrappers.
- **API:** add protocol routes separate from management routes, operator
  authentication/session services, authorization middleware and per-action
  checks, first-operator commands, and token/session revocation behavior.
- **Database:** add forward-only migrations for operator principals,
  credential verifiers, authorization codes, sessions, refresh families,
  roles, permissions, role assignments, realm assignments, and bootstrap
  transition state with realm-safe constraints and indexes.
- **UI/BFF:** a later application phase can register the console client and use
  these contracts for login/callback/logout and server-side credential storage;
  this backend change does not itself enable the gated UI routes.
- **Configuration/deployment:** add issuer-safe protocol configuration, key and
  credential material, session/token lifetimes, exact console redirects, and
  explicit bootstrap disablement. Development bootstrap remains compatible
  during migration but is not accepted after handoff is disabled.
- **Rollout risk:** authentication bypass, session fixation, redirect abuse,
  refresh replay, cross-realm privilege, stale authorization, and audit leakage
  require fail-closed migrations, staged enablement, and security regression
  tests before production use.
