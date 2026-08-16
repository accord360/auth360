## REMOVED Requirements

### Requirement: Store User passwords only as API-private Argon2id credentials
**Reason**: Password credentials now belong to Accounts and are specified by `workspace-user-directory`.
**Migration**: Move compatible verifiers without exposing raw passwords.

### Requirement: Redact password-bearing management requests
**Reason**: Account credential contracts replace Realm User password management requests.
**Migration**: Preserve redaction in replacement Account requests.

### Requirement: Maintain at most one active password credential per User
**Reason**: The invariant applies per Account rather than per Workspace or Realm User.
**Migration**: Resolve multiple legacy credentials through explicit proof and reset when necessary.

### Requirement: Replace passwords through explicit credential lifecycle
**Reason**: Account credential lifecycle replaces User credential lifecycle.
**Migration**: Preserve revision, rotation, and audit evidence on migrated Account credentials.

### Requirement: Revoke password credentials explicitly
**Reason**: Account credential revocation replaces Realm User credential revocation.
**Migration**: Map revocation to the Account and invalidate all affected Account sessions.

### Requirement: Return only safe password credential metadata
**Reason**: Safe metadata is returned through Account security views.
**Migration**: Preserve non-secret timestamps and lifecycle state only.

### Requirement: Authorize and audit every password mutation
**Reason**: Account security authorization replaces Realm User password administration.
**Migration**: Preserve attributed audit evidence under the unified actor model.

### Requirement: Exclude User authentication from credential administration
**Reason**: Account authentication is introduced by this change but remains separate from administrative credential mutation endpoints.
**Migration**: Keep authentication and administration handlers distinct after route replacement.

