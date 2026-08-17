## REMOVED Requirements

### Requirement: Maintain one global Account per verified login identity
**Reason**: The Account and Workspace User model merges management identities with application identity concerns and uses retired Workspace vocabulary.

**Migration**: Management identities move to `management-user-directory`; application identities move to `realm-user-directory`.

### Requirement: Maintain one User per Account and Workspace
**Reason**: Tenant participation is a mapping from a global management User, not a second User profile.

**Migration**: Replace Workspace Users with Tenant User mappings defined by `tenant-management`.

### Requirement: Protect Account credentials and sessions
**Reason**: Account terminology is retired and management credentials must remain explicitly separate from Realm credentials.

**Migration**: Use the management authentication requirements in `management-user-directory`.

### Requirement: Isolate Workspace User visibility
**Reason**: Workspace User visibility is replaced by Tenant-scoped management authorization.

**Migration**: Resolve visibility through Tenant User mappings and management permissions.

### Requirement: Apply lifecycle changes immediately
**Reason**: The lifecycle must distinguish global management User state from per-Tenant mapping state.

**Migration**: Apply global lifecycle through `management-user-directory` and Tenant participation lifecycle through `tenant-management`.
