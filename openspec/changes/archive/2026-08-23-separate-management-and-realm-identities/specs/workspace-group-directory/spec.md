## REMOVED Requirements

### Requirement: Own Groups at Workspace scope
**Reason**: Workspace Groups mixed management membership and application access.

**Migration**: Use Tenant-scoped management Groups from `tenant-management` and Realm Groups from `realm-group-directory`.

### Requirement: Manage Group membership explicitly
**Reason**: Membership behavior now differs by identity plane.

**Migration**: Use Group User mappings for management Groups and Realm Group User mappings for Realm Groups.

### Requirement: Grant Client access through Groups
**Reason**: Management Groups must not grant application access.

**Migration**: Grant Client access only through Realm Groups in the Client's Realm.

### Requirement: Resolve Realm subjects just in time
**Reason**: Realm Users are independent identities rather than subjects synthesized from management Users.

**Migration**: Assign existing Realm Users directly and create no Realm identity from a management Group operation.

### Requirement: Preserve the subject a direct assignment names
**Reason**: Realm subjects and Workspace User bridges are retired.

**Migration**: Preserve direct assignments by mapping them to stable Realm User identifiers.

### Requirement: Keep Group access separate from administration
**Reason**: The requirement is replaced by structural separation between management Groups and Realm Groups.

**Migration**: Use `tenant-management` for management Groups and `realm-group-directory` for application Groups.
