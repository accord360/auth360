## REMOVED Requirements

### Requirement: Expose only implemented Principal kinds
**Reason**: This change establishes concrete management Users and Realm Users rather than a generic Principal root.

**Migration**: Reference management Users or Realm Users explicitly; introduce future agent or service identities through a separate approved capability.

### Requirement: Preserve lifecycle evidence without hard deletion
**Reason**: Lifecycle evidence now belongs to each explicit identity plane.

**Migration**: Preserve management identity evidence through `management-user-directory` and Realm identity evidence through `realm-user-directory`.

### Requirement: Prevent cross-Realm identity disclosure
**Reason**: The generic Principal capability is retired.

**Migration**: Enforce Realm isolation directly on Realm Users and their satellites.

### Requirement: Link Realm subjects to Workspace Users
**Reason**: Management Users and application Realm Users must never be automatically linked or substituted.

**Migration**: Backfill stable Realm Users from existing subjects and remove the Workspace User bridge after parity validation.
