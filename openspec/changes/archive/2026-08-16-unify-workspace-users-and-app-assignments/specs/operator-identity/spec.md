## REMOVED Requirements

### Requirement: Maintain distinct operator principals
**Reason**: Human administrators are Workspace Users with administration roles, not a separate Operator identity.
**Migration**: Migrate existing operators to Accounts and Workspace Users while preserving identifiers and audit attribution through compatibility references.

### Requirement: Verify operator credentials safely
**Reason**: Account authentication replaces Operator credential verification.
**Migration**: Move compatible verifiers into Account credentials without exposing or rehashing raw passwords.

### Requirement: Maintain revocable operator sessions
**Reason**: Revocable Account sessions replace Operator sessions.
**Migration**: Allow a bounded transition for existing console sessions, then require Account sessions.

### Requirement: Rotate refresh-token families
**Reason**: Console refresh state belongs to the Account session and confidential console Client.
**Migration**: Rebind or revoke existing Operator refresh families during cutover.

### Requirement: End operator access predictably
**Reason**: Account logout and Workspace User access removal replace Operator-specific termination.
**Migration**: Map logout to Account session revocation and map scoped access removal to Workspace role or membership revocation.

