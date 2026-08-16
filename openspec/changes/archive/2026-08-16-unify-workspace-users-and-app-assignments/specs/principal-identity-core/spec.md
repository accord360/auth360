## ADDED Requirements

### Requirement: Link Realm subjects to Workspace Users
Auth360 SHALL represent a human protocol subject in a Realm as a Realm-bound reference to exactly one active User in the Realm's owning Workspace, without duplicating that User's Account credentials.

#### Scenario: Workspace User enters a Realm
- **WHEN** an active Workspace User receives Realm membership or a Client assignment requiring a subject
- **THEN** Auth360 creates or resolves one stable Realm subject linked to that Workspace User

#### Scenario: Realm and User belong to different Workspaces
- **WHEN** an operation attempts to link a Realm subject to a User from another Workspace
- **THEN** Auth360 rejects it without revealing the foreign User

## REMOVED Requirements

### Requirement: Maintain a canonical Realm Principal
**Reason**: A human User is canonical at Workspace scope; a Realm Principal becomes a protocol subject reference rather than the human identity root.
**Migration**: Preserve existing Realm Principal IDs as subject references linked to migrated Workspace Users.

### Requirement: Use one identity for a User and its Principal
**Reason**: Workspace User identity and Realm protocol subject have different ownership and lifecycle boundaries.
**Migration**: Continue returning stable existing subject IDs in Realm protocol contexts and return Workspace User IDs in directory and console contexts.

### Requirement: Keep operators outside the Realm Principal namespace
**Reason**: Operator no longer exists; Workspace Users may also have Realm subjects and Client assignments.
**Migration**: Replace Operator references with Account and Workspace User references.

### Requirement: Enforce subtype and Realm consistency
**Reason**: Human subtype consistency moves to Workspace User membership plus explicit Realm subject links.
**Migration**: Backfill subject links and preserve cross-Realm constraints on Realm-owned protocol records.

