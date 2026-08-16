## REMOVED Requirements

### Requirement: Create a User transactionally
**Reason**: Replaced by Workspace User creation in `workspace-user-directory`.
**Migration**: Migrate Realm Users into Workspace Users and retain Realm subjects as links.

### Requirement: Model User identifiers separately from identity
**Reason**: Verified sign-in identifiers belong to the global Account.
**Migration**: Move proven identifiers to Accounts and retain Realm-local aliases only as subject metadata when needed.

### Requirement: Normalize email identifiers deterministically
**Reason**: Email normalization is now enforced by Account onboarding.
**Migration**: Normalize existing values during Account migration without silently merging matches.

### Requirement: Enforce active identifier uniqueness within a Realm
**Reason**: Verified login identity uniqueness is global to Accounts; application aliases remain explicitly scoped.
**Migration**: Resolve collisions through proof-driven migration rather than email equality.

### Requirement: Maintain one active primary identifier
**Reason**: Primary sign-in identifiers are Account-owned.
**Migration**: Select only a proven verified Account identifier as primary.

### Requirement: Provide bounded User collection and detail reads
**Reason**: Workspace User collections replace Realm User directory reads.
**Migration**: Route console reads through Workspace scope and expose Realm subject links as related data.

### Requirement: Update User profile with optimistic revision control
**Reason**: Profile revision behavior moves to the Workspace User directory.
**Migration**: Preserve profile revisions while changing ownership references.

### Requirement: Disable and re-enable Users explicitly
**Reason**: Account and Workspace User lifecycle now have separate consequences.
**Migration**: Map Realm User state to Workspace User or Realm subject state without broadening disablement.

### Requirement: Authorize User actions with explicit permissions
**Reason**: User administration is authorized through Workspace-scoped management roles.
**Migration**: Translate existing applicable grants to Workspace User role assignments.

### Requirement: Audit every User and identifier lifecycle mutation
**Reason**: Unified Account and Workspace User audit requirements replace Realm User-only attribution.
**Migration**: Preserve existing audit events and add compatibility actor references.

