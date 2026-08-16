## MODIFIED Requirements

### Requirement: Manage roles and Client assignments separately
The console SHALL use distinct controls and explanations for administration roles and Client assignments, and SHALL make the source of each access path visible without implying that one confers the other.

#### Scenario: Administrator edits Client access
- **WHEN** an authorized administrator changes a User's Client assignment
- **THEN** the console does not imply or modify management authority unless a separate role operation is submitted

#### Scenario: Administrator views inherited access
- **WHEN** a User holds Client access through Group membership
- **THEN** the console shows that the access is inherited and names the conferring Group rather than presenting it as a direct assignment

#### Scenario: Administrator removes inherited access
- **WHEN** an administrator attempts to revoke access a User holds only through a Group
- **THEN** the console directs the action to the Group assignment or membership rather than silently doing nothing

#### Scenario: Administrator assigns a role over a resource set
- **WHEN** an administrator assigns an administration role to a User or Group
- **THEN** the console requires an explicit resource set and shows which resources the assignment will cover before submission
