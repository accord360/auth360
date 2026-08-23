## ADDED Requirements

### Requirement: Remove an unused Realm Group safely
Auth360 SHALL allow an authorized Realm administrator to remove a Realm Group only when it has no Realm User, Client-access, or application-Role mappings.

#### Scenario: Administrator removes an unused Realm Group
- **WHEN** an authorized administrator confirms removal of an empty, unmapped Realm Group
- **THEN** Auth360 deletes that Realm Group and the console removes it from the Realm directory

#### Scenario: Administrator removes a referenced Realm Group
- **WHEN** an administrator attempts to remove a Realm Group with Users, Client access, or application-Role mappings
- **THEN** Auth360 returns a conflict and leaves the Group and mappings unchanged
