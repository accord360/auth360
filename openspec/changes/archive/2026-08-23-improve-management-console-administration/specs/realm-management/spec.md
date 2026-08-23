## ADDED Requirements

### Requirement: Administer managed Realm lifecycle from the console
The managed console SHALL let an authorized administrator read, rename, disable, and re-enable a Tenant-owned Realm using its current configuration revision, while keeping Realm ownership immutable.

#### Scenario: Administrator updates a managed Realm
- **WHEN** an authorized administrator submits a new name or lifecycle state at the Realm's current configuration revision
- **THEN** the console applies the update, shows the returned revision and lifecycle, and refreshes affected navigation

#### Scenario: Administrator submits a stale Realm update
- **WHEN** the Realm changed after it was displayed and the administrator saves an older revision
- **THEN** the console reports the conflict and does not overwrite the newer configuration
