## ADDED Requirements

### Requirement: Publish a descriptive management permission catalog
Auth360 SHALL publish the complete management-permission catalog for custom Role composition with a stable code, human-readable title, description, and composability indicator, without representing those permissions as OAuth scopes.

#### Scenario: Authorized administrator requests the catalog
- **WHEN** an administrator authorized to manage Roles opens the Role composer
- **THEN** Auth360 returns every management permission with its code, title, description, and whether that administrator may compose it

#### Scenario: Administrator lacks permission to manage Roles
- **WHEN** a caller without Role-management authority requests the composition catalog
- **THEN** Auth360 denies the request without disclosing unavailable Tenant authority

### Requirement: Update an unreferenced custom management Role
Auth360 SHALL allow an authorized administrator to update a Tenant-owned custom management Role's name and permission set using optimistic version checks, while built-in Roles remain immutable.

#### Scenario: Administrator updates a custom Role
- **WHEN** an administrator submits an allowed permission set at the custom Role's current version
- **THEN** Auth360 atomically updates the Role, advances its version, and returns the updated Role

#### Scenario: Administrator updates a stale or built-in Role
- **WHEN** an administrator submits an old Role version or addresses a built-in Role for update
- **THEN** Auth360 rejects the request without changing the Role
