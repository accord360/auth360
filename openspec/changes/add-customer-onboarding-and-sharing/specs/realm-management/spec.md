## ADDED Requirements

### Requirement: Bind every Realm to one customer workspace
Every newly created Realm SHALL belong immutably to one customer workspace, record its authenticated creator, and inherit no authority from another customer workspace.

#### Scenario: Customer owner creates a Realm
- **WHEN** a verified workspace owner submits valid Realm configuration
- **THEN** Auth360 creates the Realm in that workspace, records the owner as creator, and grants no access to unrelated customers

#### Scenario: Shared operator creates a Realm
- **WHEN** an operator who is only a Realm or Client grantee attempts to create a new Realm
- **THEN** Auth360 rejects the request because object grants do not confer workspace ownership

### Requirement: Filter Realm collections by ownership and sharing
Realm list and get operations SHALL return only Realms owned by the caller's workspace or covered by active authority, except for existing Platform Administrator access.

#### Scenario: Two customers list Realms
- **WHEN** two workspace owners independently list Realms
- **THEN** each receives only that owner's workspace Realms plus any separately shared Realms

#### Scenario: Read a foreign Realm identifier
- **WHEN** a customer operator requests an unrelated Realm by identifier
- **THEN** Auth360 returns the configured non-disclosing result without revealing its workspace or creator

### Requirement: Preserve legacy Realm ownership safely
Existing Realm rows SHALL remain operable after migration under a legacy platform workspace, and migration SHALL NOT invent an authenticated creator when none can be established safely.

#### Scenario: Read a pre-existing Realm after migration
- **WHEN** an authorized existing Platform Administrator reads a migrated Realm
- **THEN** Auth360 returns it under the legacy platform workspace with creator attribution absent when not provable

