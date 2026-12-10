# Spec Delta

## MODIFIED Requirements

### Requirement: Legacy preservation
The repository SHALL preserve historical legacy deployment records and existing persistent data while retiring the former API and web source directories and runnable legacy targets. Maintained platform defaults SHALL NOT reuse legacy databases, migration history, cookies or image identities.

#### Scenario: Rename compatibility
- **WHEN** callers use documented root development and build commands after retiring the renamed legacy targets
- **THEN** maintained platform applications are selected, historical legacy commands remain records only, and existing persistent data remains untouched

#### Scenario: Retired source cleanup
- **WHEN** the former Realm applications are removed
- **THEN** local source edits are backed up reversibly, current workspace/build targets use maintained applications, and no persistent deployment data is deleted

#### Scenario: Wrong database
- **WHEN** the new platform is configured with a legacy or customer schema
- **THEN** startup rejects it without modifying or adopting its tables
