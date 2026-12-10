## ADDED Requirements

### Requirement: Accurate audit table evidence
The Customer Identity administrator Audit log SHALL show action, actor, target, attribution plane and the actual occurred_at_seconds instant using localized date, time and the viewer browser time zone. Search and pagination SHALL retain their existing behavior.

#### Scenario: Populated audit log
- **WHEN** an authorized administrator opens audit results
- **THEN** each event displays its actual timestamp, target and localized plane with clear column labels

#### Scenario: Missing actor and future plane
- **WHEN** an event has no actor or an unknown plane
- **THEN** the actor uses the existing missing-value marker and the unknown plane remains readable without inventing attribution

#### Scenario: Server render
- **WHEN** the page is initially rendered on the server
- **THEN** timestamps use the existing neutral placeholder until the browser formats the instant in its configured IANA time zone
