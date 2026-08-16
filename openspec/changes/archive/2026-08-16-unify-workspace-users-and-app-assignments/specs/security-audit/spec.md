## ADDED Requirements

### Requirement: Attribute unified human actions
Security audit events for human actions SHALL record the Account, selected Workspace User, Workspace, target, action, outcome, and applicable authorization revision without storing credentials or invitation secrets.

#### Scenario: User changes a Client assignment
- **WHEN** an authorized User creates, updates, or revokes a Client assignment
- **THEN** the mutation and audit event commit atomically with Account and Workspace User attribution

### Requirement: Preserve migration provenance
Identity migration SHALL retain durable evidence linking legacy Operator and Realm User references to their replacement Account, Workspace User, or Realm subject without exposing that mapping through unauthorized APIs.

#### Scenario: Historical Operator event is inspected
- **WHEN** an authorized auditor reads a pre-migration event
- **THEN** Auth360 presents stable historical attribution and, when safe, the migrated identity reference without rewriting the original event

