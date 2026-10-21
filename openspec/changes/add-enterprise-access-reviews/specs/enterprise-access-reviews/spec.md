## Purpose

As Organization memberships, application assignments and agent connection grants grow, enterprises need a repeatable way to review who retains access and revoke it safely. Reviews must be based on real current authorization and retain evidence of decisions and enforcement outcomes.

## ADDED Requirements

### Requirement: Create scoped review campaigns
Authorized administrators SHALL create campaigns with defined resource scope, reviewer assignments and deadlines, and reviewers SHALL see only currently authorized items.

#### Scenario: Campaign starts
- **WHEN** a configured campaign is activated
- **THEN** it snapshots eligible authority paths and creates review items once

#### Scenario: Reviewer loses authority
- **WHEN** an assigned reviewer loses access to the reviewed scope
- **THEN** subsequent reads and decisions are denied without exposing the items

### Requirement: Distinguish decisions from enforcement
Review decisions SHALL be retained as evidence and revocation SHALL use current source revisions and existing domain guards, with pending/conflict/failed enforcement visible.

#### Scenario: Stale item
- **WHEN** authority changes after the campaign snapshot
- **THEN** revocation reports a conflict requiring re-resolution rather than deleting the new grant

#### Scenario: External deprovisioning pending
- **WHEN** a revoke decision requires downstream SCIM work
- **THEN** the item remains pending enforcement until the target outcome is confirmed

### Requirement: Review actual authorization paths
Review items SHALL distinguish direct and inherited access and SHALL report remaining effective access after a path is revoked.

#### Scenario: Group and direct access coexist
- **WHEN** a reviewer revokes a direct connection or application grant while Group access remains
- **THEN** the UI reports the remaining inherited authority

#### Scenario: Last owner reviewed
- **WHEN** a revoke decision would remove the final required owner
- **THEN** the existing owner guard rejects enforcement and the item records the conflict

#### Scenario: Scope authority has another path
- **WHEN** review enforcement removes one Role or assignment path but another active direct or Group path still permits the same Resource Server scope
- **THEN** evidence reports the remaining effective scope and does not claim all access was removed

### Requirement: Preserve review evidence and reminders safely
Campaign state, reviewer decisions and enforcement outcomes SHALL be auditable and exportable without secrets; deadlines SHALL notify responsible users without silently revoking access.

#### Scenario: Deadline passes
- **WHEN** a campaign has undecided items after its deadline
- **THEN** responsible reviewers/owners receive deduplicated notices and access is not automatically removed

#### Scenario: Evidence exported
- **WHEN** an authorized caller exports campaign evidence
- **THEN** only permitted decisions and safe authority metadata are included
