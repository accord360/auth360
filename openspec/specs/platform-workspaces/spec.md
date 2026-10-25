# platform-workspaces Specification

## Purpose
Support individuals and organizations through workspace-scoped ownership, membership and deployment authority without merging identity planes.

## Requirements

### Requirement: Personal and team ownership

The platform SHALL create one personal workspace on first successful enrollment and SHALL support additional team workspaces and multiple memberships. Adding team members SHALL preserve existing deployment ownership and endpoints.

#### Scenario: Concurrent first login
- **WHEN** two successful enrollments race for the same issuer/subject
- **THEN** one principal and one personal workspace are committed

#### Scenario: Solo to team
- **WHEN** an owner invites collaborators to an existing workspace
- **THEN** deployments and issuers remain unchanged

### Requirement: Current workspace authorization

The platform SHALL support Owner, Admin, Developer, Business Analyst and Viewer. Owners SHALL manage settings, all memberships and all deployment actions. Admins SHALL manage non-owner memberships/invitations and deployments except retirement, and SHALL NOT grant Owner or modify Owner memberships. Developers SHALL create/read/start/stop/retry deployments and retrieve initial handoff without membership/settings authority or retirement. Business Analysts SHALL read safe detailed configuration, workspace audit and operational reports without mutations, credentials or customer identities. Viewers SHALL read only basic safe workspace/catalog/deployment status without detailed configuration, audit, reports, mutations or credentials. All operations SHALL resolve current permissions and return non-disclosing not-found for foreign resources.

#### Scenario: Viewer mutation
- **WHEN** a viewer requests deployment creation or credential reveal
- **THEN** the API denies it regardless of rendered UI controls

#### Scenario: Removed member
- **WHEN** a removed member uses an existing session and stale workspace page
- **THEN** the next workspace operation is denied

#### Scenario: Foreign deployment
- **WHEN** a member addresses a deployment in another workspace
- **THEN** the response does not disclose its existence or metadata

### Requirement: Explicit single-use invitations

Owners and Admins within their delegation ceiling SHALL invite verified recipients with expiring revocable single-use invitations. Acceptance SHALL require an authenticated intended recipient and commit membership, consumption and audit atomically; invitation email SHALL NOT become a principal identity key.

#### Scenario: Invitation acceptance
- **WHEN** the intended verified recipient accepts within seven days
- **THEN** membership is created once for their trusted issuer/subject principal

#### Scenario: Invalid invitation
- **WHEN** a different recipient or expired, revoked or consumed invitation is used
- **THEN** no membership or authority is created

### Requirement: Last-owner protection

Workspace role changes SHALL preserve at least one effective owner under concurrency and SHALL use current revisions and transactional audit.

#### Scenario: Concurrent owner removal
- **WHEN** two requests would remove or demote all remaining owners
- **THEN** at least one is rejected so an owner remains

#### Scenario: Authority boundaries
- **WHEN** a person owns a platform workspace
- **THEN** they receive no implicit customer application identity or product administrator session

### Requirement: Role-specific read and delegation boundaries

Detailed operational reporting SHALL use bounded workspace-owned audit and deployment projections with no secret or customer identity fields. API authorization SHALL distinguish these reads from basic Viewer status. Role changes and invitations SHALL enforce both current actor authority and the target role/identity in-transaction.

#### Scenario: Developer operation
- **WHEN** a Developer starts or retries a deployment within their workspace
- **THEN** the operation is permitted subject to current lifecycle and resource checks, while membership changes and retirement remain denied

#### Scenario: Business Analyst reporting
- **WHEN** a Business Analyst reads their workspace configuration, audit or operational report
- **THEN** a bounded safe projection is returned and credential reveal or any mutation is denied

#### Scenario: Viewer restricted read
- **WHEN** a Viewer directly requests detailed configuration, audit or operational reports
- **THEN** the API denies the request while basic deployment status remains available

#### Scenario: Admin membership delegation
- **WHEN** an Admin invites or changes a non-owner member to an allowed non-owner role
- **THEN** the mutation and audit commit under current authorization, but granting Owner or modifying an Owner is denied
