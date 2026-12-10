## MODIFIED Requirements

### Requirement: Personal and team ownership

The platform SHALL create one personal workspace on first successful enrollment. Until authoritative premium subscriptions exist, it SHALL deny additional workspace creation server-side and SHALL NOT offer actionable creation or upgrade controls. Existing workspace data, memberships and invitation policy SHALL be preserved. Personal workspace access and identity server creation SHALL remain available.

#### Scenario: Concurrent first login
- **WHEN** two successful enrollments race for the same issuer/subject
- **THEN** one principal and one personal workspace are committed

#### Scenario: Additional workspace creation unavailable
- **WHEN** an authenticated user directly requests creation of an additional workspace
- **THEN** the API denies with 403 and creates no workspace or membership

#### Scenario: Creation controls unavailable
- **WHEN** a signed-in user opens the workspace overview
- **THEN** the UI explains the restriction and provides no actionable creation form or upgrade link while preserving personal workspace navigation

#### Scenario: Existing team membership
- **WHEN** a current member opens an existing team workspace or accepts a valid existing invitation
- **THEN** existing membership and invitation rules continue without automatic access revocation

#### Scenario: Solo to team
- **WHEN** an owner invites collaborators to an existing team workspace
- **THEN** deployments and issuers remain unchanged

#### Scenario: Caller asserts premium
- **WHEN** a caller supplies their own claimed premium status
- **THEN** it grants no workspace creation authority
