# Admin Console Authorization

## Purpose

Defines administration and explanation of roles, grants, policies, relationships, effective authority, and authorization decisions without making the browser a policy authority.

## ADDED Requirements

### Requirement: Preserve authorization object semantics

The console SHALL provide separate collection and detail experiences for Roles, Grants, Policies, and Relationships and SHALL NOT flatten them into a generic permission record.

#### Scenario: Inspect a role

- **WHEN** an authorized operator opens a Role
- **THEN** the console shows its named permission bundle, assigned principals, validity data when modeled, and related resources without presenting assignments as direct Grants

#### Scenario: Inspect a direct grant

- **WHEN** an operator opens a Grant
- **THEN** the console identifies subject, resource, permission or scope, source, validity, conditions, and grantor fields supplied by the backend

#### Scenario: Inspect a relationship

- **WHEN** the relationship capability exists and an operator opens a relationship tuple
- **THEN** the console renders typed subject, relation, and object links rather than converting the tuple into a role

### Requirement: Edit only server-supported policy forms

The console SHALL use the backend's versioned policy representation and validation contract, SHALL NOT invent a frontend policy language, and SHALL offer read/explain-only policy views when safe visual editing is unavailable.

#### Scenario: Policy editing is unsupported

- **WHEN** the backend exposes immutable policy revisions but no supported mutation contract
- **THEN** the console shows policy source or structured data, revision, digest, status, and references without an edit control

#### Scenario: Submit a supported policy change

- **WHEN** an authorized operator submits a policy form supported by the backend
- **THEN** the server validates and versions the policy before the console reports success

### Requirement: Explain effective access from server evidence

Effective-access views SHALL group authority by resource and action and SHALL identify direct Grants, inherited Roles, Relationships, Delegations, constraints, and Policy revisions that contribute to the server-derived result.

#### Scenario: Inspect effective access

- **WHEN** an operator requests effective access for a principal
- **THEN** the API returns bounded explanation evidence and the console links each source to its canonical detail without independently recomputing authority

#### Scenario: Explanation is incomplete

- **WHEN** the backend can return an authorization result but cannot supply a complete trace
- **THEN** the console labels the available evidence as partial and does not infer missing evaluation steps

### Requirement: Provide a server-authoritative Authorization Explorer

The console SHALL let authorized operators submit supported subject, actor, Agent, Agent Instance, action, resource, contextual attributes, Delegation, and requested-scope inputs to a backend authorization check or explain API.

#### Scenario: Evaluate an authorization question

- **WHEN** an operator submits a valid supported authorization question
- **THEN** the backend evaluates current state and returns `ALLOW`, `DENY`, or `APPROVAL_REQUIRED` with reason codes and available explanation evidence

#### Scenario: Explain API is absent

- **WHEN** the backend has no authorization check or explanation endpoint
- **THEN** the Authorization Explorer remains unavailable and the console does not emulate a decision from downloaded Grants or Policies

#### Scenario: Context contains sensitive data

- **WHEN** an operator supplies contextual attributes
- **THEN** the console warns about allowed fields, excludes secrets from URLs and logs, and submits only the supported bounded context schema

### Requirement: Render decision traces deterministically

Authorization explanations SHALL identify request inputs, identity resolution, applicable Grants and Roles, Relationships, Delegation and constraints, Policy evaluation, approval obligation, final decision, reason codes, and Policy revision to the extent returned by the server.

#### Scenario: Render a denial

- **WHEN** the server denies an action because a Delegation lacks the requested permission
- **THEN** the console describes the missing delegated authority, highlights the relevant Delegation edge, and links to the source evidence without generating an unverified explanation

#### Scenario: Render approval required

- **WHEN** the server returns an approval obligation
- **THEN** the console distinguishes it from allow and deny and links to the applicable Policy or Approval Request when available

### Requirement: Provide accessible authorization visualizations

Permission matrices, effective-access summaries, relationship graphs, and decision traces SHALL supplement rather than replace complete structured representations.

#### Scenario: Matrix is too large

- **WHEN** a resource/principal permission matrix exceeds configured bounds
- **THEN** the console requires filters or server aggregation and does not attempt unbounded browser rendering

#### Scenario: Use the textual trace fallback

- **WHEN** visualization is disabled, unsupported, or accessed with assistive technology
- **THEN** every evaluation step, status, reason, and related-object link remains available in ordered text or a table

### Requirement: Treat decision history separately from live evaluation

Stored Authorization Decisions SHALL be immutable historical records, while Authorization Explorer results SHALL reflect current server state and SHALL be labeled as simulations or live checks according to backend semantics.

#### Scenario: Compare a historical denial with a current check

- **WHEN** an operator opens a historical decision and reruns an equivalent supported check
- **THEN** the console retains the historical Policy and Delegation revision context and displays the new result separately

### Requirement: Apply authorization-management permissions per action

Reading, simulating, creating, modifying, deleting, and assigning authorization objects SHALL require distinct server-enforced permissions where configured.

#### Scenario: Developer may simulate but not change policy

- **WHEN** a Developer has authorization-check permission but lacks policy-manage permission
- **THEN** the Explorer remains available while Policy mutation requests are denied by the API and unavailable in the UI
