# Admin Console Agent Access

## Purpose

Defines first-class administration of agent identity, execution, delegated authority, approvals, and external connections while preserving every security-relevant domain distinction.

## ADDED Requirements

### Requirement: Preserve agent identity layers

The console SHALL represent Agent Definition, immutable Agent Version, Agent principal, Agent Instance, and Workload Identity as distinct linked objects and SHALL NOT infer user authority from any one of those identities.

#### Scenario: Inspect an Agent

- **WHEN** an authorized operator opens an Agent detail
- **THEN** the console distinguishes its principal identity, owner, Definition, current and historical Versions, instances, declared tools, Grants, Delegations, and effective authority

#### Scenario: Inspect an Agent Instance

- **WHEN** an operator opens an Agent Instance
- **THEN** the console identifies the Agent Version, initiating principal, parent instance, workload identity, workflow correlation, lifecycle, bound Delegation, and authority expiry supplied by the backend

#### Scenario: Agent backend is absent

- **WHEN** the deployment has no Agent registry or Instance API
- **THEN** Agent routes remain unavailable and the console does not reinterpret OAuth Clients or Service Accounts as Agents

### Requirement: Present agent permissions by resource

Agent access views SHALL group server-derived permissions by resource, distinguish direct Grants from Delegations and declared tool manifests, and expose relevant constraints and expiry.

#### Scenario: Tool is declared but not authorized

- **WHEN** an Agent Version declares a tool that no current Grant or Delegation authorizes
- **THEN** the console labels the tool as declared capability rather than effective authority

#### Scenario: Delegated authority expires

- **WHEN** an Agent's authority is bounded by an expiring Delegation
- **THEN** the console shows the expiration and does not present that permission as a permanent Grant

### Requirement: Inspect execution lineage

Agent execution detail SHALL provide a bounded, navigable lineage from initiating principal through parent and child Agent Instances to workload and invoked resource evidence where the backend records it.

#### Scenario: Inspect a child-agent execution

- **WHEN** an instance was spawned by another Agent Instance
- **THEN** the console displays both execution lineage and the separate Delegation lineage that authorized the child

#### Scenario: Execution graph exceeds bounds

- **WHEN** lineage exceeds configured depth or node limits
- **THEN** the console renders a summarized graph and supports server-backed expansion with a complete structured list fallback

### Requirement: Distinguish authorization revocation from compute termination

The console SHALL present delegated-authority revocation and runtime execution termination as separate operations with distinct permissions, availability, effects, and outcomes.

#### Scenario: Revoke instance-bound authority

- **WHEN** an authorized operator revokes the active Delegation bound to an Agent Instance
- **THEN** future authorization checks deny that authority according to backend semantics while the console does not claim the compute process was terminated

#### Scenario: Terminate an execution

- **WHEN** the runtime exposes a supported termination operation and an authorized operator confirms it
- **THEN** the console requests runtime termination and does not imply that ancestor or standing Delegations were revoked unless the backend reports that effect

### Requirement: Administer Delegations as authority chains

The console SHALL provide bounded Delegation collections and details showing subject or delegator, actor, bound Agent Instance, parent and children, resources, permissions, constraints, validity, expiry, redelegation rules, depth, status, and related evidence.

#### Scenario: Inspect a Delegation chain

- **WHEN** an operator opens a child Delegation
- **THEN** the console renders an inspectable path to the root authority source and an accessible child tree with each edge's identifier, authority, resource, constraints, expiry, and status

#### Scenario: Child authority is shown

- **WHEN** child and parent Delegations are displayed together
- **THEN** the console communicates that child authority must be a subset of parent authority and highlights backend-reported invariant violations without attempting to repair them in the browser

#### Scenario: Revoke a parent Delegation

- **WHEN** an authorized operator confirms parent revocation
- **THEN** the confirmation identifies the backend-reported descendant impact and the console refreshes lineage after the server commits revocation

### Requirement: Process bounded Approval Requests

The console SHALL provide pending, completed, rejected, expired, and consumed Approval Request views with requesting Agent, Agent Instance, represented principal, action, resource, canonical parameter summary or hash, triggering Policy, Delegation, expiry, and contextual evidence returned by the backend.

#### Scenario: Approve a one-shot operation

- **WHEN** an authorized approver confirms an exact pending operation
- **THEN** the backend binds approval to the canonical operation payload and the console reports success only after the approval is committed

#### Scenario: Operation changed after approval was displayed

- **WHEN** the canonical payload or approval revision no longer matches at submission
- **THEN** the server rejects stale approval and the console requires review of the changed operation

#### Scenario: Broader approval mode is unsupported

- **WHEN** the backend supports approve-once but not workflow, session, or standing approval
- **THEN** the console offers only approve-once and does not fabricate broader semantics

### Requirement: Separate identity-provider and credential-provider connections

The console SHALL provide distinct navigation and models for identity-provider connections used for authentication and credential-provider connections used to broker external authority for services or Agents.

#### Scenario: Inspect an identity provider

- **WHEN** the identity-connection backend exists and an operator opens a connection
- **THEN** the console displays supported provider, lifecycle, health, configuration metadata, connected principals, and safe errors without provider secret material

#### Scenario: Inspect a credential provider

- **WHEN** the credential-broker backend exists and an operator opens a connection
- **THEN** the console displays provider, connected principals, granted scope metadata, refresh health, consuming Agents, and reconnect or revoke operations without refresh tokens

### Requirement: Gate agent capabilities on authoritative APIs

Agent, Instance, Workload, Delegation, Approval, execution, and connection routes SHALL be enabled only after their typed, realm-scoped, permission-enforced backend APIs and lifecycle semantics exist.

#### Scenario: Only an Agent registry is implemented

- **WHEN** Agent definitions and instances exist but Delegation and Approval APIs do not
- **THEN** the console enables Agent registry views and clearly marks Delegation and Approval sections unavailable rather than populating placeholders

### Requirement: Enforce agent-operation permissions

Agent read/manage, Workload read/manage, Delegation read/manage/revoke, Approval read/manage, and execution termination SHALL be independently enforceable by the backend.

#### Scenario: Agent Operator may revoke but not manage keys

- **WHEN** an Agent Operator has Delegation revoke permission and lacks signing-key permission
- **THEN** Delegation revocation is available while signing-key operations remain denied and unavailable
