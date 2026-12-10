# Spec Delta

## Purpose

Provide understandable Free and Paid account allowances and race-safe server admission across workspaces while protecting retained customer data and independent infrastructure capacity.

## ADDED Requirements

### Requirement: Stable account sponsorship across workspaces

Every workspace SHALL have one stable sponsoring entitlement account, rooted in a trusted platform principal. Server allowance SHALL aggregate all deployments charged to that account across its Personal and team workspaces, independent of the actor performing creation. Workspace creation, invitations, membership changes and Owner changes SHALL NOT mint allowance or silently transfer sponsorship.

#### Scenario: First account and team workspace
- **WHEN** a newly enrolled principal receives a Personal workspace and later creates team workspaces
- **THEN** those workspaces share that principal's entitlement account and remaining allowance

#### Scenario: Collaborator attempts bypass
- **WHEN** a different authorized member creates in a workspace whose sponsor has no remaining allowance
- **THEN** creation is denied without using the member's separate free allowance

#### Scenario: Ownership or membership changes
- **WHEN** owners are added, removed or changed or a creator leaves a team
- **THEN** existing sponsorship and deployment charges remain unchanged and no quota slot is granted

#### Scenario: Unresolved sponsorship
- **WHEN** a workspace lacks an unambiguous reviewed sponsoring account during migration
- **THEN** new creation is blocked with an actionable sponsorship-resolution reason while authorized access to existing servers remains available

### Requirement: Explicit Free and Paid product allowances

Free SHALL permit one retained Customer Identity server per sponsoring account. Paid SHALL permit more eligible servers using explicit finite operator-configured limits above Free. Plan eligibility SHALL NOT enable an unavailable product or override infrastructure admission. Prices, automatic paid activation and unapproved product benefits SHALL NOT be invented.

#### Scenario: Free first server
- **WHEN** a Free account with no reservation requests an eligible Customer Identity server and independent capacity permits it
- **THEN** creation reserves its one allowance and permits the real product setup workflow

#### Scenario: Free second server in another workspace
- **WHEN** the same sponsoring account has one retained Customer Identity server and requests another in any sponsored workspace
- **THEN** admission returns entitlement_limit_reached without a deployment, job, capacity reservation or external effect

#### Scenario: Configured Paid allowance
- **WHEN** a trusted operator assigns a valid Paid entitlement with a configured Customer Identity limit above one
- **THEN** the account can admit more Customer Identity servers up to that effective limit, subject to separate capacity guards

#### Scenario: Invalid paid configuration
- **WHEN** a Paid limit is missing, unbounded or does not exceed the Free allowance
- **THEN** the invalid policy cannot activate and new admissions dependent on it fail closed without silently receiving unlimited capacity

#### Scenario: Workforce or unknown product
- **WHEN** a Free or Paid account directly requests Workforce Identity or an unknown product
- **THEN** Workforce returns product_unavailable and an unknown product returns not-found, with no intent, reservation, job or infrastructure

### Requirement: Atomic entitlement admission and idempotency

Creation SHALL authorize the current actor and atomically reserve account allowance, infrastructure capacity, payload-bound idempotency, intent, job and audit before external effects. Concurrent requests across workspaces SHALL NOT oversubscribe an account. A repeated accepted request SHALL resolve the same deployment without charging a second slot even when the account is now full.

#### Scenario: Concurrent last slot
- **WHEN** distinct creation requests race for one account's final slot from different workspaces or actors
- **THEN** at most one intent commits and all others receive an entitlement denial without partial reservations

#### Scenario: Same accepted request
- **WHEN** an authorized actor repeats the accepted workspace-scoped key and payload after allowance is exhausted
- **THEN** the original deployment is returned without a second charge or job

#### Scenario: Conflicting idempotency payload
- **WHEN** a key already bound to a payload is reused for a different payload
- **THEN** conflict is returned without another reservation

#### Scenario: Transaction rollback
- **WHEN** any admission persistence step fails
- **THEN** all new intent, allowance and capacity reservations roll back together and no external effect occurs

#### Scenario: Policy changes before execution
- **WHEN** an unstarted queued creation no longer has a valid admission under current policy
- **THEN** the worker holds it with a safe actionable reason before its first external effect rather than provisioning outside policy
- **AND** workers preserve established resources and reservations when effects have already occurred

### Requirement: Retained-resource reservation lifecycle

An admitted server SHALL consume one allowance through requested, provisioning, ready, starting, stopping, stopped, failed, retiring and retained retired states. Retries and lifecycle commands SHALL reuse its reservation. Cancellation or failure SHALL release allowance only after durable verification that no external or retained resource remains and stale workers cannot create one. Retirement SHALL NOT imply purge or slot reuse.

#### Scenario: Failure after partial provisioning
- **WHEN** provisioning fails after creating a database, secret, volume or other retained resource
- **THEN** its reservation remains charged and retry preserves the same deployment and data

#### Scenario: Stop and retained retirement
- **WHEN** a server is stopped or retired with retained data
- **THEN** allowance and custody reservations remain occupied and the UI explains this before confirmation

#### Scenario: Retry and worker recovery
- **WHEN** a failed job is retried or an expired lease is recovered
- **THEN** one existing reservation is reused and no duplicate server is admitted

#### Scenario: Safe no-effect cancellation
- **WHEN** an operator cancels an intent before effects and fencing plus inspection verifies no external or retained resources exist
- **THEN** a single audited release can restore allowance without releasing any other deployment's custody or retained storage

#### Scenario: Uncertain cancellation
- **WHEN** cancellation or failure has uncertain external effects or a stale lease cannot yet be fenced
- **THEN** its allowance remains reserved pending reconciliation and no replacement slot is advertised

### Requirement: Independent capacity admission and safe errors

Account entitlement SHALL be enforced in both supported provisioning backends alongside installation, workspace, storage, custody-profile and resource capacity guards. Responses SHALL distinguish entitlement exhaustion, capacity unavailability, invalid input, unavailable policy and permission failure without exposing private infrastructure or foreign resources. Payment SHALL NOT imply available capacity.

#### Scenario: Paid but capacity unavailable
- **WHEN** Paid allowance remains but an installation bound or unused custody-profile pool is exhausted
- **THEN** creation returns capacity_unavailable with retry or operator guidance and no partial reservation, and upgrading is not presented as the remedy

#### Scenario: Missing or foreign workspace
- **WHEN** a request reads allowances or attempts creation for a nonexistent or inaccessible workspace
- **THEN** it returns non-disclosing not-found without sponsor, usage or resource information

#### Scenario: Invalid or unauthorized request
- **WHEN** creation contains invalid fields or the current role cannot create
- **THEN** admission returns the appropriate validation or authorization failure without quota consumption

### Requirement: Allowance display matches enforcement

The workspace and provisioning decision SHALL show the effective plan, eligible products, allowance scope, used/reserved count, limit, remaining count and creation eligibility from the same authoritative policy as admission. Free capabilities and configured Paid benefits SHALL be plain. Cross-workspace totals SHALL NOT disclose other workspaces' identities or resources. A snapshot SHALL NOT promise a reserved slot.

#### Scenario: Workspace and creation comparison
- **WHEN** an authorized member views the workspace and creation page at the same policy revision
- **THEN** both show consistent Free or Paid facts, charged-account scope, counts and block reasons, including that retained servers count
- **AND** Free describes one real Customer Identity server and its supported setup/lifecycle, while Paid describes the configured additional eligible-server allowance without invented features or pricing

#### Scenario: Another workspace consumes the slot
- **WHEN** another request consumes the final slot after the form renders
- **THEN** submission uses current policy, returns the current entitlement reason and refreshes displayed counts without losing non-secret input or creating resources

#### Scenario: Allowance service unavailable
- **WHEN** the policy summary cannot be loaded
- **THEN** the UI shows unavailable status and retry guidance instead of a fabricated Free limit or enabled creation

### Requirement: Reviewable non-purchasing upgrade path

An account at its plan limit SHALL receive a configured upgrade-information or request path describing additional eligible capacity and who can authorize it. Until commerce is separately approved, the path SHALL make no purchase, collect no payment, create no billing subscription and promise no price or instant activation. Browser claims SHALL NOT grant Paid authority.

#### Scenario: Free account requests more
- **WHEN** a Free account reaches its one-server allowance
- **THEN** the UI explains the limit and routes the sponsor to the configured request/contact path, or tells a collaborator to ask the sponsoring account owner

#### Scenario: Upgrade path not configured
- **WHEN** no actionable upgrade destination is configured
- **THEN** the UI truthfully says upgrades are not yet available and provides existing support guidance without a broken checkout or an automatic Paid grant

#### Scenario: Forged upgrade
- **WHEN** a caller submits a plan, paid flag or increased limit from the browser
- **THEN** server enforcement ignores or rejects it and retains the trusted entitlement

### Requirement: Non-destructive existing-resource rollout

Rollout SHALL inventory and explicitly attribute existing deployments before enforcement. Existing over-limit resources and data SHALL remain readable and operable under existing authority without automatic deletion, stopping, credential reset or forced payment. New creation SHALL be blocked while over limit; downgrade SHALL NOT revoke existing resource reservations. Unresolved exceptions SHALL require review before rollout.

#### Scenario: Existing account above Free allowance
- **WHEN** existing deployments attributed to a Free account exceed one at cutover
- **THEN** all existing reservations are recorded, over-limit status and upgrade guidance are shown, and new creation is blocked without destroying or stopping those servers

#### Scenario: Existing server recovery after downgrade
- **WHEN** an over-limit account starts or retries its existing stopped or partially provisioned server
- **THEN** the same reservation remains valid for data-preserving recovery subject to current permissions and infrastructure safety, without admitting another server

#### Scenario: Unresolved rollout mapping
- **WHEN** existing ownership cannot establish a sponsor or policy revision safely
- **THEN** enforcement activation for new creation in that scope remains blocked until reviewed mapping is supplied, without inferring payment or moving data
