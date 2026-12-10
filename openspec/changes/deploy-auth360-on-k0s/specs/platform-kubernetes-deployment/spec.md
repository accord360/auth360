## Purpose

Create and manage isolated Customer Identity servers on Kubernetes using the platform's existing workspace authority, durable intent and data-retention guarantees.

## ADDED Requirements

### Requirement: Explicit trusted provisioning backend

The installation SHALL explicitly select Compose or Kubernetes provisioning. Kubernetes workers SHALL use only operator-approved namespaces, templates, images, ingress domains, storage classes and custody profiles. Product/API/UI containers SHALL NOT receive host Docker access or worker cluster credentials. Existing local provisioning SHALL remain compatible.

#### Scenario: Create a Kubernetes server
- **WHEN** an authorized developer submits supported Customer Identity creation with a new idempotency key
- **THEN** intent, selected backend, stable public endpoints and an available custody profile are reserved atomically before external effects

#### Scenario: Unsupported input or exhausted profiles
- **WHEN** a caller supplies arbitrary infrastructure settings, selects Workforce, exceeds quota or no independent custody profile remains
- **THEN** the operation fails without provisioning or partial reservations

### Requirement: Isolated persistent customer resources

Each deployment SHALL have independent database storage, credentials, signing/custody authority, sessions and keys. Network policy SHALL restrict database access to its API, UI access to intended ingress and API access to required services. Unprivileged product workloads SHALL lack cluster API credentials and host mounts. Resource requests/limits and retained storage SHALL be explicit.

#### Scenario: Two servers
- **WHEN** two servers run in the approved managed namespace
- **THEN** neither product runtime can access the other's database, credentials or private service endpoints

#### Scenario: Foreign or missing resource
- **WHEN** a colliding resource lacks matching installation/workspace/deployment ownership or an expected resource disappears
- **THEN** it is never adopted or removed and status reports safe conflict or unavailability

### Requirement: Fenced idempotent lifecycle

Kubernetes reconciliation SHALL reuse current authorization, durable jobs, leases, fencing and audit. Retry SHALL preserve committed deployment identity, endpoints and protected material. Ready SHALL require actual database/API/UI readiness and compatible bootstrap. Start/stop SHALL retain data; retirement SHALL remove only owned serving runtime while retaining database storage, recovery material and audit. No destructive purge SHALL be added.

#### Scenario: Crash or dependency outage
- **WHEN** a worker loses its lease, exits after a resource write or cannot reach Kubernetes/KMS/storage
- **THEN** no false ready result is committed and a current retry discovers owned resources without rotating secrets or duplicating the server

#### Scenario: Stop start and retire
- **WHEN** authorized lifecycle requests execute
- **THEN** stopped servers stop serving, start restores the same identity/data, and retired servers lose public serving resources without losing recovery storage or credentials

#### Scenario: Newer desired state
- **WHEN** a newer lifecycle request supersedes an in-flight operation
- **THEN** stale work cannot overwrite newer state or mutate resources carrying a newer fence

### Requirement: Stable public identity

API issuers, console links, callback paths and passkey RP/origins SHALL derive from validated operator configuration and remain persisted per deployment. Public deployments SHALL require HTTPS and SHALL NOT advertise localhost.

#### Scenario: Browser integration
- **WHEN** a public deployment is ready
- **THEN** discovery, console navigation, OAuth consent/callback and passkey ceremonies resolve the same configured deployment through TLS ingress

#### Scenario: Configuration drift
- **WHEN** adopted runtime identity or custody configuration changes incompatibly
- **THEN** reconciliation refuses implicit migration and preserves existing data and keys

#### Scenario: Customer browser-origin compromise
- **WHEN** a customer UI is compromised or attempts to set a parent-domain platform cookie
- **THEN** its browser origin is distinct from the platform and other customer UIs, platform mutation origin checks reject its requests and platform authentication accepts only host-prefixed production cookies


### Requirement: Independent customer browser origins

Each new Kubernetes customer console SHALL use `<deployment-uuid>.customer.<platform-host>` as its HTTPS hostname and exact passkey RP, distinct from the platform, dedicated login, API issuer and other customer consoles. The reserved `workforce` namespace SHALL NOT enable Workforce provisioning. Proxy headers SHALL not determine identity.

#### Scenario: Independent origin construction
- **WHEN** a new customer deployment is admitted
- **THEN** its configured hostname and exact RP are independent and neither proxy headers nor a reserved Workforce namespace enable another identity

### Requirement: Preserve adopted public identity

Existing persisted endpoint/RP identities SHALL remain unchanged on upgrade. Changing backend or origin for adopted data SHALL fail closed pending explicit migration.

#### Scenario: Adopted public identity
- **WHEN** an upgrade proposes a different backend or origin for adopted data
- **THEN** it refuses implicit migration and retains the persisted endpoint and RP identity
