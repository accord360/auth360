## Purpose

Deliver the platform, its dedicated Customer Identity dependency and Sales Genie through the existing k0s GitOps infrastructure with public HTTPS identity and explicit activation prerequisites.

## ADDED Requirements

### Requirement: Public bootstrap and real mail

Public bootstrap SHALL use configured HTTPS issuers, UI origins and exact relying-party callbacks, preserve resumable secret issuance and reject adopted-identity drift. Platform and product mail SHALL use explicit authenticated TLS SMTP settings rather than public development inboxes.

#### Scenario: First boot and repeat boot
- **WHEN** approved configuration and supplied secrets initialize a fresh installation and bootstrap runs again
- **THEN** the same dedicated platform directory/client and persistent configuration remain usable without duplicating identities or rotating issued credentials

#### Scenario: Partial configuration or ambiguous issuance
- **WHEN** SMTP/KMS/origin settings are incomplete or bootstrap cannot prove whether a secret was issued
- **THEN** readiness fails with a bounded diagnostic and requires recovery without deleting state

### Requirement: Reviewable GitOps delivery

Portable manifests SHALL follow existing ingress, TLS, storage, registry and secret-delivery conventions. Public activation SHALL require verified domain/DNS authority and TLS coverage at each actual hostname depth; a TLS wildcard for the platform apex SHALL NOT be treated as coverage for customer console/API subdomains.

#### Scenario: Prepare without rollout
- **WHEN** manifests and release configuration are rendered and validated locally
- **THEN** no live cluster, DNS, registry, remote key or existing application changes occur

#### Scenario: Activation prerequisites
- **WHEN** image pins, credentials, backup/storage/ingress prerequisites or measured capacity are absent
- **THEN** preflight explains the missing inputs and does not claim public deployment acceptance

### Requirement: Single-instance Sales Genie delivery

Sales Genie SHALL run with its independent public origin, exact Customer Identity issuer/client/connector configuration, mounted application/model credentials and persistent operation journal. It SHALL retain its single-process in-memory-session limits and require fresh sign-in after restart; provider custody remains in Customer Identity. Readiness SHALL not claim a real provider/model exchange without observing it.

#### Scenario: Restart
- **WHEN** the Sales Genie pod restarts
- **THEN** journal data remains, pending session work does not replay automatically, and fresh sign-in uses the configured public callback

#### Scenario: Missing credentials
- **WHEN** required runtime credentials or compatible client/connector registrations are absent
- **THEN** the deployment exposes actionable unready status without leaking values or substituting fixture behavior

### Requirement: Dedicated backup buckets

The public Kubernetes installation SHALL configure independent S3 backup buckets for its platform database, dedicated login database and every retained managed custody profile. Trusted configuration SHALL name each destination explicitly and reject missing, malformed or reused buckets without shared-root fallback.

#### Scenario: Two managed profiles and static databases
- **WHEN** an operator prepares platform, login and two managed profiles
- **THEN** four distinct buckets are required and each rendered database and worker profile uses only its configured destination and credential

#### Scenario: Missing, shared or changed destination
- **WHEN** a destination is absent, malformed, shares another profile's bucket or differs from adopted custody identity
- **THEN** preflight or worker reconciliation rejects the configuration without acquiring new authority, moving data or weakening bucket permissions

#### Scenario: Native backup and recovery
- **WHEN** a dedicated backup identity performs a native backup and isolated restore
- **THEN** bucket metadata and own-bucket object operations work while other-bucket operations are denied, and readiness is not claimed from generic object probes alone

### Requirement: Disabled optional examples create no runtime resources
An Auth360-only configuration with `sales_genie_enabled=false` SHALL create no
Sales Genie workload, storage, Service, Ingress or traffic policy and SHALL NOT
require its image, host, registration or credentials. Core image publication
SHALL default to the six Auth360 components; example publication SHALL require
an explicit opt-in independent of activation.

#### Scenario: Auth360-only release without example configuration
- **WHEN** Sales Genie is disabled and its configuration, host and image are absent
- **THEN** core release validation succeeds with otherwise valid prerequisites
- **AND** no Sales Genie resources or worker deployment binding are emitted


### Requirement: Independent public login entry

New public bootstrap examples SHALL use platform `https://auth360cloud.com`, independent login UI `https://login.auth360cloud.com`, independent issuer/API `https://login-api.auth360cloud.com` and exact platform `/auth/callback`; `/auth/start` SHALL redirect through that independent login origin rather than mounting the identity product under the platform `/auth` path.

#### Scenario: Start public sign-in
- **WHEN** a user starts sign-in through /auth/start
- **THEN** the configured independent login origin and exact platform callback are used

### Requirement: Native public authentication boundaries

Sensitive pages SHALL retain native forms, scoped Secure cookies, CSRF and no-store boundaries. Production platform authentication cookies SHALL use `__Host-` names with Secure, HttpOnly, Path=/ and no Domain attribute; unprefixed legacy cookies SHALL not authenticate public platform requests.

#### Scenario: Unprefixed public cookie
- **WHEN** a public platform request supplies only an unprefixed legacy authentication cookie
- **THEN** it does not authenticate, while native forms and CSRF protections remain intact


### Requirement: Reproducible secret-free ownership boundaries

Installation-owned bootstrap resources and worker-owned customer resources SHALL have distinct ownership. Images SHALL be immutable, artifacts reproducible and initial application synchronization manual. No secret values SHALL enter Git, rendered public artifacts or build arguments.

#### Scenario: Review release artifacts
- **WHEN** installation and worker artifacts are prepared
- **THEN** ownership is distinct, images immutable, artifacts reproducible, initial sync manual and secret values absent from public artifacts


### Requirement: Backup authority isolation

Native backup bucket checks and object operations SHALL succeed only within the identity's own bucket. Runtime identities SHALL NOT list, read or write other workloads' buckets or administer buckets.

#### Scenario: Cross-bucket backup access
- **WHEN** a runtime backup identity attempts another workload's bucket operations or bucket administration
- **THEN** that access is denied while its own native backup operations remain available

### Requirement: Immutable retained backup identity

Profile backup destinations SHALL remain part of immutable custody identity; changes to adopted destinations SHALL fail closed rather than moving data. Existing Compose deployments and FinSnap/Portfolio storage SHALL remain unchanged.

#### Scenario: Adopted destination drift
- **WHEN** a retained profile's destination changes
- **THEN** reconciliation refuses implicit migration and leaves Compose and unrelated storage unchanged
