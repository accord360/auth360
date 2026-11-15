## Purpose

Deliver the platform, its dedicated Customer Identity dependency and Sales Genie through the existing k0s GitOps infrastructure with public HTTPS identity and explicit activation prerequisites.

## ADDED Requirements

### Requirement: Public bootstrap and real mail

New public bootstrap examples SHALL use platform `https://auth360cloud.com`, independent login UI `https://login.auth360cloud.com`, independent issuer/API `https://login-api.auth360cloud.com` and exact platform `/auth/callback`; `/auth/start` SHALL redirect through that independent login origin rather than mounting the identity product under the platform `/auth` path. Public bootstrap SHALL use configured HTTPS issuers, UI origins and exact relying-party callbacks, preserve resumable secret issuance and reject adopted-identity drift. Platform and product mail SHALL use explicit authenticated TLS SMTP settings rather than public development inboxes. Sensitive pages SHALL retain native forms, scoped Secure cookies, CSRF and no-store boundaries. Production platform authentication cookies SHALL use `__Host-` names with Secure, HttpOnly, Path=/ and no Domain attribute; unprefixed legacy cookies SHALL not authenticate public platform requests.

#### Scenario: First boot and repeat boot
- **WHEN** approved configuration and supplied secrets initialize a fresh installation and bootstrap runs again
- **THEN** the same dedicated platform directory/client and persistent configuration remain usable without duplicating identities or rotating issued credentials

#### Scenario: Partial configuration or ambiguous issuance
- **WHEN** SMTP/KMS/origin settings are incomplete or bootstrap cannot prove whether a secret was issued
- **THEN** readiness fails with a bounded diagnostic and requires recovery without deleting state

### Requirement: Reviewable GitOps delivery

Portable manifests SHALL follow existing ingress, TLS, storage, registry and secret-delivery conventions. Installation-owned bootstrap resources and worker-owned customer resources SHALL have distinct ownership. Images SHALL be immutable, artifacts reproducible and initial application synchronization manual. No secret values SHALL enter Git, rendered public artifacts or build arguments. Public activation SHALL require verified domain/DNS authority and TLS coverage at each actual hostname depth; a TLS wildcard for the platform apex SHALL NOT be treated as coverage for customer console/API subdomains.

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
