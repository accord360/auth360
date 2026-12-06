## Purpose
Deliver Customer Identity account email through an independently authenticated transactional service while retaining Auth360 challenge ownership.
## ADDED Requirements
### Requirement: Explicit independent transport
Auth360 SHALL retain SMTP and support explicitly selected Relay360 using a private endpoint, sender and tenant-scoped service key. It MUST require HTTPS outside explicit local mode, support exclusive secret-file credentials, and never silently fall back or log credentials, tokens or links.
#### Scenario: Valid configuration
- **WHEN** Relay360 mode and complete valid settings are supplied
- **THEN** account mail uses the normal transactional service API without dashboard or Auth360 callbacks
#### Scenario: Invalid configuration
- **WHEN** settings are partial, conflicting or unsafe
- **THEN** startup fails with sanitized setting names
### Requirement: Durable handoff with stable retries
Auth360 SHALL acknowledge only a valid queued acceptance, retaining existing outbox attempt semantics for failed requests. Retries MUST reuse the logical delivery key and identical content under unchanged configuration. Validation, authentication, conflict, timeout, transient and malformed responses MUST NOT count as handoff.
#### Scenario: Ambiguous acceptance
- **WHEN** acceptance occurs but the response is lost
- **THEN** a retry uses the original idempotency key and obtains the same queued message
#### Scenario: Unavailable or invalid API
- **WHEN** submission fails or returns invalid acceptance
- **THEN** Auth360 records a failed attempt and retains bounded retry or expiry behavior
### Requirement: Auth360 owns links
Auth360 SHALL render and validate account links with its trusted UI origin and stored recipient. Relay360 SHALL receive complete transactional content for delivery without acquiring challenge validation authority.
#### Scenario: Signup and recovery
- **WHEN** signup verification or recovery is requested with Relay360 selected
- **THEN** captured messages contain the corresponding Auth360-owned single-use link

### Requirement: Every active Auth360 mail path uses the selected integration
The new Relay360 configuration SHALL route Customer Identity account, administrator, organization and passkey messages, platform workspace invitations, platform login mail and newly provisioned managed customer mail through Relay360 without SMTP fallback. Legacy disabled/development-log applications SHALL remain outside the active integration and be documented explicitly.
#### Scenario: Platform or managed customer mail
- **WHEN** the Relay360 integration configuration is selected
- **THEN** each active outbox hands off through the transactional API with secret-file credentials and no SMTP settings
