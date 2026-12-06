# Proposal
## Why
Signup verification and recovery must use the standalone Relay360 sending API without depending on either dashboard. The user approved implementation, local testing and deployment preparation, while reserving production deployment and live recipients.
## What Changes
- Route all active Auth360 mail: Customer Identity account/admin/organization/passkey mail, platform workspace invitations, and platform/managed Customer Identity deployments.
- Add explicit Relay360 delivery with tenant-scoped service key, sender and private endpoint.
- Preserve SMTP and existing encrypted outbox, attempts and lifecycle.
- Validate acceptance, reuse logical delivery idempotency on retries, and sanitize errors.
- Document local capture and production secret-file configuration.
## Capabilities
### New Capabilities
- `customer-relay-delivery`: Auth360 handoff to an independent transactional sending service.
### Modified Capabilities
None.
## Impact
Shared identity adapters, Customer Identity and platform outboxes, managed provisioning, local Compose and production Kubernetes configuration, tests and operational guides. No public API, database schema or UI changes. Relay360 deployment is owned by the Relay360 chat. No push, production deployment or real inbox send.
