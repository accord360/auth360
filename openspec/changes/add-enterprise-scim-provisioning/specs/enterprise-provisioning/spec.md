## Purpose

Enterprise SaaS customers need to provision users and Groups from their identity provider, while workforce deployments need to provision assignments to downstream applications. Both directions require clear source ownership, revocation and reconciliation rather than ad hoc account creation.

## ADDED Requirements

### Requirement: Provision scoped inbound identities and Groups
The inbound SCIM service SHALL authenticate a configured Organization source, expose only its supported SCIM profile and constrain every identity/group operation to that source's Realm and Organization.

#### Scenario: Provision User
- **WHEN** a valid source submits a new source-scoped externalId
- **THEN** Auth360 creates or resolves its mapped Realm identity and Organization membership once

#### Scenario: Foreign Organization request
- **WHEN** a source credential addresses another Organization
- **THEN** the service refuses without revealing foreign identities

### Requirement: Preserve independent access on deprovisioning
SCIM deactivation SHALL revoke source-owned membership and access without removing independently granted authority or silently merging accounts by email.

#### Scenario: User has two memberships
- **WHEN** one source deactivates a User who retains another active Organization membership
- **THEN** only source-owned access is removed

#### Scenario: Email conflict
- **WHEN** an unmapped source identity matches another account's email
- **THEN** the service returns a safe conflict rather than taking over the account

#### Scenario: Manual grant overlaps provisioning
- **WHEN** a source stops asserting access also supported by a manual grant or another source
- **THEN** only that source's authority record is removed and independently supported access survives

### Requirement: Provision outbound assignments durably
Outbound target changes SHALL originate from authorized desired assignments, retain durable job status and use external mappings and reconciliation to avoid duplicate accounts across retries.

#### Scenario: Remote timeout after creation
- **WHEN** a target may have accepted a create before the response was lost
- **THEN** the worker reconciles the external identity before retrying creation

#### Scenario: Target rejects update
- **WHEN** an external target rejects a provisioning operation
- **THEN** Auth360 shows failed/pending state and never reports the assignment as remotely completed

### Requirement: Review and reconcile drift safely
Administrators SHALL be able to inspect authorized drift, preview reconciliation and retry failed operations with revision checks and audit evidence.

#### Scenario: Preview changes
- **WHEN** an authorized administrator requests a dry run
- **THEN** the API returns proposed changes without mutating the target

#### Scenario: Configuration changed
- **WHEN** target mappings change after a preview
- **THEN** applying the stale preview is refused and requires a fresh resolution
