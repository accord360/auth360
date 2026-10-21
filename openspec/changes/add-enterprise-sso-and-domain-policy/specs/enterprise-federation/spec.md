## Purpose

Enterprise customers need their own identity providers, verified routing domains and enforced SSO rather than a single deployment-wide social-login choice. Federation must preserve Realm and management-plane boundaries and prevent domain ownership from becoming automatic authority.

## ADDED Requirements

### Requirement: Route enterprise login through verified configuration
Auth360 SHALL support Organization-specific OIDC and SAML login routing using verified configuration and SHALL require membership or explicitly configured admission rules independently of domain ownership.

#### Scenario: Verified enterprise login
- **WHEN** an eligible Organization member completes login with its configured provider
- **THEN** Auth360 establishes the correct Realm-local identity and Organization context

#### Scenario: Domain matches only
- **WHEN** a caller owns an email at a verified routing domain but has no admission eligibility
- **THEN** no Organization membership or management authority is granted

### Requirement: Validate and bind SAML responses
SAML authentication SHALL validate configured signatures, issuer, recipient, audience, destination, request correlation, validity times and replay state before establishing a local session.

#### Scenario: Valid bound response
- **WHEN** a signed response satisfies the pending SP-initiated request
- **THEN** the transaction completes once as the intended local authentication flow

#### Scenario: Replay or wrapping attempt
- **WHEN** a response reuses an assertion or changes signed/consumed assertion context
- **THEN** authentication fails and no session is established

### Requirement: Enforce enterprise authentication policy
Effective SSO-only and assurance policy SHALL apply across login, password enrollment and recovery, with separately configured management policies and an audited administrator-recovery path.

#### Scenario: Password bypass attempted
- **WHEN** a User in an SSO-only context tries local password or recovery login
- **THEN** Auth360 does not grant access to the protected context

#### Scenario: Unsafe enforcement change
- **WHEN** a policy change would remove every permitted management recovery path
- **THEN** the change is refused before activation

#### Scenario: Existing session after enforcement change
- **WHEN** an existing session lacks the method or assurance now required by its enterprise context
- **THEN** refresh and online access to that context are refused or require compliant reauthentication rather than bypassing enforcement through the old session

### Requirement: Rotate enterprise federation configuration safely
Provider certificates and configuration SHALL be revisioned, testable before enforcement and rotated with explicit overlap and audit evidence.

#### Scenario: Certificate rollover
- **WHEN** an enterprise stages a replacement certificate during the allowed overlap
- **THEN** both permitted certificate versions validate until the old one is retired

#### Scenario: Stale policy update
- **WHEN** an administrator submits an older configuration revision
- **THEN** the API returns a conflict without replacing current policy
