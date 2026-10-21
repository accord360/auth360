## Purpose

Password and federated login alone do not provide configurable strong authentication for sensitive management or enterprise actions. Both identity planes need passkeys, explicit MFA assurance and recoverable enrollment without weakening their separation.

## ADDED Requirements

### Requirement: Support plane-bound passkeys
Users in both identity planes SHALL be able to enroll and authenticate with passkeys using validated origin, RP identity, challenge and user-verification policy.

#### Scenario: Valid passkey login
- **WHEN** a registered passkey satisfies the active plane's policy
- **THEN** Auth360 issues a session with accurate method and assurance evidence

#### Scenario: Wrong origin or plane
- **WHEN** an assertion belongs to another origin, plane or Realm
- **THEN** authentication fails without establishing a session

### Requirement: Require completed MFA assurance
When policy requires MFA or recent step-up, Auth360 SHALL withhold the protected action until the required proof completes and SHALL NOT infer MFA from an untrusted upstream claim.

#### Scenario: Password only
- **WHEN** a password-authenticated User requests an MFA-protected action
- **THEN** the action remains blocked behind an expiring step-up challenge

#### Scenario: Upstream assurance untrusted
- **WHEN** an OIDC provider supplies an unmapped assurance value
- **THEN** Auth360 does not count it as satisfying local MFA

### Requirement: Enroll and recover authenticators safely
Factor enrollment/removal and recovery-code replacement SHALL require current permitted proof, prevent loss of the last policy-compliant method and preserve recovery-code single use.

#### Scenario: Recovery code races
- **WHEN** two requests present the same valid recovery code
- **THEN** only one succeeds and an audit event records the recovery

#### Scenario: Pending TOTP
- **WHEN** a User has received a seed but has not confirmed a valid code
- **THEN** that authenticator does not satisfy MFA policy

### Requirement: Bound authentication challenges and secrets
Challenges SHALL be expiring, single-use and rate-limited; factor secrets and recovery verifiers SHALL be absent from logs, audit metadata and hydrated pages.

#### Scenario: Challenge replay
- **WHEN** a completed challenge is presented again
- **THEN** it is rejected without repeating the action

#### Scenario: Inspect account methods
- **WHEN** a User lists registered authenticators
- **THEN** only safe metadata is returned, with no stored TOTP seed or recovery code

### Requirement: Bind factor custody to the authenticated owner
TOTP seed use SHALL authorize the current authenticator owner and validate its plane, Realm where applicable, purpose and secret version before decryption. Administrative custody permission SHALL NOT confer factor ownership.

#### Scenario: Foreign seed reference
- **WHEN** enrollment or challenge completion references another User's authenticator or another plane's seed
- **THEN** the operation fails without decrypting or exposing that seed
