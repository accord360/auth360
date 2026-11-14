# customer-identity-lifecycle Specification

## Purpose

Provide customer registration, independent credentials, session lifecycle and verified account recovery within each Identity Directory.

## Requirements

### Requirement: Registration and invitations

Registration SHALL honor directory open, invite-only or closed policy and create no active identity before required verification. Invitations and activation SHALL be purpose-bound, directory-bound, expiring and single-use.

#### Scenario: Open registration
- **WHEN** a new eligible customer submits valid signup and completes required verification
- **THEN** an independent active directory identity is established

#### Scenario: Closed or duplicate signup
- **WHEN** signup is forbidden or an identifier already exists
- **THEN** the public response does not disclose account existence or overwrite the account

#### Scenario: Invitation replay
- **WHEN** an expired, consumed, foreign-directory or wrong-recipient invitation is used
- **THEN** no identity or membership is activated

### Requirement: Password authentication and session issuance

Password authentication SHALL preserve exact password bytes, use bounded supported cryptography and shared rate limits before expensive work, perform real dummy verification for unknown users, and atomically recheck current state before session/audit commitment. Persisted session material SHALL be derived verifiers only.

#### Scenario: Successful login
- **WHEN** an active verified user satisfies directory policy and presents the correct credential
- **THEN** a scoped session is returned only after session and audit commit

#### Scenario: Unknown or incorrect password
- **WHEN** the identifier is unknown or its password is incorrect
- **THEN** a bounded non-disclosing failure produces no session

#### Scenario: Concurrent security change
- **WHEN** suspension, credential change, policy revision or audit failure races issuance
- **THEN** stale or unaudited issuance does not commit

#### Scenario: Replica-wide limiting
- **WHEN** attempt limits are exhausted across multiple instances
- **THEN** further attempts are denied before expensive verification

### Requirement: Session and account lifecycle

Online session validation SHALL check current directory/user status, security revision and permitted method evidence. Customers SHALL manage their own profile, credentials and sessions; administrator lifecycle operations SHALL require scoped permission.

#### Scenario: Own session revocation
- **WHEN** a user revokes an owned session
- **THEN** subsequent online use fails and foreign sessions remain untouched

#### Scenario: Disabled customer
- **WHEN** a committed administrator action disables the customer
- **THEN** new login and online session/token operations deny access

#### Scenario: Password change
- **WHEN** a properly reauthenticated customer changes their password
- **THEN** credential/security revisions advance with required session invalidation and atomic audit

### Requirement: Verification and recovery

Verification/recovery SHALL consume scoped single-use challenges atomically with account changes, invalidate affected authorization and queue delivery safely. Start responses SHALL not reveal account existence; failed delivery SHALL permit safe retry without duplicate identities. Password recovery SHALL replace only a permitted password credential and SHALL NOT satisfy or bypass a passkey requirement. Passkey recovery SHALL require a saved single-use offline recovery code and verification of the account's existing verified email, grant only expiring replacement-enrollment authority, and require a fresh passkey sign-in after replacement before normal access.

#### Scenario: Recovery completion
- **WHEN** the legitimate recipient submits a valid password-recovery challenge and supported new password under applicable policy
- **THEN** the password changes once, affected sessions/families become invalid and audit commits, without satisfying any passkey requirement

#### Scenario: Challenge race
- **WHEN** two requests concurrently consume the same challenge
- **THEN** at most one succeeds and replay grants no authority

#### Scenario: Delivery outage
- **WHEN** the configured delivery provider fails after signup intent commits
- **THEN** durable retry/resend remains possible without logging tokens or duplicating accounts

#### Scenario: Passkey replacement recovery
- **WHEN** both current offline-code and existing-email proofs authorize a replacement passkey and new recovery kit
- **THEN** prior passkeys/codes and affected sessions/families are invalidated atomically with audit, and no normal session is granted until a fresh replacement-passkey sign-in
