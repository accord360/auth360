# core-passkey-authentication Specification

## Purpose

Provide reusable, deployment-scoped passkey verification, ceremony lifecycle and authentication evidence while leaving identity admission and product policy to each consuming backend.

## Requirements

### Requirement: Independent scoped passkey mechanisms

The shared core SHALL coordinate registration and authentication through injected verifier, clock, entropy, limiter and atomic persistence ports. Trusted deployment, product/plane, directory and ceremony purpose SHALL bind every operation. Sharing code or an RP ID SHALL NOT share credential ownership, accounts, sessions or authority.

#### Scenario: Two independent consumers
- **WHEN** two products use the same core with separate stores and policies
- **THEN** neither accepts the other's credentials or ceremony state, even for matching emails or RP IDs

#### Scenario: Foreign credential or purpose
- **WHEN** a ceremony or credential belongs to another directory, plane, subject or operation purpose
- **THEN** completion fails without authentication or credential mutation

### Requirement: Server-owned single-use ceremonies

Ceremonies SHALL use unpredictable challenges, retain verification state only in trusted server storage, expire within five minutes, bind to the initiating browser and intended subject/interaction where applicable, and allow at most one terminal completion across replicas. Completion SHALL reject time before creation, expiry at the boundary, replay, replaced state, browser mismatch and stale security/policy/configuration revisions. Required dependency failures SHALL fail closed. Attempts, input sizes and outstanding ceremonies SHALL be bounded before expensive verification.

#### Scenario: Replay or concurrent completion
- **WHEN** two requests submit a valid response for one ceremony
- **THEN** at most one credential mutation or session commits with its audit event

#### Scenario: Expired or changed context
- **WHEN** completion reaches expiry or the browser, subject, policy, configuration or security revision changed
- **THEN** no authenticated result or credential change is committed and restart is required

#### Scenario: Limiter or store unavailable
- **WHEN** required limiting, randomness or persistence cannot complete
- **THEN** the operation returns no successful options or authentication result and never substitutes client-supplied state

### Requirement: Cryptographically verified passkeys

Registration and authentication SHALL use maintained WebAuthn verification, validating ceremony type, challenge, exact allowed origin, RP ID hash, user presence and required user verification, algorithm support and cryptographic data. Registration SHALL bind an opaque non-PII user handle and unique credential to its scoped owner. Authentication SHALL bind the assertion to that stored credential and owner, reject unexpected user handles and cross-origin embedded ceremonies, and verify the signature with the registered key. Client flags alone SHALL NOT establish evidence. No authenticator private key or biometric data SHALL be requested or stored.

#### Scenario: Valid registration and assertion
- **WHEN** a supported authenticator completes registration and subsequently a valid user-verified assertion
- **THEN** only its scoped public credential is registered and verified evidence is returned for that owner

#### Scenario: Forged or misbound response
- **WHEN** signature, algorithm, type, challenge, origin, RP hash, presence, verification or user-handle validation fails
- **THEN** no credential or session is created

#### Scenario: Existing credential registration
- **WHEN** a credential ID already owned within the installation's RP namespace is registered again for the same or another account
- **THEN** registration cannot transfer or duplicate its ownership

### Requirement: Atomic credentials and evidence

The final transaction SHALL recheck current credential ownership, active state and revision, account/directory eligibility, applicable policy, ceremony lifetime and authorization before consuming the ceremony and committing evidence, credential changes or session issuance with same-plane audit. Failure SHALL roll back the security transition. Method evidence SHALL retain verified user-verification status, authentication time and credential reference; recovery or registration alone SHALL NOT be reported as a fresh passkey authentication.

#### Scenario: Revocation races authentication
- **WHEN** credential removal, account suspension or policy change wins before assertion commit
- **THEN** stale verification cannot create a usable session

#### Scenario: Audit failure
- **WHEN** audit or persistence fails at completion
- **THEN** no partial credential transition or successful session is returned

### Requirement: Synced authenticator state and privacy

Verified counter and backup-state changes SHALL be processed consistently for concurrent assertions. Zero counters SHALL NOT alone invalidate synced passkeys. A nonzero counter regression or immutable backup-eligibility inconsistency SHALL deny the attempt and record bounded security evidence rather than silently succeeding or locking out unrelated credentials. Assertion material, ceremony state, recovery values and session secrets SHALL be excluded from telemetry, debug output and errors.

#### Scenario: Synced passkey has zero counter
- **WHEN** a valid user-verified assertion has a supported zero counter
- **THEN** counter absence alone does not prevent authentication

#### Scenario: Counter regression or backup inconsistency
- **WHEN** verified authenticator state violates the supported counter or backup invariant
- **THEN** authentication fails safely without silently accepting the inconsistent state
