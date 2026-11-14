## MODIFIED Requirements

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
