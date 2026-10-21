## Why

Password and federated login alone do not provide configurable strong authentication for sensitive management or enterprise actions. Both identity planes need passkeys, explicit MFA assurance and recoverable enrollment without weakening their separation.

## What Changes

- Add WebAuthn passkey registration/authentication and TOTP enrollment/challenges for both planes.
- Add single-use recovery codes and method enrollment/removal with recent-authentication checks.
- Enforce policy-driven MFA and step-up, carrying authenticated method/assurance evidence into sessions.
- Provide account-security pages, enrollment reminders and administrative recovery evidence.
- Non-goals: SMS/voice authentication, treating all upstream OIDC logins as MFA, homegrown WebAuthn cryptography, and recovery that bypasses enforced enterprise policy.

## Capabilities

### New Capabilities

- `strong-authentication`: Passkeys, MFA, step-up and recovery in both planes.

### Modified Capabilities

None. Existing password and Realm-only entry points remain compatible; this capability adds explicitly configured alternatives.

## Impact

- API/contracts: Add own-account passkey/TOTP enrollment begin/complete, challenge begin/complete, recovery-code regenerate/use and authenticator metadata/revoke operations separately by plane. Sensitive operations can return authentication_required/step_up_required continuations without releasing credentials.
- Database: Add plane-specific authenticators with common lifecycle metadata and typed WebAuthn public credentials, encrypted TOTP seed references and hashed recovery codes; add single-use expiring challenge transactions and session assurance records.
- Web: typed Start functions and shared resource/account-security pages; native sensitive forms, safe SSR and both deployment modes.
- Runtime/configuration: explicit provider/origin/policy settings, forward-only migrations and capability-gated rollout. Existing accounts retain their lifecycle and passwords.

## Delivery Order and Dependencies

Implement after [expand-authentication-with-oidc](../expand-authentication-with-oidc/proposal.md), [add-production-key-and-secret-custody](../archive/2026-10-21-add-production-key-and-secret-custody/proposal.md). These dependencies are cross-change delivery gates, not implementation approval. The dashboard remains the first delivered milestone.

## Code-state reconciliation — 2026-10-21

Blocked on the active OIDC change for method-independent sessions and account-security flows. Production custody is delivered; passkey authenticators, MFA challenges, assurance policy and recovery codes are not implemented.

Reviewed against commit `07eccbb`. See the implementation baseline in
[design.md](design.md) for concrete reuse boundaries. This is a planning review,
not runtime verification or completion of the unchecked implementation tasks.
