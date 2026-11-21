## Why

Customer Identity users need to create an account, sign in and retain access using passkeys without first creating a password. Implementing the verification mechanism in the shared authentication core lets future products adopt it while retaining independent accounts, credentials and policies.

## What Changes

- Deliver password-free new-user signup (including identifier verification and recovery setup), existing-user enrollment after fresh verification, hosted sign-in, and owner-only passkey listing, naming, backup enrollment and removal.
- Add shared WebAuthn registration/authentication verification, durable single-use ceremony orchestration, scoped credential invariants and method-aware authentication evidence. Customer Identity supplies storage, product policy, permissions, configuration and UI.
- Provide lost-all-passkeys recovery using a previously saved single-use offline recovery code **and** a separately verified existing email, granting only authority to enroll a replacement passkey. Email alone, a password reset, or an administrator cannot bypass a passkey requirement.
- Add directory passkey availability and application passkey requirements, preserving stricter federation/admission policy. The feature is available to every Customer Identity deployment, without a subscription gate; policy still determines eligible journeys.
- Add an isolated browser WebAuthn controller to otherwise native SSR hosted pages. Fingerprint, face and PIN unlock the authenticator locally; Auth360 never receives biometric data.
- Document setup, RP/origin permanence, integration examples, backup/recovery and troubleshooting alongside delivery. Reconcile the obsolete active-change index with the actual CLI state.

Non-goals: workforce integration, legacy Realm/admin passkeys, product administrator passkeys, platform-specific credential adoption, TOTP, SMS, a general MFA system, native mobile apps, attestation/device certification policy, cross-origin embedded ceremonies, a new documentation app, and live deployment or configuration changes.

## Capabilities

### New Capabilities

- `core-passkey-authentication`: Shared registration/assertion verification, bound challenge lifecycle, credential/evidence and transaction contracts independent of products.
- `customer-passkey-access`: Customer passkey signup, enrollment, sign-in, policies, deployment configuration, management and recovery.

### Modified Capabilities

- `customer-identity-lifecycle`: Recovery distinguishes password replacement from restricted passkey replacement and cannot bypass enforced authentication policy.
- `customer-ui-self-service`: Signup/account-security surfaces include passkeys, backups and explicit recovery readiness.
- `customer-ui-hosted-authentication`: Narrow WebAuthn browser-interaction exception to native sensitive pages, preserving secret-safe server ownership and OAuth continuation.

## Impact

Implementation touches the three `packages/identity-core` crates, Customer Identity domain/application/adapters and forward migrations, `apps/customer-identity-api`, `apps/customer-identity-ui`, and the independently generated `packages/customer-identity-api-client` contracts/catalog. Use maintained `webauthn-rs` behind a core adapter, with compatibility/security review and a locked dependency during implementation.

Public API changes are additive ceremony/options/completion and credential/recovery operations plus policy/evidence fields. Persisted method constraints and online protocol checks require coordinated API/UI rollout; old binaries that cannot understand passkey sessions are unsafe rollback targets after adoption. Existing password/federation users and runtime data are preserved. Public-origin and RP ID settings must be validated and pinned before activation; credentials cannot be migrated by changing the RP ID. Dedicated platform-auth Customer Identity instances can opt into the same product feature through their own policies, without platform authority or shared credentials being introduced.

Planning artifacts describe required behavior; tasks and verification distinguish delivered behavior from pending work and actual evidence.

## November 14 follow-up

Add a dedicated selected-directory **Authentication methods** page and direct sidebar entry, consolidating authentication controls there rather than leaving them in Directory settings. Keep Allow passkeys separate from Require passkeys, reuse current scoped preview/apply, revision and lockout checks, and project effective methods onto hosted signup/login. External Identity providers retain their own configuration page, linked contextually; no unsupported-method placeholders. The linked [authentication methods change](../2026-11-14-add-directory-authentication-methods/proposal.md) owns detailed implementation, including independent password allowance through the existing policy backend.

Preserve mounted restricted passkey cookies through the main gateway with request/response, invalid-path and Domain regression coverage. [Verification](verification.md) records the deployed correction and subsequent user-reported real-passkey creation/sign-in. These explicit main-stack authorizations supersede the original live-rollout exclusion above only for the requested customer deployment. Further work preserves current customer data, real passkeys and changed administrator password without resets or extra stacks/ports. Internal platform/customer creation integration, platform-auth adoption, shared credentials and account carryover remain deferred and outside implementation scope.
