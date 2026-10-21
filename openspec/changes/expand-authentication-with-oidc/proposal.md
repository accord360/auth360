## Why

Both identity planes currently assume password credentials, including Realm OAuth session validation. Users need Google, Microsoft and custom OIDC sign-in without mandatory local passwords, while retaining secure password login and account recovery.

## What Changes

- Introduce method-independent authentication transactions and session evidence for management and Realm Users.
- Add Google, Microsoft and custom OIDC provider configuration independently in each plane, with password-optional accounts and verified account linking.
- Retain password login and recovery, add secure local-password enrollment and persistent non-blocking setup reminders when policy permits.
- Keep external sign-in identity links separate from third-party API connections and remove password-presence assumptions from valid federated sessions.
- Non-goals: Sharing identities across planes, automatically merging matching emails, implicitly granting API scopes after login, passkeys/MFA implementation, or password bypass of enforced enterprise SSO.

## Capabilities

### New Capabilities

- `federated-authentication`: Password-optional OIDC authentication in both identity planes.

### Modified Capabilities

None. Existing password and Realm-only entry points remain compatible; this capability adds explicitly configured alternatives.

## Impact

- API/contracts: Add plane-scoped login-provider metadata/configuration, authentication start/callback, linked-identity list/link/unlink, own account authentication-method summaries and native password-enrollment operations. Authentication transactions return a bounded continuation rather than exposing upstream tokens. Existing password endpoints remain compatible.
- Database: Add separate management and Realm external-identity links unique by provider configuration/issuer/subject; separate plane-bound authentication transactions and method evidence. Extend session authentication_method constraints and record amr, authenticated_at and assurance evidence without copying external tokens into sessions.
- Web: typed Start functions and shared resource/account-security pages; native sensitive forms, safe SSR and both deployment modes.
- Runtime/configuration: explicit provider/origin/policy settings, forward-only migrations and capability-gated rollout. Existing accounts retain their lifecycle and passwords.

## Delivery Order and Dependencies

Implement after [add-production-key-and-secret-custody](../archive/2026-10-21-add-production-key-and-secret-custody/proposal.md), [add-console-operations-and-notifications](../archive/2026-10-21-add-console-operations-and-notifications/proposal.md). These dependencies are cross-change delivery gates, not implementation approval. The dashboard remains the first delivered milestone.

This change also requires [Realm Role scope entitlements](../archive/2026-10-21-unify-realm-role-scope-entitlements/proposal.md).
User API entitlements use Resource Server-qualified scopes bundled into Realm
Roles; do not recreate a separate Application Permissions catalog or place Role
names in access tokens. External provider OAuth scopes remain a separate
provider-owned vocabulary and never imply local Realm entitlements.
