## Why

Auth360's public landing page can open the pre-provisioned operator console, but a new customer cannot create a verified management account or receive access to another customer's Realm or application. Public signup must establish a private ownership boundary so customer operators can manage only what they own or what another owner deliberately shares, without granting platform-wide authority.

## What Changes

- Add public `Log in` and `Sign up` entry actions for customer operators, with verified-email/password signup and a guided first-Realm onboarding journey.
- Add customer workspaces as the ownership boundary for customer-created Realms and their Clients, Resource Servers, Scopes, Users, keys, and audit evidence.
- Give a verified signup owner current management permissions inside that workspace while reserving `platform_manage` and cross-workspace access for existing Platform Administrators.
- Preserve the existing permission codes and add exact permission grants for sharing a Realm or Client with another operator email.
- Activate shares immediately for existing verified accounts; retain an expiring pending invitation for an unknown email and activate it only after that exact email completes verification.
- Add server-authoritative ownership/grant filtering, non-disclosing denials, transaction-time authorization, immediate revocation, and attributed audit evidence across management reads and mutations.
- Add a communication boundary for verification and invitation notices. The first implementation logs links only in development/test; production signup fails closed until a non-log delivery adapter is configured.
- Preserve the distinct Realm User and application OAuth/OIDC identity plane. This change grants console management access only and does not make an Operator an application end user.

## Capabilities

### New Capabilities

- `customer-account-onboarding`: Public operator signup, verified email activation, customer-workspace creation, landing entry actions, and guided first-Realm onboarding.
- `management-access-sharing`: Owner-controlled Realm and Client permission grants, pending email invitations, inherited visibility, and immediate revocation.

### Modified Capabilities

- `operator-identity`: Add verified operator email identity and safe self-service provisioning while preserving bootstrap operators and operator/session separation.
- `management-authorization`: Add customer-workspace, Realm, and Client authorization targets plus owner and direct-grant resolution without broad platform authority.
- `realm-management`: Bind customer-created Realms to one workspace and permit verified workspace owners to create and manage only their own or shared Realms.
- `oauth-client-management`: Restrict Client visibility and mutations to workspace ownership or an exact effective Realm/Client permission grant.
- `resource-scope-management`: Restrict Resource Server and Scope visibility and mutations to workspace ownership or an effective Realm grant.
- `security-audit`: Attribute signup, verification, ownership, invitation, grant, and revocation events without recording passwords, verification secrets, or invitation secrets.

## Impact

- **API/database:** forward-only ownership, verified-email, pending-signup, workspace-membership, direct-grant, and pending-invitation persistence; public onboarding routes; scoped management authorization; migration/backfill for existing data.
- **Shared contracts:** signup/verification requests, customer workspace summaries, richer authorization targets, safe grant/invitation metadata, and ownership fields; all secret inputs remain redacting.
- **UI/BFF:** landing CTAs, public signup and verification states, first-Realm onboarding, owned/shared collection states, and Realm/Client sharing controls.
- **Configuration/deployment:** signup and communication readiness, public verification URL, verification/invitation lifetimes, and development-only link logging. Production refuses the development log adapter.
- **Compatibility:** existing login names, bootstrap initialization, Platform Administrator authority, canonical Realm routes, and current permission codes remain supported. Existing rows are assigned to a legacy platform workspace without fabricating a creator.
- **Risk:** primary risks are cross-workspace disclosure, invitation misbinding, account enumeration, verification-token leakage, stale grants, confused-deputy authorization, and accidental platform-authority escalation.
