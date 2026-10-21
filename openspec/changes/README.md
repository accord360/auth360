# Auth360 platform expansion

These fourteen changes extend the dashboard-first roadmap agreed on 2026-10-20,
including the scope entitlement foundation proposed on 2026-10-21.
Nine changes remain active. Each contains its own proposal, design, spec deltas
and unchecked implementation tasks; five delivered changes are linked from the archive.
Planning completion does not mean a feature is implemented.

## Code-state review — 2026-10-21

All nine active planning packages were reconciled against commit `07eccbb`,
including the delivered custody, scope-entitlement and lifecycle code. Their
designs identify concrete reuse boundaries and missing implementation. No feature
task was checked off by this documentation review; historical archives and accepted
specs remain the record of delivered behavior.

**Recommended next: [Password and OIDC authentication](expand-authentication-with-oidc/proposal.md).**
Its foundation dependencies are delivered. It removes password-only session
assumptions and supplies the authentication evidence/account-security boundary
needed by MFA, Organizations and personal connections. Include session resolution,
refresh, introspection and UserInfo in the first implementation slices.

| Active change | Remaining delivery gates |
| --- | --- |
| Password and OIDC authentication | None among the foundation changes; implementation and verification remain |
| External provider catalog | None among the foundation changes; independent alternative after custody/dashboard |
| Passkeys and MFA | OIDC |
| Application Organizations | OIDC |
| Enterprise SSO and domain policy | Organizations and MFA |
| Enterprise SCIM provisioning | Enterprise SSO and its prerequisites |
| Shared and personal connections | Catalog, OIDC and Organizations |
| Agent credential broker | Connections and Organizations |
| Enterprise access reviews | SCIM and broker |

Delivered foundations do not imply configured production KMS keys, vendor
registrations or newly executed runtime verification. Current custody is encrypted
storage and metadata-only Realm administration; provider ownership bindings and
authorized internal consumption remain feature work. Notifications currently have
management recipients, and their outbox is not a generic provisioning job queue.

## Delivery order

The dashboard resource experience, console operations, scope entitlements and
identity lifecycle hardening, and production custody are delivered and archived.
The next planned change is password and OIDC authentication.
Complete foundation work before exposing expanded authentication or external
credentials in production. Independent branches below can be reviewed together;
apply changes one at a time, respecting their explicit prerequisites.

| Order | Change | Outcome |
| --- | --- | --- |
| 1 | [Dashboard resource experience](archive/2026-10-20-redesign-console-resource-experience/proposal.md) | Delivered (15/15): full-width shell, top-left breadcrumbs, tables, dedicated details and reusable create/edit forms |
| 2 | [Realm Role scope entitlements](archive/2026-10-21-unify-realm-role-scope-entitlements/proposal.md) | Delivered (22/22): Resource Server-qualified Role scopes, bounded delegation and reviewed fresh-consent cutover |
| 3 | [Console operations and notifications](archive/2026-10-21-add-console-operations-and-notifications/proposal.md) | Delivered (10/10): live summaries, audit history, session controls and persistent in-app notifications |
| 4 | [Identity data and lifecycle](archive/2026-10-21-harden-identity-data-and-lifecycle/proposal.md) | Delivered (10/10): composite integrity, explicit revocation behavior and bounded retention cleanup |
| 5 | [Production key and secret custody](archive/2026-10-21-add-production-key-and-secret-custody/proposal.md) | Delivered (10/10): AWS KMS signing, encrypted/versioned credentials, safe console lifecycle controls |
| 6 | [Password and OIDC authentication](expand-authentication-with-oidc/proposal.md) | Google/Microsoft/custom OIDC in both planes, optional passwords, linking and persistent setup reminders |
| 7 | [Passkeys and MFA](add-passkeys-and-mfa/proposal.md) | WebAuthn, TOTP, recovery and assurance-aware step-up |
| 8 | [Application Organizations](add-application-organizations/proposal.md) | Realm-local business membership, invitations and application context |
| 9 | [Enterprise SSO and domain policy](add-enterprise-sso-and-domain-policy/proposal.md) | Organization federation, SAML service-provider login, verified routing domains and enforced SSO |
| 10 | [Enterprise SCIM provisioning](add-enterprise-scim-provisioning/proposal.md) | Inbound Users/Groups and outbound assignment lifecycle with reconciliation |
| 11 | [External provider catalog](add-external-provider-catalog/proposal.md) | Salesforce/Google/Microsoft/custom providers and managed/customer-owned registrations |
| 12 | [Shared and personal connections](add-shared-and-personal-connections/proposal.md) | Per-account OAuth and static API-key/bearer/Basic connections |
| 13 | [Agent credential broker](add-agent-credential-broker/proposal.md) | Authenticated workload grants, trusted external users, credentials or consent URLs and offline delegation |
| 14 | [Enterprise access reviews](add-enterprise-access-reviews/proposal.md) | Review campaigns, decisions, safe enforcement and evidence |

The delivered Realm Role scope entitlement change is a foundation for expanded
authentication and the later Organization, provisioning, broker and review models.
Preserve its qualified scopes and bounded delegation when implementing those changes.

## Boundaries and dependencies

- Managed and standalone deployment modes share the same Realm services.
- Global management identities remain independent of Realm application identities.
- Application Organizations are different from management Tenants.
- Realm Roles bundle Resource Server scopes as User entitlements; Client grants and consent constrain delegated access. The implemented cutover removes the separate Application Permissions catalog.
- Sign-in provider links are different from external API connections.
- Shared/personal connection ownership is independent of the authentication method.
- Provider API tokens are issued by the provider; Auth360 protects, refreshes and
  brokers them. No provider refresh token is returned to a workload or browser.
- Missing personal authorization never falls back to shared credentials.
- An offline delegation can outlive a browser session, but not its own expiry,
  revocation, applicable policy or upstream authorization.
- The first production custody adapter is implemented with AWS KMS behind replaceable
  interfaces; runtime configuration requires pre-provisioned keys and these artifacts
  provision no cloud resources.
- Managed provider registration availability depends on actual vendor setup and
  approvals. Customer-owned configurations remain a supported alternative.
- Notifications are in-app initially. Email/push delivery, general downstream
  SAML IdP issuance and a Workato-style business-action catalog are not implied.

The catalog can follow production custody independently of enterprise federation.
Connections require Organizations as well as the catalog and OIDC foundation.
The broker adds externally verified subject ownership to existing connections;
the earlier connection schema must not reference later broker tables.
Access reviews require both provisioning and broker grant models.

## Workflow

Use `openspec status --change <name>` to inspect artifacts, `openspec validate
<name> --strict` to validate a planning package, and the apply skill for its
implementation. Tick a task only after its stated verification succeeds. Keep
accepted specs unchanged until the sync/archive workflow incorporates an
implemented change; preserve cross-change dependencies in each proposal.
