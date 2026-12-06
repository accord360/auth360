# Auth360 documentation

Start with the [repository README](../README.md) for local setup and the
[application](../apps/README.md) and [package](../packages/README.md) indexes for
component-specific commands.

| Guide | Use it for |
| --- | --- |
| [Kubernetes deployment](../infra/kubernetes/README.md) | Manual shared-cluster release, custody/secret/capacity gates and retained rollback |
| [Public k0s delivery](../infra/kubernetes/README.md) | Kubernetes worker, OVH profiles, manual Argo deployment and rollout gates |
| [Platform infrastructure](../infra/platform/README.md) | Root Compose, platform authentication dependency, managed servers and reset |
| [Platform API](platform-api.md) | Independent BFF-only API inventory |
| [Customer identity UI](../apps/customer-identity-ui/README.md) | Independent admin/customer screens, configuration, Docker and browser verification |
| [Customer identity API](customer-identity-api.md) | Implemented endpoint, DTO and permission inventory for the independent customer API |
| [Customer passkeys](customer-passkeys.md) | Signup, enrollment, sign-in, recovery, method policy, custody and deployment constraints |
| [Provider authorization broker](customer-provider-authorization.md) | Exact upstream scopes, confidential-backend token delivery, custody and breaking migration |
| [Architecture](architecture.md) | API/web boundaries, identity planes, modes and contract ownership |
| [API entity relationships](entity-relationships.md) | Object ownership, identity planes, authorization mappings and OAuth ER diagrams |
| [Development](development.md) | Environment configuration, local workflow, tests and fixtures |
| [Management authorization](management-authorization.md) | Permissions, roles, resource sets and resolution |
| [Console operations](console-operations.md) | Live summaries, activity, sessions and persistent notifications |
| [Admin console](admin-console.md) | Console navigation and administration behavior |
| [Customer onboarding](customer-onboarding.md) | Signup, verification, Tenant creation and invitations |
| [Federated authentication](federated-authentication.md) | Google/Microsoft/custom OIDC, linking, password policy and native account pages |
| [Protocol standards](standards.md) | Implemented OAuth/OIDC behavior and verification coverage |
| [Source checkpoint — 15 November 2026](security/commit-readiness-2026-11-15.md) | Local commit evidence and remaining publication/deployment gates |
| [Security review — 14 November 2026](security/review-2026-11-14.md) | Fixed findings, actual validation and public-launch blockers |
| [Threat model](threat-model.md) | Trust boundaries and security properties |
| [Customer observability](../infra/customer/observability/README.md) | Optional logs, traces, metrics, Grafana and end-to-end checks |
| [Relay360 email](relay360-mail.md) | Complete active mail inventory, API transport, local capture and production configuration |
| [Deployment](deployment.md) | Containers, managed/standalone setup, readiness and runtime limits |
| [CI/CD](ci-cd.md) | Verification gates, image publication and deployment proposals |
| [Identity lifecycle](runbooks/identity-lifecycle.md) | Context preflight, cleanup, retention and revocation boundaries |
| [Development key rotation](runbooks/development-key-rotation.md) | Local signing-key rotation |
| [Template guide](template-guide.md) | Adapting the repository and adding features |

## Proposed designs

- [Identity core](design/identity-core.md): Rust crate boundaries, shared authentication components, scoped password/session flows, transaction contracts, and a manual implementation sequence.
- [Identity products and the Auth360 control plane](design/identity-products-and-control-plane.md): shared authentication core, customer/workforce backends, solo and organization ownership, self-hosting, provisioning, and Auth360's own authentication. Proposed direction; not implemented or accepted specification behavior.

## Migration and release records

- [Resource scope entitlement cutover](migrations/scope-entitlements.md): reviewed legacy mappings, qualified scopes, model-version enforcement and fresh consent.

- [Identity-plane migration](identity-plane-migration.md): database cutover and recovery history.
- [UI migration runbook](migrations/ui-migration.md): repository/Compose cutover and retained-image rollback.
- [UI verification evidence](migrations/verification.md): checks actually run during migration.
- [Production rollout checklist](migrations/production-rollout.md): separate operational rollout, not evidence of a deployed release.

Accepted behavior lives in [OpenSpec specifications](../openspec/specs).
[Changes](../openspec/changes) hold proposals, designs, tasks and verification
notes. Historical migration records describe their original implementation;
current ownership and commands are documented in the guides above.

- [Production custody](production-custody.md): AWS KMS setup, permissions, encrypted credentials and rotation.
