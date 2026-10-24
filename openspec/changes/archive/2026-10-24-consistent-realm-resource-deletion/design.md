## Context
See proposal.md. Groups, roles and resources already support guarded deletion. Realm users and clients currently lack an HTTP delete operation; lifecycle retention is internal.

## Goals / Non-Goals
Goals: reuse existing management authorization, shared Realm handlers and transactional audit; make all listed detail actions discoverable.
Non-goals: cascade removal of user-assigned authority, changing JWT expiry guarantees or deleting management identities.

## Decisions
- Add DELETE operations beside existing user/client handlers, mounted under both route prefixes. Use existing resource-management permissions and scoped lookup/non-disclosure rules, rather than introducing a separate authorization model.
- Use irreversible logical retirement for user/client records where protocol or historical foreign keys require lineage. Add deleted_at via a new forward-only migration, exclude retired records from directories/authentication and release identifier uniqueness only for active identities. Do not expose a restore operation. Retired user/client records remain inaccessible historical records; this change does not promise physical erasure. The existing cleanup worker only purges expired authentication artifacts. Hard deletion was rejected because it risks breaking historical references.
- Lock targets and serialize assignment/issuance with retirement. Validate blocking grants first; retire credentials, sessions, refresh families and pending interactions and append audit in one transaction. Ensure all authorization/token paths reject tombstones.
- Use one shared destructive-action component in a consistent detail-page danger section. A shadcn confirmation dialog names the resource, defaults focus to Cancel, reports pending/error states and redirects only after API success. Preserve SSR and use typed server functions; no credentials enter loader state.
- Keep existing group/role/resource deletion semantics. Return bounded dependency categories with safe counts; links are generated from the current scope.
- Regenerate both mode OpenAPI inventories and TypeScript clients; add no runtime dependency.

## Risks / Trade-offs
- Missed tombstone filter could permit access → audit every identity/protocol lookup and test authorization code, refresh, session and federation paths.
- Concurrent grant creation could survive preflight → transactional locks shared with assignment paths.
- JWTs already issued may remain accepted offline → confirmation/documentation state expiry limitation accurately.
- Unique email constraints can prevent recreation → forward migration updates relevant uniqueness with tests.

## Migration Plan
Deploy forward migration and API before web changes. Never edit an applied migration. Roll back web independently; retain tombstone-aware API once deletions occur, since an older binary without tombstone filters is unsafe. Validate managed and standalone fixtures and document this rollback constraint.


## Retirement and reference inventory
| Records | Retirement behavior |
| --- | --- |
| realm_users / oauth_clients | deleted_at plus disabled status; immutable once retired; excluded from directory, detail and overview reads |
| realm_user_identifiers | Disabled to release the existing active-value unique index; no new uniqueness model needed |
| realm_user_credentials / client_credentials / realm_external_identities | Revoked; retained for session and protocol lineage |
| realm_group_user_mappings / realm_user_role_mappings / client_user_mappings | Existing memberships and active grants block user retirement |
| client_user_mappings / client_group_mappings / client_scope_mappings | Active assignments and scopes block client retirement |
| realm_user_sessions / refresh_families | Revoked through lifecycle triggers and explicit client-associated session revocation |
| authorization_interactions / authorization_codes / consent_decisions | Interactions denied, codes consumed and consent revoked |
| realm_credential_recoveries | Consumed, preventing credential establishment after retirement |
| refresh_tokens / issued_tokens / plane_audit_events / identity_plane_provenance / realm_account_notifications | Retained; family/session checks and disabled parent prevent online use; offline JWTs retain expiry behavior |
| realm_authentication_transactions | Bound interactions are denied and disabled users cannot complete authentication |
| client_redirect_uris | Retained as intrinsic configuration, not a manual deletion prerequisite |

The existing Realm lock serializes protocol issuance and authority changes. Reference triggers acquire the same lock and reject inserts or reactivation against retired parents, including direct SQL. Existing session/login/protocol checks require active users and clients; immutable tombstones enforce disabled state. No cleanup worker extension is introduced.
