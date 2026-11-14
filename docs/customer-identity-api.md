# Customer identity API operation inventory

The Customer Identity operation inventory below accompanies the generated API,
which also includes two operational health endpoints. Generated `/openapi.json` and the customer-only
TypeScript client cover this inventory. Capability configuration still applies:
SMTP enables onboarding/recovery; signing custody enables protocol/federation;
interactive flows require a separately hosted compatible UI.

DTO names below specify transport ownership and intent; fields and schema definitions
live beside each owning handler. Requests reject unknown
security fields. `ExpectedRevision` carries the current entity revision. Updates
include it. `PageQuery` uses an opaque cursor, default limit 50 and maximum 100.
`Page<T>` contains items and an optional next cursor. `Completed` is a no-store
success result; `Accepted` is the same non-disclosing response regardless of account
existence. Secret issuance DTOs are returned once and never exposed by read APIs.

All directory operations resolve the path directory and constrain queries and foreign
keys to it. Administrator permissions never enter customer claims. Deployment owners
may administer all directories; scoped delegates may grant only permissions they
currently possess. Customer self-service always rechecks account/directory status.
Foreign references return 404, absent authentication 401, insufficient own-context
authority 403, stale revisions 409, malformed input 400, bounded bodies 413, attempt
limits 429 and unavailable dependencies 503. Protocol operations use their specified
OAuth/OIDC errors. Every security mutation includes atomic audit.

## Required operations

| Method | Path | Request DTO | Response DTO | Authority / policy |
| --- | --- | --- | --- | --- |
| POST | /v1/admin/auth/login | PasswordLogin | SessionIssued | Public, rate limited |
| POST | /v1/admin/auth/recovery | RecoveryStart | Accepted | Public, non-disclosing |
| POST | /v1/admin/auth/recovery/complete | RecoveryComplete | Completed | Purpose-bound challenge |
| GET | /v1/admin/me | — | Profile | administrator session |
| PATCH | /v1/admin/me | UpdateProfile | Profile | administrator session |
| POST | /v1/admin/me/password | ChangePassword | Completed | administrator reauthentication |
| GET | /v1/admin/me/sessions | PageQuery | Page<Session> | administrator session |
| GET | /v1/admin/me/session | — | CurrentSession | administrator session |
| DELETE | /v1/admin/me/sessions/{session_id} | ExpectedRevision | Completed | administrator owns session |
| POST | /v1/admin/me/logout | — | Completed | administrator session |
| POST | /v1/identity-directories/{identity_directory_id}/auth/login | PasswordLogin | SessionIssued | Public, rate limited |
| POST | /v1/identity-directories/{identity_directory_id}/auth/recovery | RecoveryStart | Accepted | Public, non-disclosing |
| POST | /v1/identity-directories/{identity_directory_id}/auth/recovery/complete | RecoveryComplete | Completed | Purpose-bound challenge |
| GET | /v1/identity-directories/{identity_directory_id}/me | — | Profile | customer session |
| GET | /v1/identity-directories/{identity_directory_id}/me/access-history | HistoryQuery | DelegationHistory | Own directory customer; server-side application/service/outcome filters |
| GET | /v1/admin/identity-directories/{identity_directory_id}/access-history | HistoryQuery | DelegationHistory | Current directory audit.read; administrator and customer actors remain distinct |
| PATCH | /v1/identity-directories/{identity_directory_id}/me | UpdateProfile | Profile | customer session |
| POST | /v1/identity-directories/{identity_directory_id}/me/password | ChangePassword | Completed | customer reauthentication |
| GET | /v1/identity-directories/{identity_directory_id}/me/sessions | PageQuery | Page<Session> | customer session |
| GET | /v1/identity-directories/{identity_directory_id}/me/session | — | CurrentSession | customer session |
| DELETE | /v1/identity-directories/{identity_directory_id}/me/sessions/{session_id} | ExpectedRevision | Completed | customer owns session |
| POST | /v1/identity-directories/{identity_directory_id}/me/logout | — | Completed | customer session |
| GET | /v1/admin/administrators | PageQuery | Page<Administrator> | deployment owner |
| POST | /v1/admin/administrators/invitations | InviteAdministrator | Invitation | deployment owner |
| POST | /v1/admin/auth/invitations/accept | AcceptAdministratorInvitation | Completed | purpose-bound admin challenge |
| GET | /v1/admin/administrators/{administrator_id} | — | Administrator | deployment owner |
| POST | /v1/admin/administrators/{administrator_id}/suspend | ExpectedRevision | Administrator | deployment owner; preserve last owner |
| POST | /v1/admin/administrators/{administrator_id}/reactivate | ExpectedRevision | Administrator | deployment owner |
| GET | /v1/admin/administrators/{administrator_id}/grants | PageQuery | Page<AdministratorGrant> | deployment owner or scoped delegator |
| PUT | /v1/admin/administrators/{administrator_id}/grants/{grant_id} | SetAdministratorGrant | AdministratorGrant | permission subset; preserve last owner |
| DELETE | /v1/admin/administrators/{administrator_id}/grants/{grant_id} | ExpectedRevision | Completed | permission subset; preserve last owner |
| POST | /v1/admin/identity-directories | CreateIdentityDirectory | IdentityDirectory | deployment owner |
| GET | /v1/admin/identity-directories | PageQuery | Page<IdentityDirectory> | administrator; only authorized directories |
| GET | /v1/admin/identity-directories/{identity_directory_id} | — | IdentityDirectory | directory.read |
| PATCH | /v1/admin/identity-directories/{identity_directory_id} | UpdateIdentityDirectory | IdentityDirectory | directory.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/settings | — | DirectorySettings | directory.read |
| PUT | /v1/admin/identity-directories/{identity_directory_id}/settings | UpdateDirectorySettings | DirectorySettings | directory.write |
| POST | /v1/admin/identity-directories/{identity_directory_id}/disable | ExpectedRevision | IdentityDirectory | directory.write |
| POST | /v1/admin/identity-directories/{identity_directory_id}/enable | ExpectedRevision | IdentityDirectory | directory.write |
| POST | /v1/admin/identity-directories/{identity_directory_id}/retire | ExpectedRevision | IdentityDirectory | directory.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/users | PageQuery | Page<Customer> | users.read |
| POST | /v1/admin/identity-directories/{identity_directory_id}/users | CreateCustomer | Customer | users.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/users/{id} | — | Customer | users.read |
| PATCH | /v1/admin/identity-directories/{identity_directory_id}/users/{id} | UpdateCustomer | Customer | users.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/groups | PageQuery | Page<Group> | groups.read |
| POST | /v1/admin/identity-directories/{identity_directory_id}/groups | CreateGroup | Group | groups.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/groups/{id} | — | Group | groups.read |
| PATCH | /v1/admin/identity-directories/{identity_directory_id}/groups/{id} | UpdateGroup | Group | groups.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/roles | PageQuery | Page<Role> | roles.read |
| POST | /v1/admin/identity-directories/{identity_directory_id}/roles | CreateRole | Role | roles.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/roles/{id} | — | Role | roles.read |
| PATCH | /v1/admin/identity-directories/{identity_directory_id}/roles/{id} | UpdateRole | Role | roles.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/clients | PageQuery | Page<Client> | clients.read |
| POST | /v1/admin/identity-directories/{identity_directory_id}/clients | CreateClient | Client | clients.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/clients/{id} | — | Client | clients.read |
| PATCH | /v1/admin/identity-directories/{identity_directory_id}/clients/{id} | UpdateClient | Client | clients.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/resource-servers | PageQuery | Page<ResourceServer> | resources.read |
| POST | /v1/admin/identity-directories/{identity_directory_id}/resource-servers | CreateResourceServer | ResourceServer | resources.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/resource-servers/{id} | — | ResourceServer | resources.read |
| PATCH | /v1/admin/identity-directories/{identity_directory_id}/resource-servers/{id} | UpdateResourceServer | ResourceServer | resources.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/organizations | PageQuery | Page<Organization> | organizations.read |
| POST | /v1/admin/identity-directories/{identity_directory_id}/organizations | CreateOrganization | Organization | organizations.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id} | — | Organization | organizations.read |
| PATCH | /v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id} | UpdateOrganization | Organization | organizations.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/identity-providers | PageQuery | Page<IdentityProvider> | providers.read |
| POST | /v1/admin/identity-directories/{identity_directory_id}/identity-providers | CreateIdentityProvider | IdentityProvider | providers.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/identity-providers/{provider_id} | — | IdentityProvider | providers.read |
| PATCH | /v1/admin/identity-directories/{identity_directory_id}/identity-providers/{provider_id} | UpdateIdentityProvider | IdentityProvider | providers.write |
| DELETE | /v1/admin/identity-directories/{identity_directory_id}/groups/{id} | ExpectedRevision | Completed | groups.write; live-reference checks |
| DELETE | /v1/admin/identity-directories/{identity_directory_id}/roles/{id} | ExpectedRevision | Completed | roles.write; live-reference checks |
| DELETE | /v1/admin/identity-directories/{identity_directory_id}/clients/{id} | ExpectedRevision | Completed | clients.write; live-reference checks |
| DELETE | /v1/admin/identity-directories/{identity_directory_id}/resource-servers/{id} | ExpectedRevision | Completed | resources.write; live-reference checks |
| DELETE | /v1/admin/identity-directories/{identity_directory_id}/identity-providers/{provider_id} | ExpectedRevision | Completed | providers.write; live-reference checks |
| POST | /v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/suspend | ExpectedRevision | Customer | users.write |
| POST | /v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/reactivate | ExpectedRevision | Customer | users.write |
| POST | /v1/admin/identity-directories/{identity_directory_id}/users/invitations | InviteCustomer | Invitation | users.write |
| POST | /v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/activation/resend | ExpectedRevision | Accepted | users.write |
| POST | /v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/sessions/revoke | RevokeSessions | Completed | users.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/members | PageQuery | Page<GroupMembership> | groups.read |
| POST | /v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/members | CreateGroupMembership | GroupMembership | groups.write |
| DELETE | /v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/members/{id} | ExpectedRevision | Completed | groups.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/roles | PageQuery | Page<RoleMapping> | roles.read |
| POST | /v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/roles | CreateRoleMapping | RoleMapping | roles.write |
| DELETE | /v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/roles/{id} | ExpectedRevision | Completed | roles.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/roles | PageQuery | Page<RoleMapping> | roles.read |
| POST | /v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/roles | CreateRoleMapping | RoleMapping | roles.write |
| DELETE | /v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/roles/{id} | ExpectedRevision | Completed | roles.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/users | PageQuery | Page<ClientAssignment> | clients.read |
| POST | /v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/users | CreateClientAssignment | ClientAssignment | clients.write |
| DELETE | /v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/users/{id} | ExpectedRevision | Completed | clients.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/groups | PageQuery | Page<ClientAssignment> | clients.read |
| POST | /v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/groups | CreateClientAssignment | ClientAssignment | clients.write |
| DELETE | /v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/groups/{id} | ExpectedRevision | Completed | clients.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/resource-servers/{resource_server_id}/scopes | PageQuery | Page<ResourceScope> | resources.read |
| POST | /v1/admin/identity-directories/{identity_directory_id}/resource-servers/{resource_server_id}/scopes | CreateResourceScope | ResourceScope | resources.write |
| DELETE | /v1/admin/identity-directories/{identity_directory_id}/resource-servers/{resource_server_id}/scopes/{id} | ExpectedRevision | Completed | resources.write |
| PATCH | /v1/admin/identity-directories/{identity_directory_id}/resource-servers/{resource_server_id}/scopes/{scope_id} | UpdateResourceScope | ResourceScope | resources.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/scope-catalog | AuthorityQuery | Page<ResourceScope> | roles.read |
| GET | /v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/effective-authority | AuthorityQuery | EffectiveAuthority | roles.read |
| POST | /v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/secret | ExpectedRevision | ClientSecretIssued | clients.write |
| POST | /v1/admin/identity-directories/{identity_directory_id}/identity-providers/{provider_id}/secret | ReplaceProviderSecret | IdentityProvider | providers.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/signing-keys | PageQuery | Page<SigningKey> | keys.read |
| POST | /v1/admin/identity-directories/{identity_directory_id}/signing-keys | StageSigningKey | SigningKey | keys.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/signing-keys/{key_id} | — | SigningKey | keys.read |
| POST | /v1/admin/identity-directories/{identity_directory_id}/signing-keys/{key_id}/activate | ExpectedRevision | SigningKey | keys.write |
| POST | /v1/admin/identity-directories/{identity_directory_id}/signing-keys/{key_id}/retire | ExpectedRevision | SigningKey | keys.write |
| GET | /v1/admin/identity-directories/{identity_directory_id}/audit-events | AuditQuery | Page<AuditEvent> | audit.read |
| POST | /v1/identity-directories/{identity_directory_id}/auth/signup | Signup | Accepted | directory signup policy / purpose-bound challenge |
| POST | /v1/identity-directories/{identity_directory_id}/auth/activation | ConsumeChallenge | Completed | directory signup policy / purpose-bound challenge |
| POST | /v1/identity-directories/{identity_directory_id}/auth/verification | ConsumeChallenge | Completed | directory signup policy / purpose-bound challenge |
| POST | /v1/identity-directories/{identity_directory_id}/auth/verification/resend | VerificationStart | Accepted | directory signup policy / purpose-bound challenge |
| POST | /v1/identity-directories/{identity_directory_id}/auth/invitations/accept | AcceptInvitation | Completed | directory signup policy / purpose-bound challenge |
| POST | /v1/identity-directories/{identity_directory_id}/me/password/enroll | EnrollPassword | Completed | customer reauthentication |
| GET | /v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/members | PageQuery | Page<OrganizationMember> | organizations.write; final-owner protection |
| POST | /v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations | InviteOrganizationMember | Invitation | organizations.write; final-owner protection |
| POST | /v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations/{invitation_id}/resend | ExpectedRevision | Accepted | organizations.write; final-owner protection |
| PATCH | /v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/members/{user_id} | UpdateOrganizationMember | OrganizationMember | organizations.write; final-owner protection |
| DELETE | /v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/members/{user_id} | ExpectedRevision | Completed | organizations.write; final-owner protection |
| POST | /v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/transfer-ownership | TransferOwnership | Organization | organizations.write; final-owner protection |
| POST | /v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/disable | ExpectedRevision | Organization | organizations.write; final-owner protection |
| POST | /v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/enable | ExpectedRevision | Organization | organizations.write; final-owner protection |
| GET | /v1/identity-directories/{identity_directory_id}/organizations | PageQuery | Page<Organization> | organization membership role; directory policy |
| POST | /v1/identity-directories/{identity_directory_id}/organizations | CreateOrganization | Organization | organization membership role; directory policy |
| GET | /v1/identity-directories/{identity_directory_id}/organizations/{organization_id} | — | Organization | organization membership role; directory policy |
| PATCH | /v1/identity-directories/{identity_directory_id}/organizations/{organization_id} | UpdateOrganization | Organization | organization membership role; directory policy |
| GET | /v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/members | PageQuery | Page<OrganizationMember> | organization membership role; directory policy; final-owner protection |
| POST | /v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations | InviteOrganizationMember | Invitation | organization membership role; directory policy; final-owner protection |
| POST | /v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations/{invitation_id}/resend | ExpectedRevision | Accepted | organization membership role; directory policy; final-owner protection |
| PATCH | /v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/members/{user_id} | UpdateOrganizationMember | OrganizationMember | organization membership role; directory policy; final-owner protection |
| DELETE | /v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/members/{user_id} | ExpectedRevision | Completed | organization membership role; directory policy; final-owner protection |
| POST | /v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/transfer-ownership | TransferOwnership | Organization | organization membership role; directory policy; final-owner protection |
| POST | /v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/disable | ExpectedRevision | Organization | organization membership role; directory policy; final-owner protection |
| POST | /v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/enable | ExpectedRevision | Organization | organization membership role; directory policy; final-owner protection |
| POST | /v1/identity-directories/{identity_directory_id}/organizations/invitations/accept | AcceptOrganizationInvitation | OrganizationMember | authenticated verified recipient |
| POST | /v1/identity-directories/{identity_directory_id}/auth/external/{provider_id}/start | ExternalLoginStart | ExternalRedirect | public, enabled provider |
| GET | /v1/identity-directories/{identity_directory_id}/auth/external/{provider_id}/callback | ExternalCallback | ExternalLoginResult | one-use state/nonce/PKCE |
| GET | /v1/identity-directories/{identity_directory_id}/me/linked-identities | PageQuery | Page<LinkedIdentity> | customer session |
| POST | /v1/identity-directories/{identity_directory_id}/me/linked-identities/{provider_id}/start | ExternalLinkStart | ExternalRedirect | recent customer reauthentication |
| DELETE | /v1/identity-directories/{identity_directory_id}/me/linked-identities/{link_id} | ExpectedRevision | Completed | customer reauthentication; preserve usable method |
| GET | /v1/identity-directories/{identity_directory_id}/interactions/{interaction_id} | — | Interaction | opaque interaction binding |
| POST | /v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}/authentication | — | InteractionAuthentication | Hosted origin, opaque proof and directory customer session; checks freshness before binding |
| POST | /v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}/authenticate | CompleteInteractionLogin | Interaction | bound customer session; origin/CSRF |
| POST | /v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}/consent | CompleteConsent | AuthorizationRedirect | bound customer session; origin/CSRF |
| GET | /directories/{identity_directory_id}/.well-known/openid-configuration | — | Discovery | public; readiness |
| GET | /directories/{identity_directory_id}/jwks | — | Jwks | public keys only |
| GET | /directories/{identity_directory_id}/oauth/authorize | AuthorizeQuery | AuthorizationRedirect | registered client; S256; current customer authority |
| POST | /directories/{identity_directory_id}/oauth/token | TokenForm | TokenResponse | grant-specific client authentication and DPoP |
| POST | /directories/{identity_directory_id}/oauth/revoke | RevokeTokenForm | Completed | authenticated owning client |
| POST | /directories/{identity_directory_id}/oauth/introspect | IntrospectTokenForm | Introspection | authenticated authorized client |
| GET | /directories/{identity_directory_id}/oidc/userinfo | — | UserInfo | valid customer access token; DPoP when bound |
| POST | /directories/{identity_directory_id}/oidc/logout | LogoutForm | LogoutResult | bound session; exact registered return URI |

### Passkeys

Passkey requests require the independent `x-customer-browser` proof and exact
hosted origin. Registration/management completion also uses `x-passkey-grant`;
restricted grants are never normal sessions. BFFs retain these proofs server-side.
Only public options and transient authenticator responses enter the browser
controller. See [setup and recovery](customer-passkeys.md).

| Method | Path | Request DTO | Response DTO | Authority / policy |
| --- | --- | --- | --- | --- |
| POST | /v1/identity-directories/{identity_directory_id}/auth/passkeys/signup | Signup | Accepted | Public, browser-bound, non-disclosing |
| POST | /v1/identity-directories/{identity_directory_id}/auth/passkeys/signup/verify | EmailProof | Grant | Dedicated email proof and initiating browser |
| POST | /v1/identity-directories/{identity_directory_id}/auth/passkeys/invitation/verify | EmailProof | Grant | Exact pending invitation recipient |
| POST | /v1/identity-directories/{identity_directory_id}/auth/passkeys/registration/begin | Register | Options | Restricted enrollment grant and browser |
| POST | /v1/identity-directories/{identity_directory_id}/auth/passkeys/registration/finish | Finish | Staged | Scoped one-use registration and restricted grant |
| POST | /v1/identity-directories/{identity_directory_id}/auth/passkeys/registration/confirm | Confirm | Completed | Saved-kit or backup acknowledgment; no session |
| POST | /v1/identity-directories/{identity_directory_id}/auth/passkeys/login/begin | Login | Options | Public, padded identifier-first options |
| POST | /v1/identity-directories/{identity_directory_id}/auth/passkeys/login/finish | Finish | LoginResult | Verified UV assertion and atomic audited session |
| POST | /v1/identity-directories/{identity_directory_id}/auth/passkeys/recovery | Recovery | Accepted | Saved offline code; non-disclosing email request |
| POST | /v1/identity-directories/{identity_directory_id}/auth/passkeys/recovery/verify | EmailProof | Grant | Code plus existing email; replacement authority only |
| POST | /v1/identity-directories/{identity_directory_id}/me/passkeys/enroll/password | PasswordProof | Grant | Current customer plus freshly verified current password |
| POST | /v1/identity-directories/{identity_directory_id}/me/passkeys/enroll/external/{provider_id}/start | — | ExternalEnrollment | Current customer plus targeted already-linked fresh OIDC proof |
| GET | /v1/identity-directories/{identity_directory_id}/me/passkeys | — | Inventory | Current directory customer; safe metadata only |
| POST | /v1/identity-directories/{identity_directory_id}/me/passkeys/actions/begin | Action | ManagementOptions | Current customer; target fixed before UV challenge |
| POST | /v1/identity-directories/{identity_directory_id}/me/passkeys/actions/finish | Finish | ManagementResult | Fresh single-use action-bound UV assertion |
| GET | `/v1/admin/identity-directories/{identity_directory_id}/authentication-methods` | Current password/passkey policy and operator readiness | Directory administrator | `directory.read` | Current safe state only |
| POST | /v1/admin/identity-directories/{identity_directory_id}/passkey-policy/preview | PolicyChange | PolicyPreview | Current directory.write or selected clients.write; no mutation |
| POST | /v1/admin/identity-directories/{identity_directory_id}/passkey-policy/apply | PolicyChange | PolicyPreview | Current scoped authority and revision; no-stranding checks |

## Operational and non-HTTP entry points

`GET /health/live`, `GET /health/ready`, `GET /openapi.json`, `GET /docs` and
`GET /docs/scalar.js` are public. Health readiness failures return 503 without
diagnostic leakage. Bootstrap is a startup transaction, not an unauthenticated
HTTP endpoint. Operator recovery is a local CLI requiring database/operator access,
not an externally accessible reset endpoint. Outbox and retention workers are
internal application entry points with bounded batches and leases.

## Existing behavior mapping

The design's [behavior mapping](../openspec/changes/archive/2026-10-25-complete-customer-identity-api/design.md#existing-behavior-mapped-to-the-new-product)
links each capability family to the accepted legacy behavior. Directory CRUD maps
to directory management, account/profile/session/challenge operations to identity
lifecycle, groups/roles/assignments to application authorization, and clients/keys/
protocol operations to OAuth/OIDC and custody. Organizations are new customer-owned
behavior. External providers retain explicit linking and method-aware session rules.
No legacy management-to-application identity provisioning shortcut is carried over.

Completion requires matching every row to a handler, DTO schema, authorization
use case and positive/negative tests. An absent operation must fail the final
coverage check; placeholder handlers and prose do not satisfy it.

Resource-server and resource-scope lifecycle endpoints are now implemented, including
bounded scope catalog reads. Namespace/scope names stay immutable, retired identities
are retained, and name reuse creates new UUIDs. Live client grants block scope deletion until removed or the client is retired.
Client registration, one-time secret rotation and OAuth/OIDC issuance are implemented.

Role lifecycle and direct/group role mappings are implemented with scope-ID-only
payloads, directory ownership, revision checks and atomic audit. Legacy permissions
and intrinsic scope-name payloads are rejected. Client assignment and bounded effective-authority preview endpoints are also implemented.
Preview and issuance use the same current-state resolver; refresh retains immutable
consent-time scope identities and audiences.

## UI presentation projections

These six additional read-only operations support the independent customer UI:

| Method | Path | Request DTO | Response DTO | Authority / policy |
| --- | --- | --- | --- | --- |
| GET | /v1/admin/me/authorization | — | AdministratorView | Own administrator session; rotation gate |
| GET | /v1/identity-directories/{identity_directory_id}/me/security | — | CustomerSecurity | Own directory customer session |
| GET | /v1/identity-directories/{identity_directory_id}/auth/options | — | AuthenticationOptions | Public active directory |
| GET | /v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/me | — | OrganizationRoleView | Current organization member |
| GET | /v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations | PageQuery | InvitationPage | Current organization owner/admin |
| GET | /v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations | PageQuery | InvitationPage | Directory organizations.write |

They expose no passwords, session handles, provider credentials or email proofs.
Invitation collections use the same bounded cursor pagination as other collections.
External starts accept `callback_mode: "hosted_ui"` for the configured UI callback;
omission retains the direct API callback. Provider denial validates and consumes the
same browser-bound transaction without authenticating. No caller-supplied callback
URL is accepted. See [UI deployment](../apps/customer-identity-ui/README.md).

## Provider authorization broker

Provider OAuth permissions use their exact upstream scope strings, separate from Auth360 login
scopes and first-party API roles. Registered confidential applications have connector-specific
allowances; customers separately connect accounts and approve each application's access.

| Method | Path | Authorization |
| --- | --- | --- |
| POST | `/v1/identity-directories/{directory}/provider-authorizations/{id}/access-token` | Matching confidential-client HTTP Basic plus a current customer-subject broker access token in `subject_token` |
| GET | `/v1/identity-directories/{directory}/me/agent-grants` | Owned customer session; safe metadata only |
| POST | `/v1/identity-directories/{directory}/me/agent-grants/{id}/revoke` | Owned customer session |
| POST | `/v1/identity-directories/{directory}/agent-actions/execute` | Retired: HTTP 410, no provider dispatch |

The backend response contains only the provider access token, actual scope and truthful expiry,
with no-store headers. Refresh credentials remain in independent encrypted custody. An admin
session, ID token, machine token or grant selector alone is insufficient. See
[the complete contract and upgrade guide](customer-provider-authorization.md).

Connection owner projections include optional provider-returned `account_email`
and whether identity-only Google email confirmation is supported.
`connection_start.account_label_only` is a recent-customer-only, existing-account
identity confirmation; it cannot store business credentials or grant application
authority. Default connection/reconnect behavior and scope restrictions remain
unchanged. See [provider authorization](customer-provider-authorization.md#account-display-and-reconnect).


## Provider approval duration and audit history

`SelectedProvider.authorization_duration_seconds` is authorized developer configuration
on the application/provider binding, default 3600 seconds and bounded by the API to
1..86400. Editing an existing binding requires its `expected_revision`. Customer
consent accepts/denies the frozen duration; its legacy `duration_seconds` field can
only equal that registered value and cannot override it. A configured period that
exceeds remaining customer-session authority fails with
`authorization_duration_unavailable` before approval. Guided setup defaults to ten
minutes; a raw default one-hour configuration may need shortening for an installation
whose customer session itself lasts one hour. Sessions are never extended by consent.

The hosted authentication eligibility operation returns `ready`, `duration_unavailable`,
`reauthentication_required`, or an API-owned `restart_required` error redirect after
consuming a stale bound interaction. Only unbound requests continue through fresh
login; an already bound request is never reassigned to a different session.

`/me/access-history` and the administrator directory history use bounded chronological
keyset pages, default 25 and maximum 100. Supported filters are `client_id`,
`connector_id` and fixed `outcome`; cursors must belong to the same authorized result
set. Events expose verified actor/application/service references, approved permissions,
registered duration and deadline when available. Already-issued provider access may
outlive local approval. These records describe Auth360 authority and credential
delivery, not provider API actions. Customer ownership or current `audit.read` is
checked server-side; secrets and upstream payloads are never audit projections.
