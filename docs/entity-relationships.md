> Historical Realm references below describe retired applications. For maintained setup, use the root README and current app guides; paths to retired apps are records, not runnable instructions.

# API objects and entity relationships

Auth360 has two identity planes. **Management Users administer Tenants and
Realms. Realm Users sign in to applications registered as OAuth Clients.** A
management User is never automatically a Realm User, even if their emails match.

Read the diagrams in order: ownership, management authority, Realm identities,
application authority, OAuth configuration, then protocol state. Entity names
match database tables; selected attributes show the keys that connect them.
These are domain-focused views of the current schema, not a listing of every
column or historical migration table.

## Reading the diagrams

- `||` means exactly one; `o|` means zero or one; `o{` means zero or many.
- Read `users ||..o{ user_sessions` as “one User may have many sessions;
  each session belongs to exactly one User.”
- `PK` marks a primary key; `FK` marks a foreign-key column. Composite keys
  are explained below each diagram where they affect isolation.
- Dotted lines represent non-identifying relationships: the child has its own
  primary key. Optionality comes from the cardinality symbols, not line style.
- Repeated entities connect the views. Ownership edges repeated through
  `realm_id`, and administrative `created_by_user_id` edges, are omitted where
  they would obscure the main relationships.

## 1. Management identity, membership and Realm ownership

```mermaid
erDiagram
    users ||..o{ user_identifiers : has
    users ||..o{ user_credentials : has
    users ||..o{ user_sessions : authenticates_with
    users ||..o{ tenant_user_mappings : participates_through
    tenants ||..o{ tenant_user_mappings : has_members
    tenant_user_mappings o|..o{ user_sessions : selected_membership
    tenants ||..o{ tenant_realm_mappings : owns_through
    realms ||..o| tenant_realm_mappings : optionally_owned_through
    tenants ||..o{ tenant_invitations : invites_through
    users ||..o{ tenant_invitations : creates
    tenants ||..o{ groups : owns
    groups ||..o{ group_user_mappings : has_members
    tenant_user_mappings ||..o{ group_user_mappings : permits_membership

    users {
        text id PK
        text display_name
        text status
        bigint security_revision
    }
    user_identifiers {
        text id PK
        text user_id FK
        text normalized_value
        timestamptz verified_at
    }
    user_credentials {
        text id PK
        text user_id FK
        text status
        boolean rotation_required
    }
    user_sessions {
        text id PK
        text user_id FK
        text selected_tenant_id FK "nullable"
        bigint security_revision
        timestamptz expires_at
    }
    tenant_user_mappings {
        text id PK
        text tenant_id FK
        text user_id FK
        text membership_role "owner or member"
        text status
    }
    tenants {
        text id PK
        text name
        text slug
        text status
    }
    tenant_realm_mappings {
        text id PK
        text tenant_id FK
        text realm_id FK "unique across mappings"
    }
    realms {
        text id PK
        text slug
        text issuer
        text status
    }
    tenant_invitations {
        text id PK
        text tenant_id FK
        text created_by_user_id FK
        text normalized_email
        text intended_membership_role
        text status
    }
    groups {
        text id PK
        text tenant_id FK
        text name
        text status
    }
    group_user_mappings {
        text id PK
        text tenant_id FK
        text group_id FK
        text user_id FK
    }
```

A management User is global and can participate in many Tenants through
`tenant_user_mappings`. Group membership references `(tenant_id, user_id)` in
that mapping table, so a management Group can contain only its Tenant's members.
A session's selected Tenant references that same composite key; it may also
have no selected Tenant.

Each managed Realm has one immutable Tenant owner through
`tenant_realm_mappings`. A standalone Realm has no Tenant ownership row.
Invitations target an email rather than a User FK, allowing invitations before
the recipient has a management identity. Pending self-service signup is held
in `pending_user_signups`; successful verification creates the User, Tenant
and owner membership transactionally.

## 2. Management authorization: who can administer what

```mermaid
erDiagram
    tenants o|..o{ roles : owns_custom_roles
    roles ||..o{ role_permission_mappings : contains
    management_permission_definitions ||..o{ role_permission_mappings : defines
    users ||..o{ user_role_mappings : receives
    roles ||..o{ user_role_mappings : grants_directly
    resource_sets o|..o{ user_role_mappings : bounds_tenant_grants
    realms o|..o{ user_role_mappings : bounds_standalone_grants
    groups ||..o{ group_role_mappings : receives
    roles ||..o{ group_role_mappings : grants_via_group
    resource_sets ||..o{ group_role_mappings : bounds
    tenants ||..o{ resource_sets : owns
    resource_sets ||..o{ resource_set_resource_mappings : selects_through
    tenant_realm_mappings o|..o{ resource_set_resource_mappings : validates_realm_target
    oauth_clients o|..o{ resource_set_resource_mappings : exact_client_target
    groups o|..o{ resource_set_resource_mappings : exact_group_target

    roles {
        text id PK
        text tenant_id FK "null for built-in roles"
        text code
        boolean built_in
        boolean permits_platform_scope
    }
    management_permission_definitions {
        text code PK
        text description
    }
    role_permission_mappings {
        text id PK
        text role_id FK
        text permission_code FK
    }
    user_role_mappings {
        text id PK
        text user_id FK
        text role_id FK
        text tenant_id FK "nullable"
        text resource_set_id FK "nullable"
        text realm_id FK "nullable"
        boolean platform_scoped
    }
    group_role_mappings {
        text id PK
        text tenant_id FK
        text group_id FK
        text role_id FK
        text resource_set_id FK
    }
    resource_sets {
        text id PK
        text tenant_id FK
        text name
        bigint revision
    }
    resource_set_resource_mappings {
        text id PK
        text tenant_id FK
        text resource_set_id FK
        text resource_kind
        text selector "exact or all_of_kind"
        text realm_id FK "nullable"
        text client_id FK "nullable"
        text group_id FK "nullable"
    }
```

**A Role supplies the verbs; a Resource Set supplies the targets.** A Tenant
grant combines a User or Group, a Role, and a Resource Set. The User must
already have a Tenant membership. Effective authority is the union of active
direct grants and grants inherited through active management Groups.

Resource Set selectors cover `tenant`, `realm`, `client`, or management `group`.
An `exact` selector names a particular target; `all_of_kind` also covers future
resources of that kind. A Realm or Client selector is tied to its Tenant through
`tenant_realm_mappings`; an exact Tenant target uses `tenant_id` itself.

The optional links on `user_role_mappings` are constrained to three mutually
exclusive shapes:

| Grant shape | Tenant | Resource Set | Realm | Platform scoped |
| --- | --- | --- | --- | --- |
| Managed Tenant authority | Required | Required | Empty | false |
| Standalone Realm authority | Empty | Empty | Required | false |
| Platform authority | Empty | Empty | Empty | true |

These are management grants in all three cases. A standalone administrator's
Realm mapping does not create an application identity or application Role.

## 3. Realm identity and application membership

```mermaid
erDiagram
    realms ||..o{ realm_users : isolates
    realms ||..o{ realm_groups : owns
    realms ||..o{ oauth_clients : registers
    realm_users ||..o{ realm_user_identifiers : has
    realm_users ||..o{ realm_user_credentials : has
    realm_users ||..o{ realm_user_sessions : authenticates_with
    realm_users ||..o{ realm_credential_recoveries : recovers_through
    realm_users ||..o{ realm_group_user_mappings : joins_through
    realm_groups ||..o{ realm_group_user_mappings : contains
    realm_users ||..o{ client_user_mappings : receives_direct_access
    oauth_clients ||..o{ client_user_mappings : admits_users_through
    realm_groups ||..o{ client_group_mappings : receives_group_access
    oauth_clients ||..o{ client_group_mappings : admits_groups_through

    realm_users {
        text id PK
        text realm_id FK
        text display_name
        text status
        bigint security_revision
    }
    realm_user_identifiers {
        text id PK
        text realm_id FK
        text realm_user_id FK
        text kind "email or username"
        text normalized_value
    }
    realm_user_credentials {
        text id PK
        text realm_id FK
        text realm_user_id FK
        text status
    }
    realm_user_sessions {
        text id PK
        text realm_id FK
        text realm_user_id FK
        bigint security_revision
        timestamptz expires_at
    }
    realm_credential_recoveries {
        text id PK
        text realm_id FK
        text realm_user_id FK
        timestamptz expires_at
        timestamptz consumed_at
    }
    realm_groups {
        text id PK
        text realm_id FK
        text name
        text status
    }
    realm_group_user_mappings {
        text id PK
        text realm_id FK
        text realm_group_id FK
        text realm_user_id FK
    }
    client_user_mappings {
        text id PK
        text realm_id FK
        text client_id FK
        text realm_user_id FK
        text status
    }
    client_group_mappings {
        text id PK
        text realm_id FK
        text client_id FK
        text realm_group_id FK
        text status
    }
```

A Realm User belongs to exactly one Realm. Matching emails across Realms do
not link identities. The identity, Group membership and Client-access tables
use composite references containing `realm_id`, preventing them from linking
a User, Group or Client from another Realm.

Client access can be direct or inherited through a Realm Group. Removing a
direct mapping does not remove access still inherited from a Group. Client
access answers “may this User use this Client?”; application Roles answer
“what application permissions does this User have?”

## 4. Realm application Roles and permissions

```mermaid
erDiagram
    realms ||..o{ realm_roles : owns
    realms ||..o{ realm_permissions : defines
    realm_roles ||..o{ realm_role_permission_mappings : contains
    realm_permissions ||..o{ realm_role_permission_mappings : included_through
    realm_users ||..o{ realm_user_role_mappings : receives
    realm_roles ||..o{ realm_user_role_mappings : grants_directly
    realm_groups ||..o{ realm_group_role_mappings : receives
    realm_roles ||..o{ realm_group_role_mappings : grants_via_group

    realm_permissions {
        text realm_id PK, FK
        text code PK
        text description
    }
    realm_roles {
        text id PK
        text realm_id FK
        text code
        text name
    }
    realm_role_permission_mappings {
        text id PK
        text realm_id FK
        text realm_role_id FK
        text permission_code FK
    }
    realm_user_role_mappings {
        text id PK
        text realm_id FK
        text realm_user_id FK
        text realm_role_id FK
        timestamptz revoked_at
    }
    realm_group_role_mappings {
        text id PK
        text realm_id FK
        text realm_group_id FK
        text realm_role_id FK
        timestamptz revoked_at
    }
```

Realm permissions are customer-defined application permissions. They cannot
use the management permission vocabulary. Each permission is identified by
`(realm_id, code)`; role composition and assignment stay inside that Realm
through composite foreign keys.

Effective application authority combines active direct and Group-derived
Roles. Token issuance and the console's effective-authority preview use the
same resolver. There is no Resource Set on these Realm Role mappings and no
Client FK: these are Realm-level application Roles.

## 5. OAuth configuration: Clients, resources, scopes and keys

```mermaid
erDiagram
    realms ||..o{ oauth_clients : registers
    realms ||..o{ resource_servers : protects
    realms ||..o{ signing_keys : signs_with
    oauth_clients ||..o{ client_redirect_uris : redirects_to
    oauth_clients ||..o{ client_credentials : authenticates_with
    resource_servers ||..o{ scopes : exposes
    oauth_clients ||..o{ client_scope_mappings : may_request
    scopes ||..o{ client_scope_mappings : allowed_through

    realms {
        text id PK
        text slug
        text issuer
        jsonb security_config
    }
    oauth_clients {
        text id PK
        text realm_id FK
        text name
        text client_type
        text token_endpoint_auth_method
        text[] grant_types
    }
    client_redirect_uris {
        text id PK
        text realm_id FK
        text client_id FK
        text redirect_uri
    }
    client_credentials {
        text id PK
        text realm_id FK
        text client_id FK
        text status
        timestamptz expires_at
    }
    resource_servers {
        text id PK
        text realm_id FK
        text name
        text audience
    }
    scopes {
        text id PK
        text realm_id FK
        text resource_server_id FK
        text name
    }
    client_scope_mappings {
        text id PK
        text realm_id FK
        text client_id FK
        text scope_id FK
    }
    signing_keys {
        text id PK
        text realm_id FK
        text kid
        text algorithm
        text status
    }
```

An **OAuth Client** is an application requesting tokens. A **Resource Server**
is an API receiving those tokens, identified by its audience. A **Scope**
belongs to a Resource Server; `client_scope_mappings` permits a Client to
request it. A Client can request scopes from multiple Resource Servers within
its Realm. Intrinsic OIDC scopes do not need a mapping row.

A management **Resource Set** is a different object from an OAuth **Resource
Server**. Resource Sets bound administrative grants; Resource Servers define
the APIs and audiences protected by OAuth tokens. Scopes and application
permissions are also separate vocabularies; this schema has no scope-to-Role
or scope-to-permission mapping table.

Signing keys belong to the Realm, allowing Clients in that Realm to share its
issuer and published key set. Credential and token values are not reproduced
here: stored credentials use hashes or verifiers, and private signing material
has its own protected storage representation.

## 6. OAuth runtime: login, consent, codes and tokens

```mermaid
erDiagram
    oauth_clients ||..o{ authorization_interactions : starts
    realm_users o|..o{ authorization_interactions : authenticates_in
    realm_user_sessions o|..o{ authorization_interactions : binds_after_login
    oauth_clients ||..o{ consent_decisions : requests_consent
    realm_users ||..o{ consent_decisions : decides
    oauth_clients ||..o{ authorization_codes : receives_codes
    realm_users ||..o{ authorization_codes : authorizes
    realm_user_sessions ||..o{ authorization_codes : binds
    oauth_clients ||..o{ refresh_families : receives_refresh_lineage
    realm_users ||..o{ refresh_families : owns_lineage
    realm_user_sessions ||..o{ refresh_families : binds
    refresh_families ||..o{ refresh_tokens : contains_generations
    refresh_tokens o|..o{ refresh_tokens : replaces_previous
    oauth_clients ||..o{ issued_tokens : receives_tokens
    realm_users o|..o{ issued_tokens : optional_human_subject
    signing_keys o|..o{ issued_tokens : signs
    refresh_families o|..o{ issued_tokens : tracks_refresh_lineage

    authorization_interactions {
        text id PK
        text realm_id FK
        text client_id FK
        text realm_user_id FK "null before login"
        text realm_user_session_id FK "nullable"
        text stage
        text code_challenge_method "S256"
    }
    consent_decisions {
        text id PK
        text realm_id FK
        text client_id FK
        text realm_user_id FK
        text decision
        text[] scopes
    }
    authorization_codes {
        text id PK
        text realm_id FK
        text client_id FK
        text realm_user_id FK
        text realm_user_session_id FK
        timestamptz consumed_at
    }
    refresh_families {
        text id PK
        text realm_id FK
        text client_id FK
        text realm_user_id FK
        text realm_user_session_id FK
        text status
    }
    refresh_tokens {
        text id PK
        text family_id FK
        text realm_id
        int generation
        text replaced_by_id FK "nullable successor"
        timestamptz consumed_at
        timestamptz revoked_at
    }
    issued_tokens {
        text id PK
        text realm_id FK
        text client_id FK
        text realm_user_id FK "nullable for machine tokens"
        text signing_key_id FK "nullable"
        text refresh_family_id FK "nullable"
        text grant_type
        boolean client_principal
    }
```

The interactive flow starts with an authorization interaction, binds a Realm
User and session after login, records consent, and creates a single-use
authorization code. Exchanging the code produces a signed access token and,
when applicable, a refresh family. These are workflow transitions, not direct
FKs between interaction, consent and code rows; those entities share Client
and subject context instead.

Each refresh rotation consumes the old token and links it to its successor
through `replaced_by_id`. The schema allows multiple rows to reference the
same successor, hence the self-edge's “many” cardinality; normal rotation
creates a linear chain. A partial unique index allows at most one unconsumed
token per family. Replaying a consumed refresh token revokes the family.

`issued_tokens` records issuance evidence, not the raw access token. With
`client_credentials`, the principal is the Client and `realm_user_id` can be
null; no human session or refresh family is needed.

Realm context is carried throughout, but not every protocol reference is a
composite FK: session references use session IDs, refresh tokens reference a
family ID, and issuance evidence references key/family IDs. Do not interpret
the simplified view as asserting additional database constraints.

## Audit and operational records

`plane_audit_events` stores both planes' events with a checked attribution
shape. Management events can reference a management User, management session
and Tenant. Realm events can reference a Realm User, Realm session and Client
using their Realm context. The event also has a separate optional target
Realm. Target object type/ID fields are event metadata rather than a generic
foreign key to every possible object. Administrative `created_by_user_id`
references on Realm configuration and mapping rows record who configured them;
they do not make that administrator a Realm User.

Supporting records omitted from the main diagrams include management/Realm
authentication throttle buckets, pending signup, bootstrap state, migration
gates, parity/provenance reports, and retained historical audit tables. These
support operation and migration rather than introducing additional API identity
or authorization objects. The retired Account/Workspace model is excluded.

## Example: connect the objects

1. Alice is a management `users` row with a membership in Tenant Acme through
   `tenant_user_mappings`.
2. Acme owns Realm Production through `tenant_realm_mappings`. Alice receives
   a management Role over a Resource Set covering Production, allowing her to
   configure it.
3. Production contains Client Storefront, Resource Server Orders API and
   scope `orders.read`; `client_scope_mappings` allows Storefront to request
   that scope.
4. Bob is a `realm_users` row in Production and belongs to Realm Group Buyers.
   A `client_group_mappings` row gives Buyers access to Storefront. A
   `realm_group_role_mappings` row assigns an application Role composed of
   Production's application permissions.
5. Bob signs in to Storefront and consents. The authorization code and token
   records link Bob, his Realm session and Storefront. Alice's management
   identity and administrative permissions do not become Bob's token claims.

## API and schema references

| Object area | API owner |
| --- | --- |
| Management login, signup and sessions | [management_identity.rs](../apps/auth360-api-old/src/management_identity.rs) |
| Tenant membership, invitations, Realms and Groups | [tenant_directory.rs](../apps/auth360-api-old/src/tenant_directory.rs), [tenant_onboarding.rs](../apps/auth360-api-old/src/tenant_onboarding.rs), [tenant_realms.rs](../apps/auth360-api-old/src/tenant_realms.rs), [tenant_groups.rs](../apps/auth360-api-old/src/tenant_groups.rs) |
| Management Roles, Resource Sets and effective permissions | [tenant_roles.rs](../apps/auth360-api-old/src/tenant_roles.rs), [tenant_resource_sets.rs](../apps/auth360-api-old/src/tenant_resource_sets.rs), [management_authorization.rs](../apps/auth360-api-old/src/management_authorization.rs) |
| Realm Users, Groups, Roles and Client access | [realm_identity.rs](../apps/auth360-api-old/src/realm_identity.rs), [realm_groups.rs](../apps/auth360-api-old/src/realm_groups.rs), [realm_roles.rs](../apps/auth360-api-old/src/realm_roles.rs), [client_access.rs](../apps/auth360-api-old/src/client_access.rs) |
| OAuth configuration, protocol and discovery | [realm_oauth_admin.rs](../apps/auth360-api-old/src/realm_oauth_admin.rs), [oauth.rs](../apps/auth360-api-old/src/oauth.rs), [discovery.rs](../apps/auth360-api-old/src/discovery.rs) |
| Audit attribution | [plane_audit.rs](../apps/auth360-api-old/src/plane_audit.rs) |

Managed Realm administration uses
`/tenants/{tenant_id}/realms/{realm_id}/*`; standalone uses `/realm/{realm_id}/*`.
Both call the same Realm services. OAuth protocol endpoints use the Realm slug,
for example `/realms/{slug}/oauth/authorize`.

For exact request/response fields, use the generated
[managed OpenAPI](../packages/api-client/openapi/openapi-managed.json) or
[standalone OpenAPI](../packages/api-client/openapi/openapi-standalone.json).
The ERDs describe persistence relationships; API DTOs are safe projections and
do not expose every database column or table.

The source of truth for keys and constraints is the forward-only
[migration directory](../apps/auth360-api-old/migrations), especially the initial
Realm/OAuth schema (`20260808000001`), management identity (`20260817000001`),
Realm identity (`20260817000002`), OAuth protocol (`20260817000003`), audit/control
records (`20260817000004`), legacy cleanup (`20260817000008`), refresh revocation
(`20260822000001`) and machine-token issuance (`20260823000001`). Read these
alongside subsequent migrations when updating this document.

See [architecture](architecture.md) and
[management authorization](management-authorization.md) for resolution rules,
isolation boundaries and lifecycle behavior.
