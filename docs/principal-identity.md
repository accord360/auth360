# Realm Principal identity

Auth360 models application identities separately from the operators who
administer the control plane. This capability establishes the Realm identity
substrate and its first subtype, a human User. It does not provide hosted login,
application-user OAuth/OIDC, tokens, Sessions, password recovery, verification
delivery, MFA, passkeys, Service Accounts, Workloads, or Agents.

## Security boundary and data model

```text
control plane                         Realm identity plane
OperatorPrincipal                    principals
OperatorCredential                       └── users
OperatorSession                          ├── user_identifiers
OperatorRole / Permission                └── user_password_credentials
```

An Operator and a Realm User are different subjects even if their email values
match. Disabling or deleting a Realm never changes an Operator, and disabling a
User never changes control-plane access. No linkage between the two subject
namespaces is created by this capability.

`principals` owns the opaque ID, immutable Realm, immutable kind, active or
disabled status, revision, and lifecycle timestamps. `users` is a one-to-one
subtype containing only `display_name`. The User ID is the Principal ID and has
the form `usr_<32 hexadecimal characters>`; there is no second User identifier.
Subtype, Realm, and required-primary-identifier invariants are enforced with
same-Realm foreign keys, deferred constraint triggers, and restrictive deletes.
There is no hard-delete management operation.

Future authorization may safely reference `principals.id` for grants,
relationships, delegations, ownership, and Sessions. Future Service, Agent, and
Workload subtypes must be additive subtype tables with their own ID prefixes;
they must not become nullable columns on `principals` or be treated as Users.
Their serialized concepts do not advertise an implemented lifecycle.

## Email identifiers

This release supports only email identifiers. A User has exactly one active
primary identifier and may have additional active or soft-disabled identifiers.
Verification is not implemented, so newly created identifiers are explicitly
unverified and have no fabricated `verified_at` value.

The API owns normalization. It trims surrounding whitespace, accepts the
documented bounded ASCII address form, preserves the trimmed submitted value for
display, and uses the ASCII-lowercased value for comparison. It does not apply
provider-specific dot removal, plus-address rewriting, delivery checks, or email
verification. A partial unique index enforces active `(realm_id, kind,
normalized_value)` uniqueness under concurrency. The same normalized value may
exist in different Realms, and foreign-Realm conflicts or IDs are not disclosed.

## Lifecycle and concurrency

Users begin `active` and may be explicitly disabled or re-enabled. Every
profile, identifier, lifecycle, and credential mutation supplies the expected
Principal revision. The API locks the Realm-owned Principal, rejects stale or
invalid transitions, advances the revision once, and commits state plus audit
evidence in one transaction. Disabled means future authentication must not
treat the Principal as active; this release makes no claim about application
Session or token revocation because those systems do not exist yet.

## Password credential administration

An authorized operator may create a User with an optional initial password,
set or replace the password, list safe credential metadata, and explicitly
revoke the active credential. Replacement revokes the prior row and creates a
new row, preserving non-secret lifecycle history. A partial unique index allows
at most one active password credential per User.

The API uses the same private Argon2id utility reviewed for operator passwords,
with a random salt and a separate deployment-specific User pepper. Operator and
User credentials have separate tables and separate peppers. Password hashes and
input values never enter shared response types, audit metadata, structured
logs, URLs, SSR/hydration state, browser storage, toasts, or Raw/JSON views.
Credential responses contain only ID, User ID, status, creation time, and
revocation time. There is no password read-back or general User authentication.

## Management authorization and API

Every route is nested under `/v1/realms/{realm_id}` and repeats its Realm
predicate. Reads and writes apply the established non-disclosure behavior.

| Operation | Endpoint | Permission |
| --- | --- | --- |
| List/create | `GET/POST /v1/realms/{realm}/users` | `user_read` / `user_manage` |
| Read/update | `GET/PATCH /v1/realms/{realm}/users/{user}` | `user_read` / `user_manage` |
| Disable/enable | `POST .../{user}/disable`, `POST .../{user}/enable` | `user_manage` |
| Add identifier | `POST .../{user}/identifiers` | `user_manage` |
| Update/promote/remove | `PATCH/DELETE .../{user}/identifiers/{identifier}` | `user_manage` |
| List credentials | `GET .../{user}/credentials` | `user_credentials_manage` |
| Set/replace password | `POST .../{user}/password` | `user_credentials_manage` |
| Revoke password | `DELETE .../{user}/credentials/{credential}` | `user_credentials_manage` |

Lists are ordered by `(created_at, id)` and use opaque cursor pagination with a
1–100 limit. Supported filters are exact normalized email and `active` or
`disabled` status. Unknown fields and unsupported fuzzy directory search are
rejected rather than silently expanded.

Built-in role composition is intentionally narrow:

| Role | User permissions |
| --- | --- |
| Platform Administrator | `user_read`, `user_manage`, `user_credentials_manage` |
| Realm Administrator | all three in assigned Realms |
| Security Administrator | `user_read`, `user_credentials_manage` in assigned Realms |
| Auditor | `user_read` in assigned Realms |
| Developer | none |
| Agent Operator | none |

The API advertises `user_read`, `user_management`, and
`user_password_credentials` capabilities only when the principal-identity
feature is ready. Capability presence describes backend support; the current
Operator permission remains a separate intersection enforced by the API.

## Audit and console

Mutations append `user.created`, `user.updated`, `user.disabled`,
`user.enabled`, identifier `added`, `updated`, `primary_changed`, and `removed`,
and password `set`, `replaced`, and `revoked` events. Records use
`object_type = user`, the stable User ID, operator/session/request attribution,
the resulting revision, and allowlisted non-secret metadata.

The capability-gated Dioxus console exposes:

```text
/realms/:realm_id/users
/realms/:realm_id/users/:user_id
```

The collection provides exact email/status filters and bounded pagination. The
detail provides only Overview, Identifiers, Credentials (when separately
permitted), Activity (when audit is permitted), and safe Raw data. Roles,
Grants, effective access, application Sessions, Agents, Delegations, Services,
and Workloads are not implied or rendered by this capability.

## Rollout and rollback

Apply the forward-only migration before enabling the feature. Configure a
distinct 32-byte User credential pepper through deployment secret storage, then
set `AUTH360_PRINCIPAL_IDENTITY_ENABLED=true`. Enabling without the control
plane or a valid User pepper fails startup/readiness; it never advertises a
partially usable password surface.

To roll back application exposure, disable the feature and restart the API so
User routes/capabilities disappear, then let the UI capability gate hide them.
Do not roll back by dropping tables or deleting Principal, credential, or audit
history. A later re-enable reuses the preserved records.
