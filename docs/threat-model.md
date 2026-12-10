> Historical Realm references below describe retired applications. For maintained setup, use the root README and current app guides; paths to retired apps are records, not runnable instructions.

# Auth kernel threat model

Auth360 has two independent identity planes — see
[`architecture.md`](architecture.md)'s "Two identity planes, not one". This
document assumes that split and focuses on what could break it, plus the
threats that exist within each plane on its own.

## Protected assets

- management User identity, identifiers, password verifiers, and session state (`users`, `user_identifiers`, `user_credentials`, `user_sessions`)
- Tenant membership, management Group membership, role mappings, and resource sets (`tenant_user_mappings`, `group_user_mappings`, `user_role_mappings`, `group_role_mappings`, `resource_sets`)
- Realm User identity, identifiers, password verifiers, and session state (`realm_users`, `realm_user_identifiers`, `realm_user_credentials`, `realm_user_sessions`), all Realm-local
- Realm issuer configuration, signing keys, Clients, resource servers, and scopes
- OAuth authorization interactions, authorization codes, refresh-token families, and issued-token evidence
- audit lineage in both planes (`plane_audit_events`) and the pre-cutover `audit_events` history

## Trust boundaries

- management User browser to the Start same-origin BFF, and BFF to the management API
- anonymous caller to the public management `/signup/*`, `/authenticate`, `/session/*` routes
- Realm application user to a Realm's hosted login/consent and `/realm/*` authentication routes
- public standards client to a Realm's discovery/JWKS/token endpoints
- **the management plane to the Realm plane** — the boundary this change exists to make structural rather than conventional
- one Tenant to every other Tenant
- one Realm to every other Realm
- API process to PostgreSQL and key custody

## Plane confusion

The management and Realm planes share nothing that would let one credential,
session, or context resolve as the other:

| Threat | Control |
| --- | --- |
| A Realm session cookie is accepted by management middleware, or vice versa | Distinct cookie names (`auth360_management_session` vs `auth360_realm_session`), so a browser holding both sends each only where it belongs (`auth_mechanics/session_policy.rs`) |
| A leaked or forged handle from one plane resolves a session in the other | Every digest is domain-separated by `DigestPurpose` **and** `AuthPlane` (`auth_mechanics/verifier.rs`); identical handle bytes under the two planes hash to unrelated verifiers, so a cross-plane lookup matches no row |
| A handler written for one plane accidentally accepts the other's context or handle type | `ManagementSessionHandle` and `RealmSessionHandle` are distinct newtypes with no conversion in either direction; `ManagementRequestContext` and `RealmRequestContext` (`context.rs`) share no base type and no `From` impl — passing the wrong one is a compile error, not a runtime miss |
| Reviewers assume the separation without a running proof | `realm_plane_tests.rs::neither_middleware_resolves_the_other_planes_session` presents a management session cookie to Realm session resolution and a Realm cookie to management middleware, requires both to fail, and then requires each to accept its own |
| A management User's password is replayed as Realm credentials, or vice versa | Separate credential peppers per plane (`AUTH360_ACCOUNT_CREDENTIAL_PEPPER` / `AUTH360_REALM_CREDENTIAL_PEPPER`) and separate session keys; a test proves the same password stored in both planes produces different hashes |
| CSRF requirements differ between planes but a shared code path applies one policy to both | `SessionPolicy::requires_csrf` is `true` for management (first-party cookie console) and `false` for Realm (hosted-login continuation is bound to a server-side interaction handle instead) — set once per plane at construction, not branched per request |

## Cross-boundary references

A row naming a foreign Tenant, Realm, Group, or Client is made structurally
unrepresentable by composite foreign keys, not merely rejected by a handler
check:

| Reference | Constraint |
| --- | --- |
| A management Group's member must belong to the same Tenant as the Group | `group_user_mappings` → `FOREIGN KEY (tenant_id, user_id) REFERENCES tenant_user_mappings(tenant_id, user_id)` |
| A resource-set mapping naming a Client must name that Client's own Realm | `resource_set_resource_mappings` → `FOREIGN KEY (realm_id, client_id) REFERENCES oauth_clients(realm_id, id)` |
| A role mapping's resource set must belong to the same Tenant as the mapping | `user_role_mappings` / `group_role_mappings` → `FOREIGN KEY (tenant_id, resource_set_id) REFERENCES resource_sets(tenant_id, id)` |
| A Realm Group's member, a Client access grant, or a Realm role mapping must belong to the same Realm as the row granting it | every Realm satellite table keys on `realm_users(realm_id, id)` / `realm_groups(realm_id, id)`, e.g. `FOREIGN KEY (realm_id, realm_user_id) REFERENCES realm_users(realm_id, id)` (repeated across sessions, credentials, Group memberships, Client access, and role mappings in `20260817000002_expand_realm_identity.sql`) |
| A role mapped platform-wide must not also carry a Tenant or resource set, and a Tenant-scoped mapping must not carry a Realm | `user_role_mappings`'s `CHECK` enforces the three mutually exclusive shapes described in [`management-authorization.md`](management-authorization.md#mappings) |
| A Realm can have at most one Tenant owner | `tenant_realm_mappings` → `UNIQUE (realm_id)` |

Handler-level checks add non-disclosure on top of this: `require_permission`
and `require_tenant_mapping` (`management_authorization.rs`) answer a caller
with no authority over a Tenant with the same not-found response whether the
Tenant exists or not, and the same pattern holds for a foreign Realm, Client,
or Group addressed by ID (see `management-authorization.md`'s "The decision").
A dedicated test class forces cross-boundary rows with direct SQL (bypassing
the handler entirely) to prove the database itself refuses them — e.g.
`realm_plane_tests.rs`'s cross-Realm insertion tests for Group membership,
session, credential, and identifier rows.

## Replay

| Secret | Storage | Replay control |
| --- | --- | --- |
| Signup verification token, invitation token, recovery token | keyed HMAC-SHA256 digest only (`DigestPurpose::SignupToken` / `InvitationToken` / `RecoveryToken`); the plaintext is never stored | `SecretLifecycle::refusal` checks `consumed_at` **before** `expires_at` — a replayed-and-expired secret is still reported as a replay, because the leak matters more than the clock |
| Session handle | keyed digest, compared with `subtle::ConstantTimeEq` | domain-separated per plane and purpose (`DigestPurpose::Session`); revocation, expiry, or a `security_revision` change ends it (`SessionState::refusal`) |
| OAuth authorization code | keyed digest, consumed under `FOR UPDATE`, session- and PKCE-bound | single-use; a replayed code revokes the entire descendant refresh-token family and returns `invalid_grant` (`oauth.rs`, proven by `authorization_code_refresh_and_replay_are_bound_and_secret_safe`) |
| OAuth refresh token | keyed digest, rotated every use under `FOR UPDATE OF t, f` | replay revokes the whole family (`refresh_families.status='revoked'`); introspection of any token from a revoked family reports `active: false` even if that specific token's own row looks live (`introspecting_a_token_whose_family_was_revoked_returns_inactive`) |
| CSRF token | keyed digest bound to the session | `DigestPurpose::CsrfToken`, required only for management (see above) |

Every purpose above is a distinct `DigestPurpose` variant mixed into the
digest, so a leaked authorization code cannot be replayed as a refresh token
and a management session handle cannot be replayed as a Realm one even if the
raw bytes happened to collide (`every_purpose_is_domain_separated` test).

## Bootstrap secret leakage

`AUTH360_BOOTSTRAP_ADMIN_IDENTIFIER` and `AUTH360_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER`
(`config.rs::bootstrap_credentials_from_env`) accept a direct value or a
`_FILE` variant naming a path to read, never both — `select_input` rejects a
name set two ways as a configuration error before startup proceeds, and an
empty value (direct or file) is rejected the same way. Errors never include
the value or the file path, only the variable name. Startup runs bootstrap
after migrations, under a singleton `bootstrap_state` row locked `FOR UPDATE`
(`bootstrap.rs`), so concurrent replicas serialize rather than racing to
create two first administrators, and a later restart with the same
environment variables still set neither creates a new User nor resets the
existing credential — the row already reads `completed`. See
`architecture.md`'s "Bootstrap" for the full initialization sequence.

## SSR / hydration leakage

The Start server holds the compatible management session in an HttpOnly cookie
(`apps/auth360-web-old/src/server/auth.server.tsx`). API calls and private runtime
configuration remain server-only. Loaders/functions project safe display data;
one-time Client credentials appear only in the explicit transient creation
response, never a loader, persisted browser cache or subsequent SSR response.

- Verification, recovery and hosted login/consent are native server documents,
  without Start hydration scripts. Passwords/link handles required by those
  forms are not copied into hydrated application state.
- Invalid, consumed and expired links use indistinguishable bounded failure
  pages. Logout revokes the API-owned session and clears compatible cookies.
- API-owned secret transport values retain redacted Debug behavior. Generated
  TypeScript types do not authorize exposing secret-bearing responses.
- Production browser checks cover simultaneous identities, delayed context
  switching, permission revocation, browser caches/storage, HTML/function
  responses, clipboard denial and secret canaries. Published assets/maps and
  captured diagnostics are also scanned with synthetic server-only values.
- TLS/runtime checks verify Secure/HttpOnly cookie attributes, exact trusted
  origins, CSRF rejection, missing configuration and request correlation. Normal
  diagnostic logs exclude request credentials and sensitive payloads.

## Final-administrator loss

| Threat | Control |
| --- | --- |
| Revoking the last owner mapping of a Tenant leaves it with no administrator | `tenant_directory.rs`'s revocation path takes the target Tenant's owner mappings `FOR UPDATE` before counting survivors — taken before the count so two concurrent revocations of the last two owners cannot both observe a survivor — and refuses the revocation that would leave zero |
| Revoking a role mapping (direct or Group-derived) that carries the Tenant's only owner authority | `tenant_roles.rs::require_surviving_tenant_owner` locks the mapping's role row `FOR UPDATE` (both the direct `user_role_mappings` and Group-derived `group_role_mappings` shapes) and refuses a revocation that would leave the Tenant with no effective owner |
| A managed deployment loses its only platform operator | Bootstrap's platform-operator mapping is the sole source of platform-scoped authority (9.4); it is not reachable through a Tenant, so ordinary Tenant-scoped revocation flows cannot touch it |

## Residual risks and release limits

Password authentication remains weaker than MFA or passkeys in both planes,
and both planes' authentication throttles are process/database policy rather
than a distributed edge control. Local (`local_dev`) signing is not
production key custody and is rejected outside local environments; management
and Realm session authentication use opaque handles and do not depend on the
signing backend at all.

`realm_oauth_admin.rs` is the Realm-scoped OAuth administration surface — it
creates and manages Clients, resource servers, scopes, redirect URIs,
Client credentials, and signing-key activation, mounted under both the
managed (`/tenants/{tenant_id}/realms/{realm_id}/...`) and standalone
(`/realm/{realm_id}/...`) prefixes with the identical handlers. Every route
is gated by the matching Realm permission — `ConsolePermission::ClientManage`
/ `ClientRead`, `ResourceManage` / `ResourceRead`, and `KeysRotate` — checked
through the same `require_realm_authority` path every other Realm mutation
uses, so nothing here bypasses the authorization kernel described above. A
Client secret is disclosed exactly once at creation and never again — the
credential list and revoke routes both operate on credential metadata only.

Two things are worth naming explicitly so they are not mistaken for gaps in
this document rather than gaps in the product:

- Authorized console operations read activity and list/revoke individual Realm
  User sessions. Both use current management permissions and retain plane-specific
  audit attribution; see [console operations](console-operations.md).
- Production signing and recoverable external credentials use AWS KMS and
  context-bound envelope encryption. No plaintext cache or administrative decrypt
  endpoint exists. KMS outage fails closed; cloud IAM and key-policy verification
  remain deployment responsibilities. See [production custody](production-custody.md).

Expired identity/OAuth records have configurable bounded cleanup, disabled by
default; see the [lifecycle runbook](runbooks/identity-lifecycle.md). Retained audit,
issuance and migration evidence still require capacity planning. Consumed refresh
and code evidence survives the whole lineage validity and retention horizon.
Online introspection observes current lifecycle state; offline JWT validation can
accept a revoked authorization until token expiry. Hiding a UI control never
substitutes for server-side authorization inside the mutation transaction.

## Customer passkeys and emergency recovery

Shared verification enforces exact RP/origin, top-level ceremonies, fresh
challenge, UP/UV, signed user-handle/credential ownership, immutable backup
eligibility and positive counter monotonicity. Server state is bounded and never
accepted from public callers. Every finish conditionally consumes its scoped,
browser/purpose/action/target/revision-bound ceremony in the same transaction as
its audited effect. Security mutations use the existing cross-replica transaction
gate; private keys and biometrics never reach Auth360.

Recovery combines a reserved unspent offline-code verifier with an independent
confirmed existing-email proof. Its capability can only stage a replacement key
and new kit. Final activation retires previous credentials/codes, revokes online
access, queues a non-authorizing notice and requires a fresh passkey assertion.
Password-reset and administrator paths do not substitute for those proofs.
Losing all keys and codes is intentionally not recoverable through email alone.
The [passkey guide](customer-passkeys.md) documents custody, pinned deployment
identity, bounded failure/abandonment and offline-token revocation limits.
