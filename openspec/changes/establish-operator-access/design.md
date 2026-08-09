## Context

See `proposal.md` for motivation and the six delta specs for observable
behavior. The API currently protects the whole `/v1` router with one optional
development bootstrap bearer. It has no human principal, password verifier,
authorization interaction, operator session, refresh family, permission
assignment, or per-handler authorization. Existing OAuth Clients already model
exact redirect URIs, confidential credentials, allowed grants, and realm
ownership; existing signing keys and discovery are realm-scoped.

The admin console is a separate Dioxus BFF. The browser must remain same-origin
with that BFF and must never retain API bearer or refresh credentials. This
change establishes the backend contracts and enforcement prerequisite; the
follow-up console phase owns login presentation, callback cookies, and BFF
credential storage.

## Goals / Non-Goals

**Goals:**

- Add the smallest human-operator identity and authentication model that can
  safely support the console without becoming a general customer identity
  system.
- Implement an interoperable Authorization Code + S256 PKCE backend for one
  configured control realm and confidential console client.
- Make every existing management handler enforce a concrete action and target
  scope using current database state.
- Make session, refresh replay, assignment changes, bootstrap transition, and
  audit attribution revocable and testable.
- Preserve the existing development console during a staged handoff and fail
  closed in production.

**Non-Goals:**

- General User, Service Account, Workload, Agent, Policy, Relationship,
  Delegation, Approval, or external provider models.
- Self-registration, email delivery, password reset, MFA, passkeys, account
  recovery, consent screens, dynamic client registration, device flow,
  introspection, or revocation endpoints for third parties.
- Persisting or browsing access-token plaintext or turning the UI into an
  authorization authority.
- Enabling production console routes in this change; that remains the follow-up
  `add-auth360-admin-console` phase after backend validation.

## Decisions

### 1. Model operators globally and authenticate them through one control realm

Operators are platform principals because one operator can hold platform-wide
or multiple realm assignments. A required `AUTH360_OPERATOR_REALM_ID` selects
the active realm whose issuer, registered confidential console client, and
protocol endpoints authenticate console operators. The resulting management
authorization can cover other assigned realms.

This avoids duplicating one person per realm and gives platform administration
a stable issuer. The selected realm must be active and its configured issuer is
the only source for protocol URLs. Changing it is a reviewed deployment
operation and invalidates outstanding authorization interactions.

Alternative: authenticate independently in every managed realm. Rejected
because platform navigation and cross-realm assignments would require several
simultaneous operator identities and sessions.

### 2. Start with local operator login names and Argon2id password verifiers

`operator_principals` stores an opaque ID, unique normalized login name,
display name, lifecycle, and revision. `operator_credentials` stores a random
salt, Argon2id verifier, parameters, lifecycle metadata, and no recoverable
secret. Login errors are non-enumerating and attempts are bounded per login and
source fingerprint without retaining raw network/device data indefinitely.

Credential creation is limited to first-operator bootstrap in this slice.
Later user administration can add managed operator lifecycle and stronger
authenticators without changing session or authorization ownership.

Alternative: reuse OAuth Client secrets as operator credentials. Rejected
because clients are software registrations, not human principals, and do not
support human lifecycle or interactive authentication semantics.

### 3. Separate browser authorization interaction from login presentation

The protocol plane validates `/oauth2/authorize`, persists a short-lived
interaction bound to client, exact redirect, state digest, requested scopes,
and S256 challenge, then redirects to an allowlisted configured console login
URL with only an opaque interaction handle. The future BFF login route submits
credentials server-to-server to a bounded interaction-authentication endpoint
using the confidential client identity. Successful authentication rotates the
operator session and completes the interaction into a one-time code.

This keeps presentation in Dioxus while the API owns credential verification,
protocol state, and redirects. Interaction handles are hashed at rest,
single-use, expire quickly, and never grant management access by themselves.

Alternative: render a login page from Axum. Rejected because the repository
assigns presentation and browser security to the UI server and would otherwise
create a second frontend surface.

### 4. Use opaque verifier-backed codes and tokens

Authorization codes, access tokens, and refresh tokens are independently
random opaque values. PostgreSQL stores only keyed digests/verifiers plus their
bindings and lifecycle metadata. Code exchange consumes the row atomically.
Refresh exchange rotates the family atomically; replay revokes the family.
Management access-token lookup resolves the current session, client,
operator, and authorization revision on every request.

Opaque management tokens avoid a production signing-backend dependency and
make immediate session and permission revocation straightforward. Only the BFF
retains returned token values; no browser payload or persisted application log
contains them.

Alternative: self-contained JWT management tokens. Rejected for this slice
because current production signing custody is intentionally unavailable and
JWTs complicate immediate revocation and stale-permission handling.

### 5. Persist explicit roles, permissions, and scoped assignments

Stable permission codes are defined in shared transport types and an API-owned
registry. Database tables persist versioned roles, role-permission membership,
operator role assignments, and a nullable realm scope where `NULL` means
platform scope only for roles that allow it. Foreign keys and checks prevent a
realm assignment from referencing another realm's objects.

Built-in roles are seeded idempotently with stable codes and explicit
permission sets. Future-domain permissions can exist in the vocabulary but do
not affect capability discovery and cannot authorize a route that does not
exist. There is no special administrator boolean.

Alternative: hard-code role names in middleware. Rejected because it cannot
compose custom responsibility boundaries or explain effective permissions.

### 6. Map each management route to an action descriptor

The control router authenticates an opaque management token, but authorization
is performed at the handler boundary using an explicit descriptor containing
permission, scope kind, route realm, and target ownership checks. Platform
realm-list/create operations require platform permission; realm-owned reads and
mutations require their corresponding permission in that realm. A small
request extension carries only authenticated identity/session facts, not an
authorization verdict reusable for another target.

Authorization queries resolve current assignments and revision in the same
request. Security mutations re-check inside the transaction before state and
audit commit. Non-disclosure maps unauthorized foreign-realm objects according
to the existing endpoint policy.

Alternative: rely on a single router middleware decision. Rejected because
middleware cannot safely infer every target object and action from route shape.

### 7. Version operator context and invalidate stale authority

A monotonic authorization revision changes whenever roles, permissions,
assignments, operator lifecycle, or bootstrap state changes. Operator context
contains that revision, a session revision, discoverable realm assignments,
effective permissions, and the existing capability revision. Management-token
records bind to these values; a mismatch fails closed and prompts refresh.

The UI may use context for navigation only. Every API action still resolves and
enforces current authority.

### 8. Stage bootstrap retirement without breaking the development console

The migration initially leaves current development bootstrap forwarding
available only when `AUTH360_ENV=development` and an explicit legacy transition
flag is set. A new initialization endpoint accepts the bootstrap credential
only while the bootstrap-state row is incomplete and no operator assignment
exists. It atomically creates the first operator and Platform Administrator
assignment and records audit evidence.

After the follow-up console login phase succeeds, operators disable the legacy
transition flag and mark bootstrap disabled. Production refuses to start with
legacy broad bootstrap enabled. Re-enabling a completed bootstrap state is not
an API operation.

Alternative: remove bootstrap-wide access immediately. Rejected because the
existing console would become unusable before its login/callback phase lands.

### 9. Keep protocol, management, and public discovery surfaces distinct

Public discovery/JWKS, browser authorization/token interactions, bootstrap
initialization, and authenticated `/v1` management routes use separate routers
and middleware. Request/body limits, cache policy, rate limits, and errors are
specific to each surface. Discovery advertises authorization and token
endpoints only when operator access is fully enabled for the selected realm.

### 10. Use forward-only migrations and transactionally consistent audit

Additive tables are introduced before any route is enabled. Uniqueness,
expiry, lookup, and realm-assignment indexes support bounded authentication and
authorization queries. Credential, code, access-token, and refresh-token rows
store only verifiers. Successful credential/session/assignment mutations and
bootstrap completion write allowlisted audit evidence in the same transaction;
denials use a safe bounded event path and never block the correctness of an
already-denied request.

## Risks / Trade-offs

- **[Password authentication is weaker than MFA/passkeys]** → Restrict this
  slice to operators, use Argon2id and rate limits, document the limitation,
  and require a later approved authenticator change before broader identity use.
- **[Opaque token lookup adds a database read per request]** → Index token
  digests, keep tokens short-lived, and optimize only after measurement; the
  immediate revocation semantics are worth the initial cost.
- **[Authorization Code presentation spans API and BFF]** → Use a short-lived
  one-time interaction handle, exact configured login URL, confidential-client
  authentication, and end-to-end redirect/CSRF tests.
- **[Legacy bootstrap overlap creates two authorization paths]** → Permit it
  only in development with an explicit transition flag, make production fail
  closed, record handoff state, and test disablement irreversibility.
- **[Role changes can race mutations]** → Re-check authorization inside security
  mutation transactions and bind tokens/context to authorization revision.
- **[Global operators and realm issuers are different scopes]** → Authenticate
  through one configured control realm and keep every authorization assignment
  explicitly platform- or realm-scoped.
- **[Audit denial volume can be abused]** → Rate-limit authentication/protocol
  failures and store only bounded allowlisted evidence.

## Migration Plan

1. Deploy forward-only operator, protocol-grant, session/token, role,
   assignment, revision, and bootstrap-state tables with all new capabilities
   disabled.
2. Seed stable permission codes and built-in role compositions idempotently;
   validate that no route advertises or accepts operator tokens yet.
3. Configure the control realm, exact console login URL, token/session
   lifetimes, credential pepper/key material, and development-only transition
   flag. Production remains fail-closed.
4. Enable constrained initialization and provision the first operator plus
   Platform Administrator assignment; verify authentication, authorization,
   session revocation, refresh replay defense, audit attribution, and current
   console bootstrap compatibility.
5. Land the follow-up console client registration and BFF login/callback/logout
   phase, then verify a normal operator can complete an audited management
   action.
6. Disable legacy broad bootstrap, mark bootstrap state disabled, and verify the
   old bearer fails while normal operator access remains healthy.
7. Enable authorization/token discovery metadata for the control realm only
   after the full flow passes security and deployment checks.

Rollback before step 6 disables the new routes and leaves additive tables in
place. After bootstrap disablement, rollback must preserve the operator access
path; it must not silently re-enable the former broad bootstrap credential.
