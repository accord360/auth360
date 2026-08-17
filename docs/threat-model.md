# Auth kernel threat model

## Protected assets

- realm issuers and security configuration
- OAuth client registrations and credential verifiers
- redirect URIs, resource audiences, and scopes
- signing private keys and lifecycle state
- Account identity, identifiers, password verifiers, and session handles
- Workspace membership, role assignments, resource sets, and grants
- audit lineage

## Trust boundaries

- administrator to `/v1` management plane
- anonymous caller to the public `/account/*` plane
- public standards client to metadata/JWKS protocol plane
- API process to PostgreSQL and key custody
- one Workspace to every other Workspace
- one realm to every other realm
- administrator browser to the Dioxus same-origin BFF
- Dioxus BFF to the management API

## Initial threats and controls

| Threat | Control |
| --- | --- |
| Unauthenticated trust-root mutation | The `/v1` router is mounted only when both control and unified identity are enabled, and every request must resolve an active Account session |
| Account password disclosure/cracking | API-private Argon2id with random salt and a deployment pepper; secret-redacting requests; metadata-only responses; bounded Argon2 concurrency |
| Authentication enumeration or stuffing | Generic wrong/unknown failures, a peppered dummy hash so an unknown Account costs the same as a wrong password, per-email attempt buckets, no raw identifier telemetry labels |
| Session theft or fixation | Authentication mints an unrelated random handle and stores only a keyed verifier; resolution rechecks the active Account, Workspace User, and current authorization revision on every request |
| Privilege escalation through role composition | A custom role may carry only permissions the composer already holds, checked inside the mutation transaction; every refusal is identical so the failure cannot enumerate missing authority |
| Privilege escalation through set widening | Editing a resource set requires role administration at Workspace scope, not over what the set covers; the built-in "Entire workspace" set is immutable |
| Stale privilege after revocation | Permissions are read from the database per request, never carried in the credential; any role, set, grant, or membership change advances `authorization_state.revision` and older contexts fail closed |
| Cross-site logout/mutation | Same-origin/Fetch Metadata checks protect cookie-authenticated POST routes; cookies are HttpOnly, SameSite, bounded, and Secure outside loopback development |
| Cross-Workspace privilege | Composite foreign keys make a foreign member, binding, or assignment unrepresentable rather than merely rejected; Workspace-owned routes compare against the session's selected Workspace and return non-disclosing not-found |
| Authorization-header disclosure | Header is marked sensitive before tracing; secret wrappers redact debug output |
| Realm boundary bypass | Realm-filtered queries, composite same-realm foreign keys, and non-enumerating errors |
| Identifier race or enumeration | Database uniqueness over the active normalized identifier; deterministic API-owned normalization; foreign IDs and conflicts are not disclosed |
| Management/application authority confusion | Management permission codes and OAuth scopes are separate vocabularies; a Client assignment confers no management authority and a role confers no application access |
| Host-header issuer poisoning | Discovery derives public URIs from the stored issuer |
| Redirect wildcard/normalization bypass | Exact values are stored; wildcards, fragments, userinfo, and unsupported schemes are rejected |
| Client-secret database disclosure | Secrets are returned once; only versioned keyed-HMAC verification material is stored |
| Private signing-key disclosure | APIs expose public JWK only; development keys are AES-256-GCM encrypted under separate configuration |
| Insecure production fallback | Local signing is rejected outside development/test and missing custody fails closed |
| Key-rotation verification outage | Prior active keys remain retiring and published through their verification windows |
| Audit omission or leakage | Mutation and allowlisted audit event share a transaction; rows are append-only and omit secret fields |
| Session handle exposed to browser script | Only the server-feature BFF reads it, from an HttpOnly cookie; server-function arguments/results, SSR state, URLs, raw views, and browser storage exclude it |
| Cross-site management mutation | Same-origin and Fetch Metadata checks reject unsafe cross-site server-function requests; authenticated responses use `no-store` |
| Accidental cross-realm mutation | Typed realm-owned routes, realm predicates, stale-response ownership checks, and explicit dirty-form realm-switch confirmation |
| Client secret retained after creation | The API returns plaintext once; the UI keeps it only in ephemeral memory until acknowledgement and later views expose metadata only |
| Browser becomes policy authority | Capability gating controls presentation only; unavailable domains stay absent and all management enforcement remains server-side |
| Audit explanation ambiguity | Known events use deterministic structured renderers and unknown events use a neutral fallback with raw evidence available |

## Residual risks and release limits

Account passwords remain weaker than MFA or passkeys, and the current
authentication throttle is process/database policy rather than a distributed
edge control. Local signing is not production key custody; management access
uses opaque handles and therefore does not depend on that signing fallback.

Server-side sessions, resource-set-scoped assignments, revision invalidation,
and transaction-time enforcement exist. Residual risks include password
authentication without MFA, deployment compromise of the session and pepper
keys, and database growth from expired session and signup verifiers until
operational cleanup is added. Hiding a control in the UI is never accepted as
enforcement.

Two gaps are structural rather than residual, and are named here so they are not
mistaken for controls:

- **No OAuth issuance path exists.** There is no `/authorize` or `/token`, so
  the authorization-code, PKCE, and refresh-rotation controls that earlier
  revisions of this document listed no longer describe running code. Registered
  redirect URIs, scopes, and client credential verifiers are administered but
  never exercised in a token flow. Reintroducing issuance requires re-deriving
  those controls, not assuming them — plus parser fuzzing and external
  conformance suites for each added feature.
- **Group membership confers no management authority.**
  `workspace_group_role_assignments` exists but is unread, so a deployment
  cannot rely on Group-based administration being enforced — or being denied by
  design. Until the resolver reads it, treat any documentation implying
  Group-scoped management as unimplemented.
