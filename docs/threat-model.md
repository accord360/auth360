# Auth kernel threat model

## Protected assets

- realm issuers and security configuration
- OAuth client registrations and credential verifiers
- redirect URIs, resource audiences, and scopes
- signing private keys and lifecycle state
- Realm Principal/User identity, identifiers, and password verifiers
- audit lineage

## Trust boundaries

- administrator to `/v1` control plane
- public standards client to metadata/JWKS protocol plane
- API process to PostgreSQL and key custody
- one realm to every other realm
- operator browser to the Dioxus same-origin BFF
- Dioxus BFF to the management API

## Initial threats and controls

| Threat | Control |
| --- | --- |
| Unauthenticated trust-root mutation | Control router is disabled by default and requires constant-time bootstrap bearer verification |
| Permanent broad bootstrap authority | Bootstrap can create only the first operator, is development-transition-only for broad forwarding, and becomes irreversibly disabled |
| Operator password disclosure/cracking | Argon2id with random salt and deployment pepper; bounded login/source fingerprints; non-enumerating throttled errors; no credential logging |
| User password disclosure/cracking | API-private Argon2id with random salt and a separate User pepper; secret-redacting requests; metadata-only responses; bounded password-authentication endpoint with dummy unknown-user verification |
| User authentication enumeration or stuffing | Generic wrong/unknown/cross-Realm failures, Realm/source attempt buckets, bounded Argon2 concurrency, no raw identifier telemetry labels |
| Application User Session theft/fixation | Authentication rotates from a single-use interaction to an unrelated random Session handle, stores only a keyed verifier, uses an HttpOnly/SameSite cookie, revalidates live Realm/Principal/credential state, and supports exact/all revocation |
| Authorization-code interception/replay | Confidential exact Client, exact redirect, unpredictable state, mandatory S256 PKCE, short verifier-only single-use code |
| Refresh-token replay | One-time verifier-backed rotation; replay revokes the complete family atomically |
| Session fixation or stale privilege | Authentication creates an unrelated random session; token lookup checks active operator/session, audience, and current authorization/session revisions |
| Browser cookie theft | Cookie contains only a keyed-verifier handle; vault resolution also requires confidential Client authentication, current operator/Session revisions, and an active server-side record |
| Pending PKCE disclosure or replay | API stores the verifier only as short-lived AES-256-GCM ciphertext bound to the attempt ID; handle/state are verifier-only and completion deletes the attempt before exchange |
| Cross-site logout/mutation | Same-origin/Fetch Metadata checks plus a session-bound CSRF verifier protect cookie-authenticated POST routes; cookies are HttpOnly, SameSite, bounded, and Secure outside loopback development |
| Cross-Realm operator privilege | Explicit permission bundles and platform/Realm assignments; handler action descriptors; transaction-time authorization recheck |
| Authorization-header disclosure | Header is marked sensitive before tracing; secret wrappers redact debug output |
| Realm boundary bypass | Realm-filtered queries, composite same-realm foreign keys, and non-enumerating errors |
| User identifier race or enumeration | Database uniqueness over active normalized identifier within a Realm; deterministic API-owned normalization; foreign-Realm IDs and conflicts are not disclosed |
| Operator/User boundary confusion | Separate tables, credentials, Sessions, lifecycles, and ID namespaces; disabling a Realm User cannot change a control-plane Operator |
| Host-header issuer poisoning | Discovery derives public URIs from the stored issuer |
| Redirect wildcard/normalization bypass | Exact values are stored; wildcards, fragments, userinfo, and unsupported schemes are rejected |
| Client-secret database disclosure | Secrets are returned once; only versioned keyed-HMAC verification material is stored |
| Private signing-key disclosure | APIs expose public JWK only; development keys are AES-256-GCM encrypted under separate configuration |
| Insecure production fallback | Local signing is rejected outside development/test and missing custody fails closed |
| Key-rotation verification outage | Prior active keys remain retiring and published through their verification windows |
| Audit omission or leakage | Mutation and allowlisted audit event share a transaction; rows are append-only and omit secret fields |
| Bootstrap bearer exposed to browser | Only the server-feature BFF reads it; server-function arguments/results, SSR state, URLs, raw views, and browser storage exclude it |
| Cross-site management mutation | Same-origin and Fetch Metadata checks reject unsafe cross-site server-function requests; authenticated responses use `no-store` |
| Accidental cross-realm mutation | Typed realm-owned routes, realm predicates, stale-response ownership checks, and explicit dirty-form realm-switch confirmation |
| Client secret retained after creation | The API returns plaintext once; the UI keeps it only in ephemeral memory until acknowledgement and later views expose metadata only |
| Browser becomes policy authority | Capability gating controls presentation only; unavailable domains stay absent and all management enforcement remains server-side |
| Audit explanation ambiguity | Known events use deterministic structured renderers and unknown events use a neutral fallback with raw evidence available |

## Residual risks and release limits

Local operator passwords remain weaker than MFA or passkeys, and the current
authentication throttle is process/database policy rather than a distributed
edge control. Local signing is not production key custody. Operator access uses
opaque tokens and therefore does not depend on that signing fallback.

The Authorization Code backend, API-owned console vault, secure server-side
Sessions, login/callback/logout cookies, Realm assignments, revision
invalidation, and action-level enforcement now exist. Residual risks include
local password authentication without MFA, deployment compromise of the
confidential Client/vault keys, and database growth from short-lived token
verifiers until operational cleanup is added. Hiding a control in the UI is
never accepted as enforcement. Future protocol expansion still requires parser
fuzzing and external conformance suites for each added feature.
