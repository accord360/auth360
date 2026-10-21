# Standards and conformance manifest

This manifest records only behavior implemented by the current auth kernel.
Every Realm that passes `discovery::protocol_issuance_ready` (an active
signing key and at least one fully configured interactive or machine Client)
issues live OAuth 2.1/OIDC traffic; a Realm that has not reached that state
advertises no endpoints rather than a partial document (`discovery.rs`).

## Implemented surface

| Standard/profile | Implemented subset | Test evidence |
| --- | --- | --- |
| RFC 8414 | Full metadata discovery — `authorization_endpoint`, `token_endpoint`, `revocation_endpoint`, `introspection_endpoint`, `jwks_uri`, `response_types_supported`, `grant_types_supported`, `code_challenge_methods_supported`, `token_endpoint_auth_methods_supported`, `response_modes_supported`, `scopes_supported`; every field advertises empty/absent until the Realm is issuance-ready | `discovery.rs` metadata tests |
| RFC 6749 / OAuth 2.1 | Authorization Code grant, refresh token grant, and Client Credentials grant. PKCE (S256) is mandatory on every authorization-code request; exact registered redirect URIs only, no wildcards | `oauth.rs` grant tests |
| RFC 7636 PKCE | S256 `code_challenge_method` only; `plain` is not accepted | `oauth.rs::authorization_code_refresh_and_replay_are_bound_and_secret_safe` and related |
| Refresh token rotation | Opaque refresh tokens rotate on every use; a replayed (already-consumed) refresh token revokes its whole token family | `oauth.rs::authorization_code_refresh_and_replay_are_bound_and_secret_safe` |
| RFC 7009 Token Revocation | `POST /realms/{slug}/oauth/revoke` | `oauth.rs` revocation tests |
| RFC 7662 Token Introspection | `POST /realms/{slug}/oauth/introspect`, authenticated Client only; returns `active: false` for expired, family-revoked, or unrecognized-key tokens rather than an error | `oauth.rs::introspecting_*` tests |
| OpenID Connect Discovery | `GET /realms/{slug}/.well-known/openid-configuration`, gated on the same issuance-readiness as OAuth metadata | `discovery.rs::openid_configuration` tests |
| OpenID Connect Core — UserInfo | `GET /realms/{slug}/oidc/userinfo` | `oauth.rs` userinfo tests |
| RP-Initiated Logout | `GET`/`POST /realms/{slug}/oidc/logout`, redirects only to a registered post-logout URI, never discloses whether a session existed | `oauth.rs::logout_*` tests |
| RFC 9449 DPoP | ES256 proof verification with token-endpoint binding (`htu`/`htm`), enforced when required by the Client, the Realm's DPoP policy, or the target resource server — not a blanket requirement on every Client | `oauth.rs::dpop_proof_requires_an_es256_token_endpoint_binding` and `dpop_required_by_*` tests |
| RFC 7517 JWK | Public P-256 verification keys and JWK Set publication; no private `d` member | key backend and discovery tests |
| JOSE algorithm policy | ES256 is the only admitted signing algorithm for access and ID tokens; `none` and other algorithms are not representable in the control contract | signing-key tests |
| OAuth Security BCP posture | Exact redirect storage, no wildcards, issuer anchoring, secret redaction, and no advertisement of unavailable endpoints | domain and HTTP tests |

For issuer `https://auth.example/realms/acme`, the RFC 8414 endpoint is:

```text
https://auth.example/.well-known/oauth-authorization-server/realms/acme
```

The OpenID Connect discovery document is:

```text
https://auth.example/realms/acme/.well-known/openid-configuration
```

The published JWK Set remains beneath the issuer:

```text
https://auth.example/realms/acme/jwks.json
```

## Explicitly unsupported

- RFC 8693 Token Exchange (no `urn:ietf:params:oauth:grant-type:token-exchange`
  grant type)
- Any grant type beyond Authorization Code, refresh token, and Client
  Credentials (e.g. Device Authorization, implicit, or password grants)
- `plain` PKCE code challenges — S256 only
- Signing algorithms other than ES256 (no RS256, EdDSA, etc.)
- Dynamic Client Registration (RFC 7591) — Clients are created only through
  the management console or its API, never a self-service registration
  endpoint
- Production signing through KMS, Vault, or HSM — the `local_dev` signing
  backend is the only implementation today and is refused outside
  `ENVIRONMENT=local`; see [`deployment.md`](deployment.md#secret-generation-and-rotation)

Metadata MUST omit an endpoint or capability until each implementation change
adds its positive, negative, and conformance tests. A Realm that has not
reached issuance readiness returns not found rather than publishing a partial
provider document.

## Standards tracking

OAuth 2.1 remains draft-oriented in the canonical platform specification.
Finalized RFCs and OpenID Connect specifications control where applicable.
Every protocol change must update this manifest with the supported revision,
advertised metadata, known deviations, and mapped tests.

## Upstream OIDC authentication

Google, tenant-specific Microsoft and custom OIDC providers use Authorization
Code with S256 PKCE and signed ID-token validation through `openidconnect`.
Plane-bound state, nonce, issuer, audience, timing, browser binding and replay
checks are exercised by `federation::tests`; external-only downstream coverage is
`oauth::tests::external_only_oidc_sessions_complete_every_online_token_stage`.
See [supported behavior and limits](federated-authentication.md). Deterministic
fixtures do not constitute live-provider or OpenID Foundation certification.
