# Standards and conformance manifest

This manifest records only behavior implemented by the current auth kernel. It
does not claim that Auth360 is yet a usable OAuth authorization server or
OpenID Provider.

## Implemented surface

| Standard/profile | Implemented subset | Test evidence |
| --- | --- | --- |
| RFC 8414 | Issuer-identical metadata discovery for path-based realms; metadata currently contains only `issuer` and `jwks_uri` | `signing_rotation_and_discovery_publish_only_public_state` |
| RFC 7517 JWK | Public P-256 verification keys and JWK Set publication; no private `d` member | key backend and discovery tests |
| JOSE algorithm policy | ES256 is the only admitted signing algorithm; `none` and other algorithms are not representable in the control contract | signing-key tests |
| OAuth Security BCP posture | Exact redirect storage, no wildcards, issuer anchoring, secret redaction, and no advertisement of unavailable endpoints | domain and HTTP tests |

For issuer `https://auth.example/realms/acme`, the RFC 8414 endpoint is:

```text
https://auth.example/.well-known/oauth-authorization-server/realms/acme
```

The published JWK Set remains beneath the issuer:

```text
https://auth.example/realms/acme/jwks.json
```

## Explicitly unsupported

- authorization and token endpoints
- Authorization Code, PKCE, refresh, and Client Credentials processing
- token revocation and introspection
- access and ID token issuance
- OpenID Provider discovery, UserInfo, and logout/session protocols
- DPoP proof processing and token exchange
- production signing through KMS, Vault, or HSM

Metadata MUST omit these capabilities until each implementation change adds its
positive, negative, and conformance tests. OIDC discovery returns not found
rather than publishing a partial provider document.

## Standards tracking

OAuth 2.1 remains draft-oriented in the canonical platform specification.
Finalized RFCs and OpenID Connect specifications control where applicable.
Every protocol change must update this manifest with the supported revision,
advertised metadata, known deviations, and mapped tests.
