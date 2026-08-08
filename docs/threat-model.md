# Auth kernel threat model

## Protected assets

- realm issuers and security configuration
- OAuth client registrations and credential verifiers
- redirect URIs, resource audiences, and scopes
- signing private keys and lifecycle state
- audit lineage

## Trust boundaries

- administrator to `/v1` control plane
- public standards client to metadata/JWKS protocol plane
- API process to PostgreSQL and key custody
- one realm to every other realm

## Initial threats and controls

| Threat | Control |
| --- | --- |
| Unauthenticated trust-root mutation | Control router is disabled by default and requires constant-time bootstrap bearer verification |
| Authorization-header disclosure | Header is marked sensitive before tracing; secret wrappers redact debug output |
| Realm boundary bypass | Realm-filtered queries, composite same-realm foreign keys, and non-enumerating errors |
| Host-header issuer poisoning | Discovery derives public URIs from the stored issuer |
| Redirect wildcard/normalization bypass | Exact values are stored; wildcards, fragments, userinfo, and unsupported schemes are rejected |
| Client-secret database disclosure | Secrets are returned once; only versioned keyed-HMAC verification material is stored |
| Private signing-key disclosure | APIs expose public JWK only; development keys are AES-256-GCM encrypted under separate configuration |
| Insecure production fallback | Local signing is rejected outside development/test and missing custody fails closed |
| Key-rotation verification outage | Prior active keys remain retiring and published through their verification windows |
| Audit omission or leakage | Mutation and allowlisted audit event share a transaction; rows are append-only and omit secret fields |

## Residual risks and release limits

The bootstrap bearer credential is weaker than privileged identity, step-up,
and fine-grained administrator authorization. Local signing is not production
key custody. Until both are replaced, this kernel is suitable only for
development and controlled internal bootstrapping.

No authentication/token protocol exists yet. Later changes must add parser
fuzzing, JWT negative corpora, replay/race tests, and external conformance suites
alongside the relevant endpoints.
