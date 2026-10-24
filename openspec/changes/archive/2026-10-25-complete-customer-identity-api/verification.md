# Completion evidence

Validated locally on 2026-10-24. The complete change covers 148 business operations
plus two health operations, schema version 24, and all six capability deltas. This
record describes executed checks; controlled fixtures are not production-provider
certification. No legacy API/UI runtime or migration files were changed.

## Capability review

| Capability | Implemented boundary | Executed evidence |
| --- | --- | --- |
| customer-directory-administration | Independent bootstrap/forced rotation, administrator sessions, invitations/recovery, current directory grants, subset delegation, last-owner protection, offline recovery | PostgreSQL bootstrap/restart/concurrency/audit tests; grant and final-owner tests; actual recovery executable in both container journeys |
| customer-identity-lifecycle | Scoped customers, exact-byte passwords, persistent attempt limits, method-aware sessions, signup/activation/verification, invitations, recovery, first-password enrollment | Core regressions; scoped HTTP and challenge tests; audit rollback; native registration/SMTP activation/login browser journey |
| customer-application-access | Groups/memberships, resources/scopes, roles/mappings, assignments and one transaction-local resolver | Foreign FKs, revisions, disabled state, permission matrix, name reuse and audit tests; HTTP authority preview compared with real issuance |
| customer-authorization-server | Exact client registration/secret rotation, ES256/local and AWS KMS ports, readiness/JWKS, PKCE code/consent, refresh, machine grants, DPoP, introspection/revocation/UserInfo/logout | Independent Python cryptographic RP plus Chromium native-form journey; real PostgreSQL code/refresh races, immutable scope/audience ceilings, proof-key/hash/replay cases and organization binding; local and controlled KMS custody tests |
| customer-organizations-federation | Directory-local organizations/roles/invitations, opt-in organization grants, provider administration, constrained OIDC, explicit link/unlink and external-only sessions | Organization isolation/last-owner/expiry/audit cases; real HTTP independently signed provider fixture through consent/code/refresh/introspection/UserInfo; revoked provider evidence denial, email collision and last-method protection; SSRF/redirect/size/claims tests |
| customer-api-delivery | Complete generated contracts, local Scalar, DB timestamps, atomic audit, SMTP/cleanup workers, safe OTel, independent image/Compose | Contract inventory/drift tests; all-table timestamp/backfill tests; lease/retry/readiness/retention tests; secret-canary telemetry and exporter saturation; real Jaeger trace retrieval; fresh/upgrade container and browser fixtures |

## Checks run and passed

- Scoped `cargo test --locked` for all seven core/customer/server crates, including
  unit/integration/doc tests. The 34 PostgreSQL cases are intentionally ignored by
  the default command and were **also run explicitly**, all passing against
  PostgreSQL 17 on disposable `customer_fixture_*` databases. Two extended cases
  (preview/issuance parity and foreign organization authorization) passed again
  after their final assertions were added. The provider issuer/tenant policy test
  also passed separately after addition.
- Scoped `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`,
  and strict private/public Rustdoc with `RUSTDOCFLAGS='-D warnings -D missing_docs'`.
- `vp run customer-contracts:generate`, `customer-contracts:check` and
  `customer-contracts:coverage`: deterministic OpenAPI/TypeScript output and all
  148 required business operations present. `python3 scripts/test-customer-api-contracts.py`
  passed both inventory-regression tests. New generated public contracts contain
  no Realm vocabulary.
- `customer-foundation-smoke.py`: startup failure/redaction, dependency readiness
  failure/recovery, migration-history refusal and bounded shutdown. The `--jaeger`
  run retrieved the emitted trace from the real local Jaeger service and verified
  trace identity and absence of the secret canary.
- `customer-docs-smoke.py`: Chromium loaded local Scalar assets with external
  requests blocked and sent a same-origin liveness request through Try It.
- `uv run scripts/customer-protocol-smoke.py`: Chromium with JavaScript disabled
  completed registration, real local SMTP activation, native login/consent, code
  exchange, refresh, UserInfo and logout. The independent Python RP verified ES256
  against JWKS plus issuer/audience/nonce/expiry/subject. Tokens stayed in server
  memory; checked HTML/storage contained no password or protocol-token state,
  cookies were HttpOnly, and logout made refresh fail. This fixture is not the
  production customer UI.
- `docker build -f apps/customer-identity-api/Dockerfile -t auth360-customer-completion:local .`
  succeeded (Linux ARM64). `python3 scripts/customer-container-smoke.py` passed
  fresh installation and an exact foundation-schema upgrade. Both used randomly
  named isolated Compose projects/volumes, retained original migration checksum,
  bootstrapped/rotated/login-created a directory, executed offline owner recovery,
  verified its audit and forced rotation, and stopped cleanly. Only the customer
  API and its PostgreSQL service ran in each project. Authentication succeeded
  with the collector deliberately unavailable. Both fixture projects/volumes were removed.
- The current root Compose file validated for apps/app_deps/full/web/full-web/
  standalone/standalone-web/test selections. Existing user edits (including
  commented platform services) were preserved; this check does not imply those
  removed/commented services were started. The new customer profile is in its own file.
- Python Ruff lint/format, affected documentation link resolution, strict OpenSpec
  validation and whitespace checks passed. The diff for legacy API source/migrations,
  web source and `packages/api-client` is empty.

## Operational limits and release prerequisites

No real AWS account/KMS key, Google/Microsoft tenant, external SMTP provider, public
TLS deployment or production rollout was used. KMS context/allowlist/DER/outage
behavior was tested through a controlled port; SMTP and OIDC used local fixtures.
Production operators must exercise their workload IAM, immutable KMS ARNs, SMTP/TLS,
provider registration and restore process with their own infrastructure.

The production customer UI remains a separate product/application. Interactive
capabilities require its compatible configured origin; machine grants do not.
Automatic external enrollment requires a verified upstream email. Providers that
omit that claim can use explicit links to independently established local accounts;
email equality never links accounts. Only advertised supported provider algorithms
and token authentication are accepted.

Online revocation is immediate at the next authorization decision. Offline access
JWT validation can accept an issued token until expiry (at most 15 minutes and
bounded by session expiry); consumers requiring immediate revocation must use the
online path. Audit and identity/grant/challenge metadata are retained, while
transient secret payloads are purged and replay evidence survives active descendants.
The server README documents backup, forward upgrades, operator recovery and retention.

The change is implemented and validated. OpenSpec archival remains a separate step.
