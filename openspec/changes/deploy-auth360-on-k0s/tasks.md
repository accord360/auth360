## 1. Production OVH custody

- [x] 1.1 Implement a bounded injectable OVH KMS transport and signer/envelope adapter; verify real ES256 signatures and context-bound round trips with fixtures plus invalid-key, inactive/extractable-key, tampering, wrong-context, response-size, timeout and redacted-failure tests.
- [x] 1.2 Add explicit Customer Identity OVH signing/vault configuration with independent allowlisted keys and mounted credentials; verify production startup/validation, readiness failures and unchanged AWS/local behavior.
- [x] 1.3 Document exact OVH key/profile and credential requirements from primary provider contracts; verify all configured operations, references and permissions against fixtures and record live checks as pending until authorized.

## 2. Durable backend and public identity

- [x] 2.1 Add a forward platform migration for installation backend configuration, retained custody-profile reservations and immutable deployment public identity; verify existing Compose upgrade preservation, idempotency, quota/profile races and rollback using disposable PostgreSQL databases.
- [x] 2.2 Wire trusted runtime configuration and deployment admission/projection under existing permissions; verify unsupported inputs/backend drift, foreign/missing parity and authority withdrawal before effects.
- [x] 2.3 Export endpoint/backend contracts and update SSR server-owned console links without reconstructing localhost URLs; verify generated contract checks, forbidden/read-failure UI cases and local compatibility.

## 3. Kubernetes dynamic provisioning

- [x] 3.1 Add the in-cluster Kubernetes client/backend using bounded TLS transport and no Docker dependency; verify namespaced access, resourceVersion/fence conflict, foreign ownership, retry/outage and lease-loss behavior with a controlled API fixture.
- [x] 3.2 Generate independent CloudNativePG/database credentials, API/UI Services/Deployments, HTTPS ingress, retained material/storage and per-deployment network/resource controls; verify manifests, immutable image policy, ownership and denied cross-product access with render/policy tests and an isolated cluster if available.
- [x] 3.3 Implement truthful create/retry/readiness/observation and stop/start/retire reconciliation using existing jobs; verify partial writes, crashes, stale workers, missing resources, unchanged secrets/endpoints and no Secret/PVC purge authority.
- [x] 3.4 Preserve Compose worker behavior and maintenance commands; run its existing ownership/lifecycle regressions and verify current main runtime is untouched.

## 4. Public platform and Sales Genie runtime

- [x] 4.1 Parameterize dedicated platform identity/bootstrap origins, callback, signer reference and persistent generated OIDC material for Kubernetes; verify first/repeated bootstrap, ambiguous issuance and configuration drift without credential rotation.
- [x] 4.2 Add explicit production platform SMTP using existing TLS credential/configuration patterns; verify local capture compatibility, bounded retries/outages and no secret/body leakage.
- [x] 4.3 Deliver static Kubernetes platform identity/API/UI/worker and one-replica Sales Genie resources with ordered startup, private credentials, persistent database/journal and existing TLS/storage/secret conventions; verify rendered namespace/RBAC/network/PVC/resource/probe contracts.
- [x] 4.4 Provide configurable public hostnames with independent per-deployment customer UI origins and host-prefixed production platform cookies and Google/application setup instructions; verify no localhost public metadata/callback/RP values in cluster renders and preserve existing local data and provider registrations.

## 5. Release and companion infrastructure

- [x] 5.1 Add Linux image publication and immutable release-pin/preflight validation plus a deterministic portable-context sync command; verify missing pins/secrets/capacity gates fail without external effects and source/export trees match.
- [x] 5.2 Integrate the reviewed workload context and manual-sync Argo application into awwwkshay-infra using current environment conventions; verify Kustomize renders, no changes to existing workload hosts, no secret values and no automatic Auth360 rollout.
- [x] 5.3 Document OVH profiles, SMTP/registry secret delivery, CNPG/Longhorn backup/restore, resource budget and the exact ordered rollout/rollback; verify relative links and commands and distinguish required credentials/capacity from code readiness.

## 6. Integrated acceptance

- [x] 6.1 Run Rust fmt/clippy/tests/rustdoc and focused real PostgreSQL races for changed boundaries; record executed commands and environment-gated suites accurately.
- [x] 6.2 Run frontend formatting/lint/type/unit/build and generated contract checks plus affected production browser journeys; verify SSR/cookie/CSRF/passkey/OAuth compatibility using disposable identities only.
- [x] 6.3 Run manifest/schema/policy/render and controlled Kubernetes reconciliation acceptance; record real cluster checks only when performed and keep unavailable checks explicit.
- [x] 6.4 Reconcile all scenarios/tasks, run strict OpenSpec and diff/link/secret-boundary checks in both repositories, and deliver a concrete review/rollout report without push, live sync, DNS, KMS or infrastructure mutations.

## 7. Approved dedicated backup bucket correction

- [x] 7.1 Bind each managed profile's explicit backup destination into worker validation, manifests and immutable custody identity; reject malformed/missing or duplicate buckets and preserve Compose behavior.
- [x] 7.2 Render distinct platform/login/profile destinations, update examples/runbooks and regenerate portable artifacts without external effects.
- [x] 7.3 Add regressions for missing/shared/malformed destinations, two-profile rendering, destination drift and CNPG version-tagged immutable image pins; run focused tests, formatting, Clippy, export checks and strict specification validation.
- [ ] 7.4 Declare dedicated buckets through infrastructure dev → qa → main, verify own-bucket HeadBucket/native backup/restore and denied cross-bucket access, then update secret delivery and immutable release references.

- [x] 7.5 Exclude disabled optional example resources and image/credential dependencies from Auth360-only releases; verify core-only rendering/publication and preserved explicit opt-in behavior.
