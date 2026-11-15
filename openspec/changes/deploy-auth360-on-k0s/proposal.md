## Why

Auth360 and its dynamically created isolated Customer Identity servers must run correctly and completely on the existing k0s/Argo CD infrastructure. Today's Docker worker and localhost bootstrap cannot deliver that public deployment safely.

## What Changes

- Add an explicit Kubernetes provisioning backend alongside unchanged local Compose provisioning, reusing durable jobs, authorization, fencing, protected material and lifecycle semantics.
- Provision operator-pinned Customer Identity API/UI/database resources, stable HTTPS endpoints, independent customer console origins, host-only platform cookies, per-deployment credentials, retained storage and enforced network isolation without host Docker access.
- Add OVH KMS signing and authenticated envelope custody, selected explicitly for production, with narrow credentials and independent signing/custody keys. The user selected OVH rather than adding AWS.
- Parameterize public platform/bootstrap origins, SMTP and passkey relying-party configuration. New public examples use `auth360cloud.com`, separate `login`/`login-api` origins and per-deployment `customer` console/API subdomains; `workforce` is reserved only. Preserve adopted endpoints and local identity data, and keep domain authority/live activation unverified. Deliver the platform identity dependency, platform API/UI/worker and Sales Genie as portable Kubernetes workloads following the infrastructure repository's TLS, storage, registry and secret conventions.
- Prepare image publication, reproducible Kustomize context synchronization, Argo CD registration and a gated rollout/preflight runbook. The original proposal authorized preparation only; subsequent explicit operator approvals govern live maintenance and publication.

## Capabilities

### New Capabilities

- `platform-kubernetes-deployment`: Kubernetes-backed dynamic isolated Customer Identity provisioning and retained lifecycle using the platform's existing authority and job model.
- `ovh-kms-custody`: Remote OVH signing and owner-bound secret protection without development fallback.
- `public-platform-delivery`: Public HTTPS platform identity/bootstrap, mail, container delivery, GitOps integration and the single-instance Sales Genie demo.

### Modified Capabilities

None. The local Docker capability remains available and its reset/retention behavior is unchanged. The new backend and public configuration are additive.

## Impact

Auth360 changes affect the trusted worker, runtime configuration, public endpoint projection/contracts/UI links, shared custody adapter, Customer Identity custody selection, platform bootstrap/mail, container build/publication and Kubernetes deployment context. The companion repository is `/Users/akshaypc/Developer/awwwkshay-infra`; it receives only the reviewed portable workload context, environment integration and disabled-by-default rollout registration.

Fresh Kubernetes installations use independent database, secret and RP identities; no existing localhost data/passkeys/Google credentials are migrated or rewritten. Kubernetes resources and runtime keys must be preserved on retry, stop/start and retirement. Production activation requires supplied OVH key references/access credentials, SMTP and approved image digests plus sufficient measured cluster capacity. Existing 4-core/8-GB production nodes are not assumed to have spare capacity. Workforce, high-availability certification and multi-cloud scheduling are out of scope. Live deployment follows the separately authorized maintenance windows and explicit activation gates.

## Approved live-preflight correction — 16 November 2026

The operator selected separate Auth360 backup buckets after a real Barman restore rejected prefix-restricted HeadBucket access. This supersedes the earlier shared-bucket choice. Use an independent bucket for the platform database, dedicated login database and each retained managed custody profile. No FinSnap/Portfolio bucket or data is moved. The Kubernetes configuration must bind every destination explicitly, reject shared buckets and preserve that destination in immutable custody identity; Compose remains unchanged. Correctness takes priority over a demo or delivery deadline.
