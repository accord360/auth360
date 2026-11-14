## Context

See proposal.md. Root Compose currently generates local Customer Identity stacks and pins local Docker image IDs. The trusted worker already owns durable jobs, two execution lanes, database fencing, encrypted per-deployment configuration and retained lifecycle. The Customer Identity API applies forward migrations, supports file secrets and explicit external signing/envelope ports. The adjacent infrastructure repository uses k0s/containerd, Cilium, Argo CD, ingress-nginx, cert-manager, Longhorn, CloudNativePG, GHCR and OVH Secret Manager through External Secrets Operator.

The user explicitly selected OVH KMS. Existing OKMS metadata in the infrastructure repository is not permission to read or reuse its private access certificates. Runtime credentials must be supplied through the established secret mechanisms. No live effects are authorized.

## Goals / Non-Goals

**Goals:** a complete public investor-demo deployment, including dynamic isolated servers, with reviewable code/manifests/tests and preserved local workflow. Bound cluster privileges and keep credentials out of API/UI execution.

**Non-goals:** replacing k0s, moving existing localhost accounts/passkeys, provisioning Workforce, HA certification, automatic cloud purchases, a general Kubernetes operator or silently weakening production custody.

## Decisions

1. **Backend selection and durable reservations.** Add trusted installation runtime configuration and immutable per-deployment backend/public endpoint/custody-profile metadata via a forward platform migration. Existing rows remain Compose with existing ports. Reuse current creation authorization/idempotency/advisory lock and lifecycle jobs. Kubernetes admission atomically reserves an unused operator-supplied custody profile before external effects. The API receives only non-secret profile IDs; the worker receives the corresponding protected runtime configuration. Profiles remain reserved with retained data, including after retirement; exhausting the configured pool is a truthful quota error. This permits dynamic workload creation with independently scoped remote keys without granting the runtime broad OVH key/account administration. Operators add profiles explicitly for additional servers.

2. **Kubernetes worker and ownership.** Add a Kubernetes backend in platform adapters, retaining the Compose backend. Use in-cluster API credentials/CA with bounded HTTP calls and no Docker dependency/socket. The worker is authorized only in a dedicated managed namespace, never to create namespaces or cluster-scoped objects. Fixed UUID-based names and installation/workspace/deployment labels identify all resources. Check ownership and resourceVersion/fence before writes, recheck the current lease before effects, and never force-adopt or force-delete collisions. API/UI containers have no worker token. The worker cannot delete Secrets or PVCs. Argo owns only the static platform and namespace/RBAC; it does not prune dynamically generated customer resources.

3. **Customer data and networking.** Use independent CloudNativePG clusters in the managed namespace with fixed non-superuser application credentials, retained Longhorn storage and configured backup requirements. API/UI Deployments and Services are non-root, resource-bounded and tokenless. Per-deployment Cilium-enforced NetworkPolicies isolate DB/API/UI, permit only intended ingress/control-plane traffic and bounded required external HTTPS/SMTP/DNS; exclude metadata/private destinations from general Internet access. Stop scales serving workloads/database down using supported controls; retirement removes owned serving resources and preserves database/Secret/PVC recovery state. No namespace deletion or owner reference may garbage-collect retained credentials/storage.

4. **Public naming and routing.** Use configurable demo-only hostnames under awwwkshay.com; do not reuse existing portfolio/FinSnap hosts. One public platform host serves its UI and deployment-prefixed customer UIs; separate public hosts serve the dedicated identity UI/API and Sales Genie. Managed APIs receive deterministic per-deployment subdomains under the configured demo suffix, requiring one explicit wildcard DNS record. cert-manager issues individual host certificates through the established ingress class; no wildcard certificate is assumed. Persist endpoints/RP before adoption. API issuer and UI origin/base path remain distinct. Product/backend calls use private service DNS, not public loopback ports. Public endpoint fields replace UI reconstruction from diagnostic ports.

5. **OVH KMS adapter.** Implement the existing signer/envelope ports with a narrow injectable OVH data-plane transport. Use explicit regional HTTPS endpoint, domain UUID, immutable key UUID allowlists and mounted dedicated mTLS identity or an explicitly supported token mode. Validate active non-extractable P-256 metadata/public JWK, accept only documented ES256 signatures and verify returned signatures locally. Bind envelope context to the existing canonical owner context; bound requests/responses and use versioned envelopes so AWS/local records cannot be misinterpreted. No remote key create/delete/import or trace of plaintext. Product production configuration selects `ovh_kms` independently for signing and connected-service custody; wrapping/vault keys must differ. Existing AWS/local adapters remain supported.

6. **Platform bootstrap and secrets.** Parameterize current bootstrap origins, callback and custody key reference while preserving fail-closed ambiguous issuance. Kubernetes bootstrap uses persistent installation secret/config material, with a narrow named-secret publication boundary for generated OIDC configuration. Dedicated platform authentication remains independent from customer products and platform authority. Seed static runtime inputs through OVH External Secrets or the infrastructure CI's protected secret delivery; generated runtime secrets are retained Kubernetes objects, not Git outputs. Do not rely on a shared RWO volume mounted across unrelated nodes. Back up matching databases, generated secret/configuration records and external key identities together.

7. **Mail and Sales Genie.** Make the platform invitation transport explicit and production TLS-capable while preserving local capture defaults only for Compose/local configuration. Product SMTP uses existing TLS/starttls support. Sales Genie is a separate one-replica Deployment with read-only mounted credentials and a retained journal PVC; no fixture/model fallback. Bootstrap public client/connector registration has explicit resumable operator steps, never retrieves stored Google secrets and does not auto-consent.

8. **Release and infrastructure integration.** Auth360 owns the portable Kustomize source plus deterministic sync script; awwwkshay-infra owns its Argo application/environment integration using existing conventions. Publication builds target Linux architecture(s) and produces immutable image digests; rendering/preflight rejects placeholder tags or mismatched profiles. Initial Argo application has no automatic sync. Do not enable it in a way that an incidental push could deploy to saturated current nodes. Capacity, remote KMS/SMTP access, DNS/TLS, real lifecycle/restore and public browser/provider acceptance are explicit rollout gates, not inferred from rendered manifests.

## Risks / Trade-offs

- Shared managed namespace limits worker privileges but requires enforced network policy; preflight must require the cluster CNI/policy prerequisites and test denied cross-deployment traffic.
- Custody profiles are operator-prepared and retained with data, limiting available creations until another profile is supplied. This avoids granting the worker broad remote key administration.
- A single VPS/one-instance database is a demo availability limit. Existing two small production nodes have no assumed headroom; publication/manifests do not authorize scheduling there.
- Controller-created resources and credential persistence require explicit ownership boundaries; failure/restart tests cover partial reconciliation and retention.
- A real OKMS/SMTP/cluster run needs supplied credentials and separate rollout authorization; local fakes validate protocol/failure behavior without claiming live acceptance.

## Migration Plan

1. Add compatible configuration/contracts and forward platform metadata migration; retain existing Compose data/endpoints.
2. Validate OVH custody and Kubernetes reconciliation using deterministic transport fixtures and disposable database/cluster fixtures where available.
3. Build/render the static platform, dynamic customer workloads and Sales Genie, publish only when authorized, then review exact image pins and secret/profile prerequisites.
4. After capacity and rollout approval, seed dedicated secrets/keys, configure demo-only DNS and manually sync ordered infrastructure/bootstrap/application resources.
5. Validate public sign-in/passkeys/mail, create/stop/start/retire, cross-product denial, restart and backup/restore, and actual Google/model journeys with human consent.
6. Roll back only to compatible images; retain database/config/secrets/KMS identities. Do not drop resources or transfer localhost passkeys to a new RP.

## References

- OVH's regional KMS operations: https://docs.ovhcloud.com/en/guides/manage-and-operate/kms/kms-usage
- Existing infrastructure conventions: /Users/akshaypc/Developer/awwwkshay-infra/README.md and k8s/argocd/workloads/{finsnap,portfolio}.
