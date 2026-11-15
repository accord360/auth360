# Shared-cluster infrastructure integration evidence

Recorded 2026-11-14. This record covers local integration only; it does not certify
the broader runtime implementation or public deployment.

## Implemented boundary

- Exported the Auth360-owned portable source to the actual companion checkout,
  `/Users/akshaypc/Developer/awwwkshay-infra/k8s/argocd/workloads/auth360`.
  The production overlay aliases the cluster context and is included in exact
  portable export checks. Private configuration and secret-generation tools are
  excluded from that export.
- Added a production manual Argo registration and an offline manual Kustomization.
  It tracks `main`, selects the reviewed cluster context, targets the existing
  in-cluster destination, has no automated sync or deletion finalizer, and is
  absent from the automatic root inventory. The static resources span `auth360`
  and `auth360-managed`; worker-created resources are not Argo-managed.
- Set the example platform origin to the subsequently approved `auth360cloud.com` and
  regenerated the public resource render. Dedicated identity UI/API and customer
  API suffix remain separate; existing Portfolio/FinSnap hosts are unchanged.
- Added seven offline renderer/export regression tests, including fail-closed
  missing image pins, explicit boolean approval gates, host/key collisions,
  namespace/RBAC/retention, example reproducibility and non-writing preflight.
  Added offline CI jobs in both repositories.
- Added companion `docs/auth360.md` and linked deployment documentation. It
  describes DNS entries, protected input-secret delivery prerequisites, retained
  bootstrap/OIDC state, and the selected two-VPS-2 expansion. No fake server
  identifiers were added and no existing Terraform, node list, Portfolio/FinSnap
  workload or automatic app inventory was changed.

## Executed successfully

- `python3 infra/kubernetes/test_render.py`: 7 tests passed.
- `python3 infra/kubernetes/sync.py --infra /Users/akshaypc/Developer/awwwkshay-infra --check`:
  exact portable context match.
- `kubectl kustomize infra/kubernetes/overlays/prod` and companion
  `kubectl kustomize k8s/argocd/workloads/auth360/overlays/prod`: successful,
  byte-identical output.
- Companion `kubectl kustomize k8s/argocd/apps` and
  `kubectl kustomize k8s/argocd/apps/manual`: successful offline renders.
- Local structural assertions over 47 exported resources: namespace boundary,
  no Secret values, expected public ingress hosts, manual registration with no
  automated sync/finalizer and absent from the automatic root inventory.
- Parsed changed/new CI workflows and the image-publication workflow as YAML;
  checked relative links in affected documentation.
- `.venv/bin/ruff check --no-cache` and `.venv/bin/ruff format --check` for
  `infra/kubernetes/{render,sync,test_render}.py`: passed (Ruff 0.17.4).
- Python syntax compilation with a temporary writable bytecode-cache location:
  passed for those three scripts.
- `openspec validate deploy-auth360-on-k0s --strict`: passed.
- `git diff --check` in both repositories: passed.
- Companion `terraform -chdir=terraform fmt -check -recursive`: passed.
- Example `python3 infra/kubernetes/render.py --preflight`: expected rejection
  (exit 1) for all eight unpublished image pins, unresolved placeholders,
  unapproved capacity and unverified secret inventory. No external effects.

## Not passed or not performed

- Companion bootstrap Terraform validation was attempted, but cached AWS, Helm
  and Kubernetes providers failed their local plugin/schema handshake. No
  Terraform implementation changed in this integration; do not report validate
  as passed.
- Actionlint is not installed and was not run. YAML parsing is not a substitute
  for that workflow linter.
- Container builds, runtime Rust/frontend/PostgreSQL suites, live Kubernetes
  schema/admission/isolation, KMS/SMTP, DNS/TLS, public browser/provider and
  backup/restore checks were not performed as part of this integration record.
- No push, PR merge, Argo sync, cluster apply, credential read, DNS mutation or
  server purchase occurred.

## Activation inputs

The user revised the choice to two additional VPS-2 servers (4 vCores/8 GB/75 GB NVMe each)
while retaining the two VPS-2 nodes for a small initial demo. Added resources
are 8 vCores/16 GB RAM/150 GB raw disk; planned fleet totals are
16 vCores/32 GB RAM/300 GB raw disk. These are sizing inputs, not measured
allocatable or replicated-storage capacity. The plan is four nodes with the two new
nodes as workers and `controller_count=1`; the control plane remains non-HA.
Use Gravelines/Ubuntu 24.04 to match the fleet. Actual service names, public
IPv4s, OS/SSH access and measured allocatable/storage headroom are still needed.
Also required: published image digests (including PostgreSQL), installation and
independent custody profiles, dedicated mTLS/SMTP/backup/registry credentials,
protected input-secret delivery setup, reviewed DNS additions and rollout
approval. Both capacity and secret-inventory gates remain false.

The user confirms acquisition/dashboard visibility of `auth360cloud.com`.
The approved layout is now reflected in local examples: platform apex,
independent login/login-api hosts and per-deployment customer console/API
namespaces. Actual zone access/authority, records, certificates and activation
remain unchecked; the separate-zone DNS module and preflight approval stay off.
