# Auth360 on k0s

This is the portable source owned by Auth360. `base/resources.json` is a review
render from `config.example.json` and `release.example.json`. It deliberately has
unpublished digest placeholders. Disabled Sales Genie emits no workload, PVC, Service, Ingress or traffic policy. **Do not sync
this example.** The companion infrastructure application is manual and is not
included in its root application inventory. No command here pushes or deploys by
itself except the explicit live commands in the operator sequence below.

The platform API persists intent, endpoints and custody reservations. Its trusted
worker creates isolated Customer Identity stacks in `auth360-managed` through the
Kubernetes API. Argo owns the static `auth360` workloads, namespace/RBAC/storage;
it never owns or prunes dynamic customer resources. Local Compose remains the
normal development workflow. Existing localhost accounts, RP credentials and
Google configuration are not migration inputs.

PostgreSQL pins require both a numeric version tag and a digest, for example
`ghcr.io/cloudnative-pg/postgresql:17.12@sha256:<digest>`. The digest fixes the
content; CNPG uses the version tag to validate upgrades and rejects a digest-only
PostgreSQL reference. Other published Auth360 references remain digest-pinned.

## Prepare a reviewable release

From the Auth360 root, copy the example configuration outside Git and choose new
installation/profile/key UUIDs. Example IDs are illustrations, not provisioned
OVH keys. Use `auth360cloud.com` for the platform and the separate identity/customer
hostnames shown, or approved alternatives;
never reuse portfolio or FinSnap hosts. Obtain Linux/amd64 image digests from the
manually dispatched **CD** workflow. Leave `propose_deployment=false` for
image publication only; enable `include_examples` only when example images are needed (currently Sales Genie). It only publishes when an operator explicitly runs it.
Combine its `release.json` with a separately verified CNPG-compatible PostgreSQL image digest under `postgres` (the workflow
does not publish PostgreSQL). No secret is a build argument.

```sh
python3 infra/kubernetes/render.py --config /private/config.json --release /private/release.json
kubectl kustomize infra/kubernetes/overlays/prod > /private/rendered.yaml
python3 infra/kubernetes/render.py --config /private/config.json --release /private/release.json --preflight
python3 infra/kubernetes/sync.py --infra /Users/akshaypc/Developer/accord360-infra
python3 infra/kubernetes/sync.py --infra /Users/akshaypc/Developer/accord360-infra --check
```

Rendering and preflight are offline. The approval booleans record operator
verification, not a probe or proof of cluster readiness. Review the resulting
Git diff in both repositories. The checked-in renderer is the source of truth;
never independently edit the exported resources. The export consists only of
README, base and cluster/production overlays. Production deliberately aliases
the reviewed cluster context. Dev/QA Auth360 installations are not configured:
prepare independent installation IDs, custody, storage, secrets and public hosts
before adding an environment, rather than pointing it at this production context. Private config, certificates and generated
secret files must stay outside Git.

## Domain acquisition and activation

The user confirms `auth360cloud.com` is acquired and visible in their OVH
account. The examples now use that approved domain layout. Live DNS-zone
access/authority, records, certificates and routing have not been checked;
`dns_ownership_verified`, capacity and secret-inventory approvals remain false.
The infrastructure's separate-zone DNS module is disabled by default. Do not
activate DNS or overwrite adopted endpoint/RP identities without their review.

## Customer browser-origin isolation

The platform runs at `https://auth360cloud.com`; each new Kubernetes customer
console runs at `https://<deployment-uuid>.customer.auth360cloud.com` with its
persisted `/customer-identity/<deployment-uuid>` path. The deployment's exact
hostname is its passkey RP. Platform `/auth/start` and `/auth/callback` remain on the platform origin and
redirect through the independent login UI at `https://login.auth360cloud.com`,
whose issuer/API host is `https://login-api.auth360cloud.com`. The whole identity
service is never mounted under the platform `/auth` path. Customer APIs use
`https://<deployment-uuid>.api.customer.auth360cloud.com`. The stable UUID is
the deployment label; changing its display name does not rename its public identity.
`<deployment-uuid>.workforce.auth360cloud.com` is reserved only for the future;
Workforce stays unavailable and receives no deployment/DNS resources.
No customer UI shares a browser origin with the platform or another customer.
Production platform session/login/invitation cookies use `__Host-` names,
`Path=/`, Secure and HttpOnly, with no Domain attribute. Legacy unprefixed
production platform cookies are ignored, requiring a fresh sign-in on upgrade.
Local Compose origins/cookie names remain compatible.

The platform hostname must leave room for the UUID and `customer` DNS labels. Add explicit
wildcard DNS for `*.customer.auth360cloud.com` and
`*.api.customer.auth360cloud.com`; do not substitute an apex wildcard for
those explicit DNS plans. A TLS wildcard for `*.auth360cloud.com` cannot secure
these deeper names. cert-manager still issues
individual-host certificates. Previously adopted shared-origin Kubernetes
customer records fail reconciliation and require an explicit identity migration;
never rewrite their persisted origin, keys or RP behind an active database.
When registering Sales Genie, copy its selected customer's new console origin
and signup URL into private configuration along with the API issuer and client.

## OVH custody profiles

Create keys out of band; the runtime has no key administration permission. Each
profile has its own scoped mTLS identity, immutable domain UUID and three distinct
active **non-extractable** service keys:

- EC / KEY_PAIR / P-256, operations sign and verify;
- oct / SECRET_KEY, operations encrypt and decrypt for signing/provider envelopes;
- a different oct / SECRET_KEY for connected-service vault envelopes.

Use an independent profile for platform login and one for each available dynamic
slot. Do not reuse a profile with another retained database. The worker receives
a non-secret profile map plus mounted credentials; the API sees profile UUIDs
only. Creation reserves an unused profile transactionally. Stop and retirement
retain the reservation, database, Secret material and remote keys. Add a new
profile explicitly when the pool is exhausted. Removing a registered profile or
changing adopted origins/backends fails closed.

The implemented OVH data-plane contract uses regional HTTPS
`https://<region>.okms.ovh.net` (or `.ovh.us`),
`/api/{domain}/v1/servicekey/{key}`. GET validates exact metadata/public JWK;
Signing metadata explicitly requests `?format=jwk`; symmetric metadata never
requests key export. POST encrypt/decrypt uses standard-base64 plaintext and
the URL-safe unpadded base64 SHA-256 digest of the complete canonical owner
context (43 characters, within OVH's 64-character limit).
POST `sign?format=raw` uses ES256, `isdigest:true` and
standard-base64 SHA-256, returning a 64-byte raw R||S signature. Returned
signatures are verified locally; private JWK fields are rejected. Envelopes use
an `OVH1` prefix and exact wrapping-key UUID. TLS verification, no redirects,
5-second custody deadlines and bounded bodies apply. Errors do not contain
provider responses or secrets. No AWS ARN validation was weakened.

Primary contracts: [OVH KMS usage](https://docs.ovhcloud.com/en/guides/manage-and-operate/kms/kms-usage)
and [official OVH Go SDK](https://github.com/ovh/okms-sdk-go). Local fixtures prove
protocol/error handling, not real permission grants or regional availability.
Before rollout, validate each supplied identity can get its own key metadata and
sign/encrypt/decrypt, and cannot access another profile or administer keys.

Product settings are `CUSTOMER_SIGNING_BACKEND=ovh_kms`,
`CUSTOMER_VAULT_BACKEND=ovh_kms`, `CUSTOMER_OVH_KMS_ENDPOINT`,
`CUSTOMER_OVH_KMS_DOMAIN`, `CUSTOMER_OVH_KMS_WRAPPING_KEY`,
`CUSTOMER_OVH_KMS_SIGNING_KEYS` (comma-separated immutable UUIDs),
`CUSTOMER_OVH_VAULT_WRAPPING_KEY`, `CUSTOMER_OVH_KMS_CERTIFICATE_FILE` and
`CUSTOMER_OVH_KMS_PRIVATE_KEY_FILE`. Production startup proves signing/envelope
usability, pins remote/public identity and refuses unavailable custody. Key
staging accepts `key_reference`; the old `kms_key_arn` field remains an exclusive
compatibility alias. AWS and explicit local development settings remain valid.

The Auth360-only phase leaves `sales_genie_enabled=false` and creates no Sales Genie resources. Its unfinished
registration fields do not block that phase. Enable it only after registering the
independent customer client/connectors. Enabled Sales Genie inputs are checked by
preflight and the runtime; the renderer then selects exactly one replica.

## Secret delivery and persistence

Use existing infrastructure protected CI secret delivery or OVH External Secrets
Operator's `ovh-secret-manager` store. Supply these **names and keys**, never values
in Git or rendered public artifacts:

| Namespace | Secret | Keys / responsibility |
| --- | --- | --- |
| auth360 and auth360-managed | ghcr-pull-secret | kubernetes.io/dockerconfigjson; registry read only |
| auth360 | auth360-smtp | username, password; authenticated TLS relay |
| auth360 | platform_auth.credentials_secret | tls.crt, tls.key for platform login profile |
| auth360 | each profiles[].credentials_secret | tls.crt, tls.key, individually scoped |
| auth360 | auth360-platform-backup | AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY; platform-only bucket and prefix |
| auth360 | platform_auth.backup_secret | same keys, login-only bucket and prefix |
| auth360-managed | each profiles[].backup_secret | same keys, that retained profile's dedicated bucket and prefix only |
| auth360 | sales-genie-credentials | SALES_GENIE_CLIENT_SECRET, SALES_GENIE_GEMINI_API_KEY |

Runtime-generated installation secrets are separate from ESO. Never have a
refreshing ExternalSecret overwrite bootstrap state or generated OIDC material.
Prepare fresh private material offline with the Python environment containing
`argon2-cffi` (the repository's local bootstrap image also includes it):

```sh
uv run --with argon2-cffi python infra/kubernetes/prepare-secrets.py --config /private/config.json --output /private/auth360-new-installation
```

The command refuses an existing output directory and does not contact Kubernetes.
Back up its five private Secret documents encrypted. `auth360-runtime` holds
independent platform session/encryption/BFF keys; `auth360-login-runtime` holds
independent login-product keys and administrator verifier;
`auth360-bootstrap-inputs` holds initial/operator passwords.
`auth360-bootstrap-state` and `auth360-platform-oidc` start empty with the exact
installation ownership annotation. Bootstrap updates only these two named
Secrets using resourceVersion; persist them in backups after initialization.
Pods use read-only Secret volumes, not a shared RWO configuration volume.

The worker can get/create/update Secrets in the dedicated managed namespace,
but cannot delete Secrets, PVCs, databases, namespaces or cluster resources.
Customer API gets only its profile's material; UI gets only its session key.
Products have no Kubernetes token or Docker socket. The worker image target
`kubernetes-api` and `kubernetes-worker` use the pinned Debian 13 Distroless runtime; neither contains a shell, package manager, curl or Docker CLI. The API uses HTTP probes; worker readiness executes `/usr/local/bin/auth360-worker --healthcheck`, requiring an exact fresh heartbeat without shell commands or service credentials. Restart clears a retained ready heartbeat before initialization. Default Compose targets retain their own tools and healthchecks. Update the pinned upstream runtime digest through review and rebuild/rescan both production targets; a digest pin does not apply future security updates automatically. Restrict node/admin access accordingly.

## Public launch blocker: shared ingress

The shared ingress-nginx controller is retired upstream (March 2026). The existing
chart 4.11.3 also predates critical admission-webhook fixes. A reviewed minimum
chart patch is being prepared in the infrastructure `dev` branch; it does not
restore ongoing upstream security support. Select and validate a maintained
shared ingress solution before public launch. This affects Portfolio/FinSnap
routing and requires a separate reviewed migration, not an incidental app sync.
See the Auth360 security review for exact dependency findings and evidence.

## Capacity, storage and ordered live rollout

Current two 4-vCore/8-GB/75-GB nodes have **no assumed spare capacity**. The selected expansion is two additional VPS-2 servers (4 vCores/8 GB/75 GB NVMe each),
retaining both current VPS-2 nodes for a small initial demo. This adds
8 vCores/16 GB RAM/150 GB raw disk, for planned fleet totals of
16 vCores/32 GB RAM/300 GB raw disk. These totals do not establish schedulable
headroom or usable replicated storage. The two additional VPS-2s are ordered;
service/IP/SSH details are still awaited. The selected location/OS are Gravelines
and Ubuntu 24.04 to match the fleet. The planned four-node cluster keeps one controller+worker
and adds both new services as workers; it is not an HA control plane. Service
names/IPs are still required before changing Terraform or node configuration.
Ordering servers is not evidence of measured capacity. Measure allocatable CPU/memory/disk against
existing workloads, Longhorn replication, CNPG/system overhead, image storage,
backup space, and the number of simultaneously running stacks. The five steady-state platform/login/worker pods and two databases request
700m CPU/1152Mi memory and have 3.5 CPU/3584Mi aggregate limits. Bootstrap adds
100m/128Mi requests and 500m/512Mi limits while running; enabling Sales Genie
adds the same resources plus its 2Gi journal. These exclude CNPG/operator,
Cilium, ingress, Longhorn and backup overhead; each running dynamic stack adds
300m/512Mi requests and up to 1.5 CPU/1.5Gi limits plus replicated 5Gi storage.
Reserve headroom and enforce namespace resource quotas before approval.

Only after separate rollout authorization:

1. Verify sufficient capacity, supported CNPG with declarative hibernation,
   Cilium policy enforcement, ingress-nginx, cert-manager/ClusterIssuer, Longhorn
   with Retain and two replicas, ESO and GHCR access. Confirm the CNPG operator
   namespace is `cnpg-system` and ingress namespace `ingress-nginx`; edit the
   source if the installed conventions differ.
2. Prepare approved image pins/config, scoped KMS and prefix-scoped backup
   credentials, authenticated TLS SMTP (465/tls or 587/starttls), and fresh
   installation secrets. Complete offline preflight and code review.
3. Create only the two static namespaces/RBAC/storage prerequisites, then seed
   the named private Secrets using the infrastructure's protected mechanism.
   Do not seed from the current localhost installation. Keep all generated
   state separate from ESO-managed input credentials.
4. Create explicit DNS for the platform, dedicated login API/UI and Sales Genie,
   plus `*.api.customer.auth360cloud.com` for APIs and
   `*.customer.auth360cloud.com` for isolated customer console origins to ingress.
   Each managed API gets an individual HTTP-01 certificate; no wildcard TLS
   certificate is assumed. Check records do not change existing applications.
5. Add the manual Argo Application from `k8s/argocd/apps/manual/auth360.yaml` in the infrastructure repository only
   after review. It tracks `main`, selects the reviewed `overlays/cluster` context, has no automated
   sync or deletion finalizer, and is excluded from the automatic root inventory.
   See that repository's `docs/auth360.md` for registration, DNS and node-expansion details. Manually sync
   ordered waves: prerequisites, CNPG, login API/UI, bootstrap Job, platform
   API/UI/worker. Never enable automatic prune/self-heal as part of this change.
   The bootstrap Job has no automatic retries: inspect failures, then recreate
   only that Job after recovery; its Secret state is retained. A pending client
   secret issuance with no saved result requires explicit operator recovery.
6. Verify public TLS/discovery, password rotation, signup/verification/mail,
   platform login/logout/callback cancellation, CSRF/cookies and fresh passkey
   enrollment under the new RP. Create two disposable customer stacks and prove
   denied cross-stack DB/API/UI access, then test restart/retry/stop/start/retire.
   Hibernation must complete before stopped/retired is committed.
7. In an independent customer directory register Sales Genie's confidential
   client with exact public callback and post-logout URLs from its README.
   Register Calendar/Gmail connectors, configured scopes and agent allowance,
   using fresh public Google redirect URIs shown by the product UI. Enter new
   secrets through the product's native credential forms; never retrieve stored
   Google secrets or modify the existing localhost registration. Copy only safe
   IDs/issuer/private service DNS into `sales_genie` config and set
   `sales_genie_deployment` to that stack UUID. Re-render/review/manual sync;
   then explicitly set `sales_genie_enabled=true` to run one replica. It is a single process:
   restart retains its operation journal, requires fresh sign-in and does not
   automatically replay pending session work. Observe actual Google consent and
   Gemini use before claiming end-to-end acceptance.
8. Perform matching database/secret/key-identity backup and restore in an isolated
   installation. Only then record public deployment acceptance.

Static `backup_destination` now belongs only to the platform database. Set a
separate required `platform_auth.backup_destination` and a required
`profiles[UUID].backup_destination` for every managed profile. All must use
**different buckets**; different prefixes in the same bucket are rejected.
Dynamic paths use `<profiles[UUID].backup_destination>/<custody-profile UUID>/`,
so credentials can be prepared before a deployment UUID exists. Profiles and
their destinations are never recycled, including after retirement. The worker's
protected JSON has no global backup destination or legacy shared-root fallback;
update old Kubernetes operator configuration explicitly. Compose is unchanged.
Changing an adopted profile destination is custody drift and requires a reviewed
migration, not an implicit relocation.

CNPG uses continuous WAL/base backups with seven-day retention. Its credentials
must allow object operations only for their own destination and required
metadata/listing only for their **own dedicated bucket**. Barman performs
HeadBucket, whose S3 permission is ListBucket without a prefix; granting that on
a shared bucket can expose other workloads' object names. Do not broaden shared
bucket listing to make a native backup pass. Verify own-bucket HeadBucket and
native backup/restore plus cross-bucket denial; generic object probes alone are
insufficient. Separate profiles must not list or read each other's backups. Back up installation UUID/config, profile mapping, generated
bootstrap/OIDC Secrets and the platform database together, plus each product's
matching database/material/remote key identities. Longhorn snapshots alone are
not a substitute for a tested off-node restore.

Rollback means manually selecting compatible immutable images and re-syncing.
Keep databases, Longhorn PVC/PVs, generated Secrets, RP/public identities and OVH
keys. Forward migrations are not undone by image rollback; use a compatible image
or fix forward. Never use namespace deletion, pruning or remote-key destruction
as rollback. CNPG hibernation retains PVCs; retirement deletes owned serving
Deployments/Services/Ingress only. Recover retained data through an explicit
operator restore, not profile reuse.

## Local validation

`python3 infra/kubernetes/test_render.py` covers render/preflight/least privilege
and source reproducibility. `kubectl kustomize infra/kubernetes/overlays/cluster`
is offline. Rust controlled API fixtures cover partial writes, ownership/fences,
retry, retained secrets and lifecycle. Real policy denial, live KMS/SMTP, TLS,
capacity, provider consent/model calls and restore remain rollout gates until
actually performed. See the active OpenSpec verification record in Auth360 for
executed checks and any remaining implementation checks.

Image publication defaults to the six core Auth360 components. The optional
example image requires explicit `include_examples=true`; publishing it does
not authorize its deployment. Core-only releases need no example image pin.

## Relay360 mail alternative

Use `config.relay360.example.json` and an independently provisioned `auth360-relay360` Secret (`service-key`) for all active login, platform invitation and managed customer email. Do not combine its `relay360` object with `smtp`. Exact private `/32` TCP443 egress and secret projections are generated. See the [mail guide](../../docs/relay360-mail.md) for offline validation, release inputs and rollout semantics.

Server allowance adds policy-aware API/worker admission before effects. It does not
free a retained custody profile, backup destination or volume on retirement. Follow
the [account cutover and worker drain procedure](../../docs/platform-server-entitlements.md)
before enabling the policy; this adds no automatic rollout or production activation.
