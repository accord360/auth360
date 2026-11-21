# Auth360 source checkpoint — 15 November 2026

The combined Kubernetes, independent customer-origin and security changes are
ready for a local reviewed source commit. This is **not public-launch approval**.
The OpenSpec change remains open. No publication, push, merge, deployment,
production secret delivery or Auth360 DNS activation is included in this step.

## Source and verification

The runtime inputs still match the reviewed source snapshot
`f90f962a65f37ab1ffa91bbed9628795fe51bcd196f2ff4521a11d75215e2284`:
all 440 tracked production Rust/SQL/Cargo/API-Dockerfile inputs were compared
byte-for-byte. The wider application/package comparison found only an API
README documentation difference; its other inputs matched. Later report edits
do not change runtime bytes. Untracked regression tests/reports
were excluded from the earlier image context and are included in this source
checkpoint; they do not enter runtime images as application code.

Fresh checks on 15 November:

- Rust formatting and workspace Clippy (`--locked --workspace --all-targets`,
  warnings denied) passed.
- Focused platform suite, including PostgreSQL, session, Kubernetes admission
  and concurrent security quotas: **18 passed, 0 failed, 0 ignored** against
  randomly created local fixture databases.
- BFF origin/cookie/body-boundary regressions: **18 passed**.
- `vp check`: formatting, lint and type checks passed; separate recursive
  typecheck passed all three UI projects.
- Platform generated-contract coverage/drift check passed.
- Portable renderer/preflight tests: **9 passed**; canonical infra export matches;
  strict OpenSpec and diff checks passed.

The authoritative full run on these same runtime bytes remains yesterday's
**472 passed / 0 failed / 67 ignored**, with supplemental ignored-fixture
coverage explicitly recorded. That full suite and prior production builds,
SSR journeys, Customer Identity database tests and image checks are historical
executions on matching source, not claimed as new runs today. See the
[combined verification](../../openspec/changes/deploy-auth360-on-k0s/verification.md).
Changed workflow YAML was structurally checked; `actionlint` is not installed
locally, so a current actionlint pass is not claimed.

## Image and deployment limits

The reviewed AMD64 Kubernetes API/worker images have zero high/critical entries
in the recorded 14 November scan, without suppressions, with lower-severity
findings retained. These are **local image IDs**, not published immutable release
pins. Native publication CI, fresh release scans/SBOM/provenance and the other
five application/bootstrap images plus PostgreSQL still need exact release
artifact evidence. Do not fabricate digests from a local image ID. See the
[image review](../deployment-image-review-2026-11-14.md) and
[security report](review-2026-11-14.md).

The production cluster was separately recovered on 15 November. Both existing
nodes, Cilium/CoreDNS, FinSnap/Portfolio public health and the FinSnap startup
screen are verified; the new workers are prepared but not joined. Eight existing
Longhorn volumes remain at one running replica despite requesting two, so raw
VPS capacity is not approved replicated capacity. The live cluster still runs
k0s/Kubernetes 1.31.2, Cilium 1.16.5 and Longhorn 1.7.2; supported-version and
maintained-edge migration review remains required. Infrastructure recovery and
the scoped join/network plan are recorded in the companion repository's
`docs/production-recovery-2026-11-15.md`.

Keep DNS authority/TLS, measured capacity, secret inventory, live OVH KMS/SMTP,
network isolation/lifecycle/backup-restore and public passkey/OAuth/provider
acceptance gates open. Workforce remains catalog-only; Sales Genie stays disabled
until its independent registrations and real provider credentials are verified.
The infra repository must bind the resulting source commit to subsequently
published, reviewed manifest digests before any manual production sync.
