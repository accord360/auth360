# Container image remediation review — 14 November 2026

## Result and scope

**The rebuilt Kubernetes API and worker scans report zero high and zero critical
findings, with no ignored or suppressed entries.** Both actual `linux/amd64`
images pass isolated runtime, startup and cryptographic checks. Lower-severity
findings remain explicit. This is local artifact verification, not public-release
approval: native CI, other deployable images and live infrastructure/service
acceptance remain open.

No image was published or pushed. No running application, cluster, DNS, OVH KMS,
mail service or existing identity was changed.

## Remediation

- Kubernetes targets now use the official, maintained Debian 13 Distroless CC
  runtime, pinned to index digest
  `sha256:cb87acc574abe719b6e5c547384defa2f7b1f24af9605d3f618cf852495d8be2`.
  The publisher signature, exact Google identity, certificate chain and
  transparency-log claims were verified with Cosign 3.1.4. The temporary Cosign
  download was checked against its official release SHA-256.
- Removed shell, package manager, curl, Docker and their unnecessary dependency
  inventory from these Kubernetes targets. The worker no longer includes the
  API/operator binaries. Recognized packages decreased from 106 to 14.
- Manual publication selects `kubernetes-api` and `kubernetes-worker`. Default
  `api`/`worker` Compose targets retain their required tooling and healthchecks;
  their older runtime is outside this Kubernetes-image remediation claim.
- Replaced the worker shell probe with `auth360-worker --healthcheck`. It reads
  at most six bytes, requires exact `ready` and age below 30 seconds, rejects
  future timestamps and non-regular files, and needs no service credentials.
  Normal startup writes `starting` before telemetry/configuration/database work,
  invalidating any previous process's retained ready heartbeat.
- Approved `auth360cloud.com` endpoints, existing persisted identities/passkey
  RPs, custody and ownership boundaries were preserved. No dependency or schema
  changes were needed for this runtime fix.

The [upstream Distroless documentation](https://github.com/GoogleContainerTools/distroless)
identifies the maintained Debian 13 tags and absence of shells/package managers.
[Debian's support information](https://www.debian.org/releases/trixie/)
describes the stable release lifecycle. Digest updates still require review,
rebuild and rescan; a pin does not automatically receive later security fixes.

## Exact current artifacts

| Artifact | Local tag | Local image/index ID |
| --- | --- | --- |
| Kubernetes worker | `auth360-worker-review:amd64-f90f962a65f3` | `sha256:fa401ce33d5e064429bd5ca8c898c4901e3f26f7efcd937f7a43b0ba02a0c9b0` |
| Platform API | `auth360-api-review:amd64-f90f962a65f3` | `sha256:ed4464b8c084f79bc6f4e3826a8e31d83b82b6c9589bb23ef322d5da505394c3` |

These are local content IDs, **not published registry manifest/release pins**.
Prior `110e1ec25621`, `4dd1aa3fe8c3` and interim runtime builds are historical
checkpoints and are not substituted for the current evidence above.

- Baseline: `7c9302c72f63f23fbcd9b1b861616cb0140f9e4f` plus reviewed working-tree changes.
- Frozen tracked-source archive SHA-256: `f90f962a65f37ab1ffa91bbed9628795fe51bcd196f2ff4521a11d75215e2284`.
- Review recipe SHA-256: `d772654b51e2decf30cad77a11ad30dfcf59f35f5df57dfe8dc91551a678d6bd`.
- Every tracked production Rust/SQL/Cargo input, lockfile and original API
  Dockerfile was compared byte-for-byte against the current checkout. Subsequent
  documentation/results updates do not change those production bytes.
- Only tracked files entered the build context, with private/environment
  metadata excluded. Untracked security tests/reports were excluded from the
  production build and covered separately by checkout test evidence. No real
  credentials were supplied to builders, scanners or test containers.

## Executed image checks

| Check | Result |
| --- | --- |
| Architecture/source | Both `linux/amd64`; labels match the frozen source. |
| Runtime identity/bounds | Configured UID/GID `65532:65532`; actual disposable runs use read-only roots, no network, dropped capabilities and no-new-privileges. |
| Inventory | No shell, package-manager executable, curl, Docker CLI/socket, Kerberos server or minizip executable; CA bundle and non-root account present. |
| Startup | Missing configuration fails nonzero with bounded diagnostics; no fallback/service connection. |
| Actual worker readiness | Nine image cases pass: missing, fresh, stale, future, corrupt/newline, oversized, unavailable, empty, and retained-ready restart with failed initialization. The last leaves `starting` and fails readiness. |
| Focused worker regression | Unit test covers exact freshness boundary, missing/corrupt/future input, directories and symlinks. Passed. |
| Actual amd64 cryptography | Four OVH fixture tests passed in the hardened networkless runtime: real ES256, context/tampering, invalid metadata/sanitized failure, bounded timeout/regional endpoints. No live OVH test implied. |
| Dynamic libraries | Both executables resolve only `libgcc_s`, `libm`, `libc` and the loader. Neither links libstdc++, libgomp or libssl. |

The ARM64 host cross-compiles with native Linux ARM64 Rust 1.96.1 plus GNU
x86-64 tools, preserving the production runtime stages, then runs actual amd64
images under emulation. The earlier emulated C-compiler crash is discarded as a
failed native-recipe attempt. This does not establish that the unmodified
publication recipe passed on native amd64 CI or an OVH node. No live
DB/KMS/SMTP/public authentication readiness is inferred from isolated tests.

## Scan evidence and residuals

Pinned scanner: `aquasec/trivy:0.76.2`, image digest
`sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb`.
Its downloaded advisory database was reused for comparable offline archive
scans. Scanner containers received no Docker socket, project directory or
credentials. No finding was ignored, suppressed or filtered from raw results.

| Raw package/advisory severity | Previous image, each | Remediated image, each |
| --- | ---: | ---: |
| Critical | 1 | 0 |
| High | 105 | 0 |
| Medium | 148 | 39 |
| Low | 152 | 12 |
| Unknown | 5 | 2 |

The new images are recognized as Debian 13.7 with 14 packages. Remaining 53
package/advisory rows represent **35 distinct CVEs**: 24 medium, 9 low and 2
unknown. GCC source advisories repeat across four binary packages. The current
feed reports no fixed version for any remaining row. That is not a clean scan
or blanket statement of safety.

- libstdc++/OpenSSL-specific paths are not dynamically linked by either binary;
  the matching upstream libraries remain in the maintained CC base and their
  raw findings remain visible. This narrows reachability, not the raw count.
- glibc is linked and includes relevant resolver/loader surfaces. Do not waive
  all glibc entries. Review each path against actual deployment inputs, track
  vendor fixes, update the pinned stable runtime and rescan. Mixing unstable
  distribution packages into this base was not used as a shortcut.
- Examples of independently checked upstream status: Debian records the
  [fopen mode-string issue](https://security-tracker.debian.org/tracker/CVE-2026-18374)
  as a minor issue with no stable security update; the
  [libstdc++ heap issue](https://security-tracker.debian.org/tracker/CVE-2026-102010)
  likewise has no stable security update. The
  [OpenSSL CMS issue](https://security-tracker.debian.org/tracker/CVE-2026-107496)
  is still unfixed in the vendor table and requires a specific CMS call path.
  These are examples, not substitute assessments of all 35 residuals.

The previous critical minizip/zlib source-package entry is absent from the new
inventory, rather than suppressed. Historical applicability context remains in
the [security review](security/review-2026-11-14.md).

All residual package/CVE/version entries and vendor links are in the
[machine-readable summary](security/image-review-summary-2026-11-14.json).
Raw local reports:
`/private/tmp/auth360-image-review-scan-worker-f90f962a65f3.json` and
`/private/tmp/auth360-image-review-scan-api-f90f962a65f3.json`.
Runtime/build metadata is `/private/tmp/auth360-image-review-results-f90f962a65f3.json`;
crypto output is `/private/tmp/auth360-remediated-crypto-test.log`.
These diagnostics are not published release attestations.

## Remaining activation gates

- Native amd64 CI build/attestation, immutable published release pins, and exact
  image evidence for the other five release components. Compose images are not
  covered by the two remediated Kubernetes-image scans.
- Review/track residual advisories and the separate application dependency audit.
- Actual supported Kubernetes/k0s, Cilium, CNPG and maintained ingress inventory,
  staged shared-platform upgrades, and measured node/storage capacity.
- Independent live OVH custody checks, TLS SMTP, registry/backup credentials,
  verified DNS authority/records/certificates, public OAuth/passkey/mail/provider
  journeys, network-denial/lifecycle checks and matching backup/restore.

Domain acquisition is user-confirmed. Live DNS/TLS and service acceptance remain
unverified. See [deployment verification](../openspec/changes/deploy-auth360-on-k0s/verification.md)
and [security review](security/review-2026-11-14.md) for combined evidence and
pending gates. Nothing here authorizes publication, push or deployment.
