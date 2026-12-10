# Deployment implementation verification — 14 November 2026

## Decision

The implementation is locally reviewable. **Public launch is blocked.** Local
passes do not establish live OVH, mail, networking, storage or provider acceptance.
The shared platform also requires supported-version inventory and an approved
edge/controller upgrade plan; see [security review](../../../docs/security/review-2026-11-14.md).

Implementation baseline: Auth360 `7c9302c` plus reviewed working-tree security and
verification changes. Infrastructure baseline `2849aba` is on `dev`; no push,
merge, live Argo sync, DNS/KMS mutation or infrastructure purchase occurred.
Existing main local accounts, passkeys, Google configuration and running stacks
were preserved. Disposable test resources were cleaned up; the local worker image
tag was restored after retaining its checked image under a separate test tag.

## Baseline combined checks and domain follow-up

| Boundary | Executed check | Result / limits |
| --- | --- | --- |
| Rust workspace | `cargo test --locked --workspace -- --test-threads=1`, with explicit disposable PostgreSQL fixture URLs | 471 passed, 0 failed, 66 gated tests ignored in this command. |
| Platform gated fixtures | `cargo test --locked -p auth360-platform-adapters --lib --test postgres --test session_lifecycle --test kubernetes_admission --test security_admission -- --include-ignored --test-threads=1` | 17 passed; includes seven of the gated tests. Profiles/quotas, old Compose upgrade, session/HTTP, ownership/fences, partial writes, lease expiry, stop/start/retire and retained secrets. |
| Customer Identity database | `cargo test --locked -p customer-identity-adapters --test postgres -- --ignored --test-threads=1` | 57 passed, 0 failed; fresh random databases, including passkey, OAuth/provider, custody pinning, migration/history and audit isolation. |
| Remaining restricted-schema fixtures | `python3 scripts/test-platform-shared-postgres.py` | Both remaining schema_namespace tests, migration/restart and cleanup passed in a separate random container. All 66 initially gated fixtures have supplemental evidence. |
| Rust static/docs | `cargo fmt --all --check`; `cargo clippy --locked --workspace --all-targets -- -D warnings`; `cargo doc --locked --workspace --no-deps` | Passed on combined source. |
| Frontend | `vp check`, `vp run typecheck`, app test suites | 199 passed: platform 29, Customer Identity 106, legacy 64. The authoritative legacy rerun used one worker. |
| Frontend builds/contracts | Platform and Customer Identity production builds; platform/customer generated contract checks and console catalog refresh | Passed. |
| Production SSR/browser | Production stylesheet smoke; isolated production UI with fake API and fresh headless browser | Persisted public HTTPS links, no BFF-key disclosure and clearing of ready links on read failure passed. No real identity, provider or user browser session was used. |
| Sales Genie | `uv run --package sales-genie pytest apps/examples/sales-genie/tests -q` | 137 passed; private transport is explicitly selected and bound to the public deployment UUID. No real model/provider exchange is implied. |
| Bootstrap/mail | Offline resumable public-bootstrap and production SMTP configuration regressions | First/repeated bootstrap, configuration drift and ambiguous secret issuance fail-closed behavior passed; production TLS settings cannot fall back to local capture. No live SMTP delivery performed. |
| Compose | Pure managed template tests and `scripts/test-platform-worker-recovery.py` | Real disposable recovery/lifecycle rehearsal passed and cleaned up; existing main runtime was not restarted. |
| Kubernetes resources | Offline Kustomize renders in both repositories, source/export byte comparison, nine render/preflight tests | Passed; Auth360 remains excluded from automatic root application inventory and has manual synchronization only. |
| Schema | Kubeconform strict core validation; separate official Kubernetes v1.37.2 / CNPG v1.24.0 / Cilium v1.16.3 schema checks | All 47 static resources structurally validated: 40 core plus 7 custom. No live server/CEL/controller/policy acceptance implied. |
| Workflow/spec/diffs | Workflow YAML structure, strict OpenSpec validation and diff checks | Passed. Image publication is manual only and has not been run. |

Authoritative Rust logs: `/private/tmp/auth360-security-workspace-final.log`,
`/private/tmp/auth360-security-targeted-final.log`,
`/private/tmp/auth360-security-customer-db-final.log`. Additional logs use the
`/private/tmp/auth360-k0s-*` prefix. These are local diagnostic evidence, not
published release artifacts.

Overlapping broad Rust runs and the initial run without the required test URL
were discarded as final evidence. The first schema-container mount yielded no
resources and was discarded; the corrected run validated actual input. The new
metadata table timestamp omission was corrected before the final 57-test pass.

## Final runtime-remediation verification

The authoritative final workspace command on the worker heartbeat-reset source
exited zero: **472 passed, 0 failed, 67 ignored**, across 67 result groups,
including doctests. It used explicit local fixture URLs and
`cargo test --locked --workspace -- --test-threads=2`.
Log: `/private/tmp/auth360-domain-health-workspace-final.log`.
Final `cargo clippy --locked --workspace --all-targets -- -D warnings` also exited
zero: `/private/tmp/auth360-domain-health-clippy-final.log`.
`cargo fmt --all --check` and the focused worker health unit regression pass.

The final current-source focused platform command also exited zero: **18 passed,
0 failed, 0 ignored**, including historical endpoint preservation and new
customer/API host separation. Log:
`/private/tmp/auth360-domain-health-focused-final.log`. The final broad command's
67 ignored tests have explicit targeted coverage: eight platform, the previously
verified 57 Customer Identity database tests, and two restricted-schema tests.
The earlier customer/schema evidence is not presented as a fresh post-healthcheck
run; the health CLI adds no schema or database behavior. Ignored tests are not
represented as executed in the final broad workspace command.

## Image review

Current-domain API/worker images were hardened with the signature-verified,
digest-pinned Debian 13 Distroless runtime. Actual `linux/amd64` images from
tracked snapshot `f90f962a65f37ab1ffa91bbed9628795fe51bcd196f2ff4521a11d75215e2284`
pass non-root, shell/package-manager/curl/Docker-free, read-only/networkless
runtime/startup checks, nine worker heartbeat/restart cases and four real amd64
cryptographic fixtures. The worker binary replaces its former shell readiness
probe and invalidates retained ready heartbeats before initialization.

**Current image scans: zero high and zero critical entries, no suppressions.**
Each recognizes 14 packages, down from 106. Remaining 39 medium, 12 low and two
unknown entries represent 35 distinct CVEs; no fixed version is reported in the
current feed. Dynamic loader checks show no libstdc++/libgomp/libssl linkage;
glibc and libgcc_s remain linked, and residual paths are not blanket waived.
Default Compose images retain their tooling and are outside these two scan claims.

Exact source fingerprint, local IDs, remaining advisories, publisher-signature
checks and cross-build limitations are in the
[image review](../../../docs/deployment-image-review-2026-11-14.md).
These local images supersede prior checkpoints. Native CI, other release
components, publication/release pins and live acceptance remain pending. No
image has been published and no public-release approval is claimed.

## Approved domain follow-up

- New platform/login/API hosts use `auth360cloud.com`, `login.auth360cloud.com`
  and `login-api.auth360cloud.com`. New customer consoles use
  `<UUID>.customer.auth360cloud.com`; APIs use `<UUID>.api.customer.auth360cloud.com`.
  Existing persisted identity and RPs remain unchanged; no new migration needed.
- Initial domain-focused run: 17 passed. Final post-healthcheck platform run:
  18 passed (12 library, 3 admission/upgrade/profile, 1 PostgreSQL lifecycle,
  1 security-cap and 1 session/HTTP). Includes historical-origin preservation.
  Log: `/private/tmp/auth360-domain-health-focused-final.log`.
- Renderer: 9 passed; all 47 static resources pass the official schema helper;
  source/export byte comparison and production/root/manual Kustomize renders pass.
  Shell-free worker readiness is included in the regenerated source/export.
- `vp check` and `vp run typecheck` pass; focused platform boundary tests: 18 passed.
- Infrastructure remains on `dev`. Separate production-only domain DNS module is
  disabled by default; four mocked plan tests and Terraform format/validation
  pass. No provider mutation occurred. Domain acquisition is user-confirmed;
  live zone authority, actual DNS/TLS and measured capacity are unverified.
- Final full Rust/static results on the heartbeat-reset source are recorded above.
  Focused worker health regression and actual image restart/heartbeat tests pass.

## Required public activation evidence

- Actual deployed Kubernetes/k0s, Cilium, CNPG and edge-controller versions and
  support; supported shared-platform upgrades and a maintained ingress solution.
  A prepared ingress-nginx minimum CVE patch does not resolve upstream retirement.
- Approved capacity and headroom, immutable Linux/amd64 release pins, registry and
  prefix-scoped backup credentials; actual DNS/TLS and per-customer subdomains.
- Live independent OVH profile key metadata, real ES256 and contextual envelope
  round trips, denied cross-profile authority and recovery with retained keys.
- Real authenticated TLS SMTP delivery/outage/retry and public verification,
  recovery, signup, OAuth/callback and fresh passkey journeys under the new RPs.
- Real Cilium-denied cross-stack traffic, Kubernetes partial-failure/lease/lifecycle
  behavior, Longhorn/CNPG retention and matching off-node backup/restore.
- Separate Sales Genie public client/connector registrations and credentials,
  actual Google human consent and Gemini exchange; one-replica enablement only
  after registration. Restart retains the journal and requires fresh sign-in.

These are rollout gates, not skipped local checks labeled as passed. Workforce
Identity, automatic rollout and destructive purge remain out of scope.

## 10 December saved-checkout completion audit

Strict validation initially failed on four oversized requirement paragraphs. Their existing normative clauses were redistributed into concise requirements/scenarios without dropping behavior; strict validation now passes. Auth360's controlled tests pass: 14 portable delivery gates, 14 render/policy cases, platform PostgreSQL admission/retention/upgrade cases, full Rust/Clippy and current UI/browser/contract checks.

The former companion path `/Users/akshaypc/Developer/awwwkshay-infra` no longer exists. Its current checkout is `/Users/akshaypc/Developer/accord360-infra`, clean on dev at 610e00e. This pass only read it and ran four mocked backup-policy unit tests (all passed), without network or writes. Dedicated bucket declarations already match in the local dev/qa/main branches and cached remote refs (SHA-256 prefix 9b2d9b07de235f82); that declaration/promotion portion need not be reimplemented.

Task 7.4 remains unchecked: current own-bucket HeadBucket, native Barman backup/isolated restore and foreign-bucket/object denial evidence is still required for platform, login and both managed profiles, followed by verified secret delivery and immutable release references. Companion readiness/handoff docs explicitly retain those gates. No live OVH, S3, Kubernetes, Secret Manager, Git promotion or deployment action was authorized/performed. Existing-app restore evidence is not Auth360 acceptance. Logs: `/private/tmp/auth360-openspec-resume-20261210`.
