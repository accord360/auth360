# Verification

## Preservation and removal

Removed only apps/auth360-web-old and apps/auth360-api-old after full, hash-verified external copies. Backup: /private/tmp/auth360-retired-apps-20261210-110000. Starting status was exactly one tracked modification: apps/auth360-web-old/Dockerfile; no additional nonignored untracked files were present. The complete backup includes ignored local contents and symlink targets as symlinks. The web/API manifests contain 844/124 entries respectively; both Dockerfile hashes match. status.txt and local.patch preserve the initial state. before/ preserves modified integration files, including the original Rust lockfile and pre-retirement pnpm lock state.

Current Node workspace discovery has nine projects; Cargo has twelve members. Retained Rust dependency versions match the original pinned lock exactly. Shared packages, examples and persistent volumes were retained. No force-clean, commit, push, container/service activation or deployment occurred.

## Current checks

- Offline frozen workspace installation passes.
- Cargo metadata, cargo check --locked --offline --workspace --all-targets, and cargo fmt --all --check pass.
- Both maintained UI typechecks and production builds pass.
- Maintained UI regression suite: 198 tests in 31 files pass.
- Current platform and Customer Identity generated contract drift/coverage pass, including the root contracts:check compatibility entry point.
- OpenAPI reference guards: 3 tests pass; Customer Identity inventory guards: 2 tests pass.
- Offline CI/release gate tests: 14 pass, without rollout.
- Current production browser harness: 20 route renders pass across English/Hindi and Asia/Kolkata/Pacific/Honolulu; native language selection persists after reload, date rollover follows browser zone, and there are no page/hydration errors. Public bundles pass server-configuration scanning. Disposable UI/API processes are stopped in finally blocks.
- Python syntax, focused Ruff lint/format, focused UI lint/format, both UI Dockerfile local COPY source checks, Compose config and git diff --check pass.
- All three in-scope OpenSpec changes pass strict validation.

## Coverage changes and limits

The current browser entry point exercises maintained production UI processes with synthetic API responses, not a live identity provider/database. Native login/consent authority, escaping and form guards retain current unit coverage. Common contract reference guards now exercise both current generated documents. Legacy-only exporter, migration inventory, scope cutover, browser and managed/standalone TLS scripts are preserved under docs/history/legacy-apps/scripts. web-runtime-checks.py delegates to maintained runtime/browser checks; it no longer claims old-image TLS coverage. CI builds only the seven maintained deliverables.

Docker images were not rebuilt; image-level TLS/graceful-shutdown/provider integration was not rerun. Actionlint is not installed. Rust database integration tests were not rerun for this repository-layout change. These are verification limits, not claims that those flows passed. Broader previously paused OpenSpec implementation remains paused.

## Remaining historical references

Archived specs and docs/history intentionally retain former paths. The main platform-foundation legacy preservation requirement is superseded by this change's MODIFIED delta and awaits the normal future spec-sync/archive workflow. Existing paused localization design and prior mail verification are retained as records. Other nonarchived references are explicitly historical Realm descriptions or preserved example/contract snapshots:

- `openspec/changes/internationalize-auth360-ui/design.md`
- `docs/federated-authentication.md`
- `docs/template-guide.md`
- `docs/identity-plane-migration.md`
- `docs/console-operations.md`
- `docs/architecture.md`
- `docs/relay360-mail.md`
- `docs/entity-relationships.md`
- `docs/admin-console.md`
- `docs/threat-model.md`
- `docs/runbooks/development-key-rotation.md`
- `docs/runbooks/identity-lifecycle.md`
- `openspec/changes/relay360-identity-mail/verification.md`
- `docs/design/identity-products-and-control-plane.md`
- `packages/api-client/README.md`
- `docs/management-authorization.md`
- `openspec/specs/platform-foundation/spec.md`
- `apps/examples/basic-example/README.md`
