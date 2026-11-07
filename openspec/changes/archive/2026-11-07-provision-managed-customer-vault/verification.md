# Verification evidence

Production upgrade orchestration is implemented in the Rust worker. The existing
Python Compose renderer remains shared with ordinary provisioning; the new
production Python upgrade helper was removed. Python scripts provide isolated
test automation only.

## Passed checks

- `cargo fmt --all --check`.
- `cargo clippy --locked -p auth360-api -p auth360-platform-adapters --all-targets -- -D warnings`.
- `PLATFORM_TEST_DATABASE_URL=postgres://postgres@127.0.0.1:35487/postgres cargo test --locked -p auth360-platform-adapters --lib -- --include-ignored`: six tests passed against a disposable PostgreSQL container. Includes real encrypted-map persistence, concurrent calls, legacy backfill, conflict rejection, snapshot permissions and inventory validation. No application database was used.
- `python3 scripts/test-platform-compose.py`.
- Ruff and ty checks for `infra/platform/compose_manifest.py`, `scripts/test-platform-compose.py`, `scripts/test-platform-vault.py` and `scripts/platform-vault-probe.py`.
- `openspec validate provision-managed-customer-vault --strict` and `git diff --check`.
- Updated worker image built successfully using the root Compose worker target.

## Docker and native-form rehearsal

The final Rust-only rehearsal used the existing pre-change worker image to create
legacy deployments in a unique `auth360-vault-*` project. It verified:

- Running and stopped legacy deployments upgrade with unchanged customer image pins.
- Repeated upgrades retain the committed encrypted material.
- Distinct deployment keys, purpose separation and private file permissions.
- Authenticated native sign-in and Connected apps rendering, unauthorized denial,
  and write-only fixture connector-secret storage.
- An isolated customer database restore matched the original schema and row
  fingerprints, including encrypted connector data.
- Removing a vault key file and rerunning the upgrade recovers it from encrypted
  configuration; the native Connected apps probe still succeeds.
- Regular workers exclude the upgrade command.
- A fresh deployment reaches ready, and the first upgraded deployment survives
  stop/start with the authenticated Connected apps probe still succeeding.

The final rehearsal was interrupted by KeyboardInterrupt while waiting for the
second deployment's final restart. Its cleanup then detected that unrelated
containers had disappeared concurrently. Therefore the final rehearsal as a whole
is **not recorded as passing**. Earlier complete rehearsals passed before the
production orchestration was moved from Python into Rust. A complete uninterrupted
Rust-only rehearsal remains required before closing all implementation tasks.

## Live rollout

No live vault upgrade has been applied. The regular worker was briefly stopped to
prepare a backup, but the backup failed because the main PostgreSQL container was
no longer running. No successful backup is claimed. Read-only inspection found
the original named data volumes still present; main-stack containers were removed
and recreated concurrently, and the disposable test PostgreSQL container also
disappeared. Runtime changes require coordination with the ongoing Docker work.


## Completion run — 2026-11-07

This run supersedes the earlier interrupted-rehearsal and unavailable-backup
status above. The user approved replacing the missing original rollout target
with current deployment `f7a73e63-c96d-40d2-bdfa-723ad908581a`.

Fresh checks passed:

- `cargo fmt --all --check`.
- `cargo test --locked -p auth360-platform-adapters --lib`: five passed, one explicitly ignored.
- The same command with `-- --include-ignored` and `PLATFORM_TEST_DATABASE_URL`
  pointing to a newly created disposable PostgreSQL container: all six passed,
  no ignored tests. The disposable database container was removed afterward.
- `cargo clippy --locked -p auth360-api -p auth360-platform-adapters --all-targets -- -D warnings`.
- `python3 scripts/test-platform-compose.py`.
- Python AST syntax checks, `uvx ruff check`, `uvx ruff format --check`, and
  `uvx ty check` for the renderer, Compose tests, vault rehearsal and native probe.
- `openspec validate provision-managed-customer-vault --strict` and `git diff --check`.
- `docker compose --profile apps build platform-worker`.
- `AUTH360_LEGACY_WORKER_IMAGE=sha256:e0666c2078f6c954eb849d8a7d62053e008907f2b5a93e33258e7a5975510ce2 uv run scripts/test-platform-vault.py` completed successfully.
  It covers missing targets, queued jobs, foreign installation/workspace metadata
  and custom custody rejection without protected-map, manifest or container changes;
  repeated running/stopped legacy upgrades; authenticated native Connected apps;
  unauthorized denial; encrypted connector storage; isolated database restore;
  private independent keys; recovery of a deleted key file; worker exclusion;
  two fresh deployments with distinct keys; native fresh-deployment verification;
  and stop/start recovery. Cleanup completed with unrelated container IDs retained.

An initial attempt using the macOS system Python 3.9 failed in the restore helper
because that interpreter lacks `zip(strict=True)`. The successful run used the
documented `uv run` command (Python 3.14). No application change was required.

### Live backup and rollout

Application writers were stopped for logical dumps of the shared platform/auth
and target customer databases. Restricted, encrypted backups outside the repo
include those dumps, cluster roles, platform configuration/encryption custody,
managed material, authentication custody, database role custody, route inventory
and root Compose files. Every artifact was decrypted and its SHA-256 compared
with the original before proceeding. Encryption key files have mode 0600 and
backup directories mode 0700. The exact private backup path is retained locally
in `/private/tmp/auth360-current-backup-path`; it contains no backup secrets.

After writers resumed, mail sidecars needed restart to rejoin their API network
namespaces. Both APIs then reported ready. The regular worker remained quiesced.

`docker compose --profile apps run --rm --no-deps platform-worker upgrade-vault f7a73e63-c96d-40d2-bdfa-723ad908581a`
completed successfully. This target already had managed vault custody; the command
preserved it. Post-upgrade checks confirmed unchanged encrypted protected
configuration, every managed material file fingerprint, customer image pins and
unrelated container identities/images. All target API/mail/UI/database and
platform application services report healthy.

The user opened the live Connected apps page through their existing product
administrator login. A fresh Chrome screen capture verified the authenticated
Finsnap Connected apps route, the normal "No connected apps yet" empty state and
"Add connected app" action, with no missing-custody or page-unavailable error.
No live password was retrieved, reset or synthesized. The regular worker had
already been resumed with `docker compose --profile apps up -d --no-deps
--no-build platform-worker` and its Docker healthcheck reached healthy before
the final screen verification.
The authenticated live-page confirmation completes task 4.2. All ten tasks
are complete. Both delta requirements and their scenarios were synchronized to
`openspec/specs/platform-local-provisioning/spec.md` and compared against the
delta before archiving. `openspec validate --specs` passed all 64 main specs,
and strict validation of this change passed. The change was then archived with
`openspec archive provision-managed-customer-vault --skip-specs --yes` because
the specifications were already synchronized. `openspec list` reports no active
changes. No changes were pushed during verification.
