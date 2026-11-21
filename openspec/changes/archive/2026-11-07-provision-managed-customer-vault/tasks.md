## 1. Durable key material and generated configuration

- [x] 1.1 Load the schema and validation skills before changing persistence queries; extend worker material generation and encrypted-map reconciliation with an independent vault key. Verify real PostgreSQL tests cover fresh deployments, legacy maps, repeated/concurrent reconciliation, purpose separation and unchanged existing credentials.
- [x] 1.2 Add vault material validation, private file creation and recovery to the existing material allowlist. Verify malformed/conflicting material fails closed, file ownership/modes are correct, and interruption after encrypted persistence reuses the same key.
- [x] 1.3 Add file-based vault environment to the managed Compose renderer. Verify focused Python tests cover normal/stopped/retired records, API-only secret mounting, unchanged platform-auth configuration and absence of secret values in manifests.

## 2. Existing deployment upgrade

- [x] 2.1 Add the one-shot operator entry point in the trusted worker, with installation/ownership checks, worker/job exclusion, target validation and pinned API compatibility checks. Verify missing/foreign targets, active workers/jobs, incompatible images and unsupported custom custody leave runtime and protected configuration untouched.
- [x] 2.2 Implement restricted recovery backups, additive key persistence and targeted owned manifest/runtime reconciliation. Verify repeated and interrupted upgrades preserve all keys, data, credentials, image pins, endpoints and lifecycle intent, including stopped/retired records and unrelated deployments.

## 3. Integration and operational verification

- [x] 3.1 Extend isolated provisioning/upgrade fixtures using real PostgreSQL and Docker. Verify two new deployments receive distinct keys, a legacy deployment upgrades without reset, running API/mail/UI recover after recreation, and stopped deployments remain stopped. Never use the live project as a fixture.
- [x] 3.2 Verify an authenticated product administrator can open Connected apps after fresh provisioning and legacy upgrade; confirm provider configuration remains separately required and unauthorized access stays denied. Exercise encrypted connector data across stop/start and an isolated backup/restore without live Google access or real provider secrets.
- [x] 3.3 Run `cargo fmt --all --check`, targeted Rust unit and disposable PostgreSQL tests, relevant Rust clippy checks, Python syntax/Ruff and focused renderer/upgrade checks, and the isolated Docker/browser rehearsal. Validate the OpenSpec change and record exact commands, results and any unavailable prerequisites.

## 4. Documentation and local rollout

- [x] 4.1 Document automatic managed vault custody, the tested operator upgrade command, compatibility preflight, backups, interruption recovery and post-upgrade verification in infra/platform/README.md; link the procedure from customer API and platform adapter READMEs and verify relative links and command arguments.
- [x] 4.2 Build the updated worker and run the reviewed data-preserving upgrade for deployment `f7a73e63-c96d-40d2-bdfa-723ad908581a` after backup and worker quiescence. Verify targeted services are healthy, Connected apps is available through its authenticated native page, unrelated services retain their state, and the regular worker is resumed; report any compatibility prerequisite instead of resetting volumes or changing pins implicitly.
