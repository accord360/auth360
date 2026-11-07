## Context

See proposal.md for the reported failure and scope. The trusted Rust worker stores a deployment's material map in the encrypted `platform_deployment_secrets.protected_config` field, then writes restricted files into its managed-material subdirectory. Existing rows are decrypted and reused on retries. `compose_manifest.py` renders the fixed managed API environment and mounts that directory read-only at `/run/customer`; it currently configures signing and delivery custody but omits vault custody.

The customer API already supports independent local vault encryption. Connected apps deliberately fails closed without it. Managed image IDs are pinned, so enabling the environment alone does not establish compatibility with older deployments.

## Goals / Non-Goals

**Goals:** Integrate with the existing encrypted material store, ownership checks, fencing and fixed Compose template; preserve material across failures and allow an explicit upgrade of the reported existing deployment.

**Non-Goals:** See proposal.md. No customer persistence access from the platform, no API/DTO or database schema changes, and no UI changes are needed. SSR and native credential forms remain unchanged.

## Decisions

1. **Persist before materialization.** Generate an independent 32-byte random base64url `vault-key` through the worker's existing secure randomness source. Add it to the encrypted map and the file allowlist. Under the existing transaction/ownership locking, append a key only if absent; persist the protected map before writing a file or rendering vault configuration. Retry reuses the committed value. Reject malformed existing values and collisions with other key values. Use existing private file ownership and permissions. Reusing signing/session keys would defeat purpose separation; transient environment keys would break restart and recovery.

2. **Render file-based configuration.** A backward-compatible optional boolean `vault` on managed inventory records gates the environment; absent means legacy custody is left disabled. New or reconciled deployments set it only after key persistence. This prevents upgrading one record from enabling missing key files for unrelated legacy records. The managed API environment adds `CUSTOMER_VAULT_BACKEND=local_dev` and `CUSTOMER_VAULT_ENCRYPTION_KEY_FILE=/run/customer/vault-key`; `CUSTOMER_ENVIRONMENT=local` already exists. Compose includes paths, never secret values. Key material remains inside the existing volume and encrypted configuration. The dedicated authentication dependency is outside this renderer's scope.

3. **Upgrade existing installations explicitly.** Add a maintained one-shot operator entry point in the trusted worker composition root, owning preflight, backup, custody and Docker recreation in Rust alongside normal reconciliation. The existing Python Compose renderer remains the single shared template. Require regular workers to be stopped, validate installation/project/deployment ownership, reject in-flight jobs for the target, and verify that pinned customer images support the existing vault contract without changing their pins. Preserve recognized established local custody; reject custom custody with recovery guidance rather than implicitly replacing it. If the target has never had custody, append and persist its new key. Restrict targets to non-retired deployments; skip retired records when upgrading an installation.

4. **Reconcile runtime without changing lifecycle intent.** Preserve a restricted recovery backup of the original encrypted configuration and a non-secret manifest snapshot before modification. Re-render owned templates under the established Compose lock. Recreate only previously running affected API/mail/UI services whose namespace/dependency arrangement requires it, retaining databases and image IDs. For stopped targets, materialize configuration without starting containers. A repeated invocation finishes an interrupted operation using the same persisted key. Never automatically roll back or delete a newly committed key, since connector credentials may already depend on it. Restore configuration snapshots only through a documented operator procedure that retains the encryption material.

5. **Keep provisioning templates consistent.** Any later worker reconciliation must preserve the new custody fields and committed key. Existing deployments that reach the updated worker through normal authorized retry/start may receive the same additive material reconciliation; operator upgrade provides immediate remediation without requiring a data reset. Startup guidance must distinguish rebuilding the worker from repinning customer images, which remains outside scope.

## Risks / Trade-offs

- Partial writes or interrupted upgrades → preserve encrypted committed material as authority, use exclusive private file creation and exact comparison, and test reruns after each persistence boundary.
- Existing untracked manual configuration → detect unsupported configuration and stop for explicit recovery; do not adopt a file-only key silently.
- Older pinned API images → verify compatibility before enabling custody; report the required separate reviewed image upgrade rather than claiming readiness or changing pins.
- Runtime recreation interrupts an active browser flow → document a short customer maintenance window and verify health before resuming workers.
- Key loss makes connector credentials unreadable → extend documented backup/restore coverage to the protected configuration and managed key files, and never rotate keys as part of this change.

## Migration Plan

1. Validate the change in isolated fixtures using the current customer API/UI image contract; build the updated worker.
2. Back up the live installation using the documented procedure and stop regular workers.
3. Run the new one-shot vault upgrade for deployment `50188fac-e791-4de4-9a5e-5543d09adfb8`. Validate ownership, pins, protected config and runtime state before mutation. Preserve unrelated deployments.
4. Check service health and the authenticated Connected apps page, then restart the worker. Keep provider credentials in the product's native administration form.
5. Record validation and the operator command in infra/platform/README.md and link it from customer custody documentation. If rollout fails, retain keys and backups and rerun reconciliation; do not reset volumes or silently restore obsolete custody.
