## Why

Managed Customer Identity deployments currently omit independent vault custody, so their Connected apps page is unavailable even when provisioning succeeds. Editing the generated Compose override is temporary and does not create durable, recoverable encryption material.

## What Changes

- Generate a separate persistent vault encryption key for each new local managed Customer Identity deployment and supply the supported local vault configuration automatically.
- Preserve the key through retries, worker restarts, deployment stop/start, retirement and supported backup/restore.
- Provide an explicit, repeatable operator upgrade for existing deployments, including the currently affected deployment, without resetting credentials, data, issuers or endpoints. Preserve existing vault custody and fail closed on conflicting material.
- Validate that Connected apps is available after provisioning or upgrade while continuing to require product administrator authority and independently configured provider credentials.
- Non-goals: configuring Google credentials, changing consent/policy or permissions, enabling vault custody in the platform authentication dependency, production KMS provisioning, key rotation, and changing public API contracts.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `platform-local-provisioning`: managed deployments receive durable independent local vault custody and a data-preserving operator upgrade path.

## Impact

- Trusted worker material generation and encrypted protected configuration in `packages/auth360-platform/auth360-platform-adapters/src/provisioner.rs`.
- Generated API environment in `infra/platform/compose_manifest.py`, a maintained operator upgrade command, and deployment recovery documentation.
- Existing protected configuration gains an additive vault-key entry; no schema migration, new dependency, public API, generated contract or UI changes are expected.
- Existing installations retain their image pins. Upgrade must check compatible API images, quiesce regular workers, back up configuration and reconcile only targeted owned resources; stopped and retired deployments must not be started.
- Deployment keys remain inside encrypted platform configuration and the existing restricted managed-material volume; no key value enters Compose configuration, logs, browser state or repository files.
