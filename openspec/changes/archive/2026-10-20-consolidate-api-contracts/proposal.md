## Why

The React web console consumes generated TypeScript contracts, leaving the Rust shared crate with only the API as a consumer. Consolidating active definitions in the API removes an unnecessary package boundary and obsolete contracts without changing product behavior.

## What Changes

- Move active Rust transport values, permissions, configuration, OAuth/discovery and onboarding types into API-owned contracts modules.
- Remove unused legacy DTOs, identifier wrappers and their obsolete tests; retain active validation, permission mappings, serialization and secret-redaction coverage.
- **BREAKING**: remove the internal `auth360-shared` Cargo package and its Rust import paths. Integration tests import the API-owned definitions.
- Update workspace metadata, tooling and maintained documentation.
- Preserve HTTP behavior, both OpenAPI documents and generated TypeScript. No database, configuration, UI behavior or deployment changes.

## Capabilities

### New Capabilities

None. This is a behavior-preserving refactor; `skip_specs: true` applies.

### Modified Capabilities

None. Existing identity, authorization and protocol requirements remain in force.

## Impact

The API source and integration tests, Cargo workspace/lockfile, formatter exclusions, repository guidance and affected skills change. The basic resource-server example is independent of the shared crate. The web app continues consuming `packages/api-client`; HTTP shapes and schema names must remain unchanged. Archived changes and historical migration records remain historical.
