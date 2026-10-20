# Contract consolidation verification

## Inventory

The only consumers were API modules and the API's identity-plane schema integration test. The basic resource-server example has no shared-package dependency; the web app consumes generated TypeScript.

Retained definitions are grouped into six API-owned contracts modules:

- Errors: API/control envelopes and field errors.
- Secrets: `SecretInput` with identical transport serialization and redacted Debug.
- Permissions: the complete 42-code management vocabulary, canonical/legacy parsing, display metadata, six built-in roles and isolated Realm permission parsing.
- Realm settings: lifecycle, security/TTL defaults, DPoP policy, OAuth application/client/auth-method settings and the configuration input used by domain presets and validation.
- OAuth: protocol error, discovery/JWKS/OIDC metadata, ID-token claims, UserInfo, token revocation and introspection.
- Onboarding: bounded credential-free projections and their nested types.

Removed unreferenced families include legacy Account/Workspace/console-session/capability DTOs, duplicate management/Realm/Tenant request/response models, unused deployment/readiness models, protocol DTO duplicates, identifier wrappers and their scaffolding. Existing handler-local contracts and implementations remain authoritative. The complete permission inventory and meaningful SQLx seed assertions remain; unused DTO tests do not keep obsolete types alive.

Seven permission tests moved intact (three vocabulary/serialization tests, two built-in-role boundary tests and two Realm permission validation tests). Two OAuth/discovery serialization tests and the Realm default test moved intact. Focused tests preserve extended-error defaults and secret transport/redaction, with an additional stored-security-default test. Tests solely for removed DTO families were removed; actual handler, protocol, identity-plane and schema integration coverage remains in the API.

## Results

- `cargo check --offline --workspace --all-targets`: passed.
- Cargo metadata: only `auth360-api` and `auth360-hello-resource-server`; no shared package.
- Lockfile review: only the API dependency edge and shared-package entry removed; no dependency upgrades.

- Retained contracts: 1,338 lines across six focused modules and their module index, with 13 unit tests (previous shared crate: 6,057 lines and 52 tests).
- `cargo fmt --all --check`: passed.
- `cargo clippy --offline --locked --workspace --all-targets -- -D warnings`: passed.
- `vp run contracts:check`: passed; 115/115 managed and 75/75 standalone operations, deterministic exported OpenAPI and generated TypeScript unchanged.
- `uv run scripts/test-api-contracts.py`: 3 tests passed.
- All three updated skills passed `quick_validate.py`.
- Maintained-reference scan: no removed-package paths/imports remain in code, manifests, tooling or current documentation/guidance. Historical changes remain unchanged.

- Production API container: `docker build -f apps/auth360-api/Dockerfile -t auth360-api-contracts-check .` passed, image `1ad5bcf7c257`.
- `openspec validate --specs`: all 32 accepted specifications passed.

- `DATABASE_URL=<isolated PostgreSQL on 55432> cargo test --offline --locked --workspace`: passed, 264 tests (225 API unit tests including 13 contract tests, 33 API integration tests and 6 independent resource-server tests), no failures or ignored tests.
- Final source review: existing handler/domain changes are contract import and schema type-path substitutions; no endpoint logic, database migrations or generated-client edits.
- `git diff --check` and `openspec validate consolidate-api-contracts --strict`: passed.

All eight implementation tasks are complete. No external deployment or archive was performed. Frontend browser journeys were not rerun because neither web source nor HTTP/generated contracts changed. Historical migration evidence and archived change descriptions intentionally retain their original package references.
