## Context

See proposal.md for motivation. Only the API and its schema integration tests depend on the Rust shared package. Most handlers already own their DTOs; much of the shared package duplicates retired Account/Workspace and current local contracts. The generated TypeScript package remains the web boundary.

## Goals / Non-Goals

**Goals:** API ownership of active definitions, removal of unused contracts, unchanged HTTP/OpenAPI output, and retained behavioral test coverage.

**Non-Goals:** Database migrations, protocol changes, permission-code changes, UI changes, new dependencies, or deployment.

## Decisions

- Create `auth360_api::contracts` with focused errors, secrets, permissions, Realm configuration, OAuth/discovery and onboarding submodules. Public paths support integration tests; API modules use explicit imports rather than a compatibility `shared` alias. Keep existing handler-local DTOs local.
- Retain definitions reachable from production code, schema annotations, and meaningful integration assertions, plus their transitive dependencies. Preserve permission inventories and role mappings even when individual variants have no direct Rust call site. Remove unreferenced DTO families and wrappers, rather than carrying all six thousand lines into a renamed module.
- Move focused tests for active serialization/defaults, permissions/roles, Realm permission validation and redaction. Remove tests exclusively exercising retired DTOs. Keep SQLx integration assertions against seeded permissions and roles.
- Replace optional Utoipa gates with unconditional metadata on retained schema types. Preserve schema identifiers, references, descriptions and wire encodings. Both committed OpenAPI documents and generated TypeScript are the compatibility baseline; contract drift is a failure to fix, not output to accept.
- Remove the workspace package/dependency and refresh the lockfile without upgrading unrelated dependencies. Update maintained guidance and skills, leaving archived changes and historical migration evidence intact.
- Use `skip_specs: true`: observable requirements do not change. The user approved the implementation plan before this change was scaffolded, authorizing implementation after these artifacts are recorded.

## Risks / Trade-offs

- Module moves may alter inferred schema names or docs → require managed/standalone contract checks against committed artifacts.
- Cleanup may remove a type still needed indirectly → inventory transitive references, compile all targets and run integration tests.
- Removing legacy tests reduces the total count → document retained behavioral coverage and deliberate obsolete removals rather than claiming the old test count.

## Migration Plan

Record the approved plan, consolidate code and tests, remove package metadata, update guidance, then run workspace formatting/Clippy/tests, deterministic contract checks, Python contract tests and the production API container build. No data migration or external rollout is needed; a source revert restores the prior workspace.
