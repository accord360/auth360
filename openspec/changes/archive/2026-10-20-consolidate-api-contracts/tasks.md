## 1. Consolidate contracts

- [x] 1.1 Inventory active definitions and transitive dependencies; record retained and removed families in the change verification notes.
- [x] 1.2 Move retained code and behavioral tests into focused API contracts modules, update all imports/schema annotations and verify all Rust targets compile.
- [x] 1.3 Remove the shared package, workspace dependency and obsolete formatting exclusions; verify Cargo metadata and the refreshed lockfile contain no shared package.

## 2. Guidance and compatibility

- [x] 2.1 Update maintained README, architecture/development guidance, OpenSpec context and affected skills; verify stale references remain only in historical records or this change's explanation.
- [x] 2.2 Verify managed/standalone OpenAPI and TypeScript remain unchanged using `vp run contracts:check`, and run `uv run scripts/test-api-contracts.py`.

## 3. Integration verification

- [x] 3.1 Run Cargo formatting, workspace Clippy with warnings denied and workspace tests against PostgreSQL; record actual results and retained coverage.
- [x] 3.2 Build the production API container from the reduced workspace and record the result.
- [x] 3.3 Validate this OpenSpec change, review the final diff and record verification evidence and any limitations.
