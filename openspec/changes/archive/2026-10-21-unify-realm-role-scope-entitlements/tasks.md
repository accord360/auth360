## 1. Migration preparation and stable scope identity

- [x] 1.1 Add preparatory forward-only migrations for Resource Server slugs, Realm-bound Role/scope memberships, grant scope/audience snapshots and per-Realm cutover state; verify upgrades preserve all existing Role/User/Group assignments and composite foreign keys reject cross-Realm membership.
- [x] 1.2 Add API-owned slug validation and qualified scope parsing/formatting; verify single-character and maximum-length slugs, local names containing colons, case-sensitive local names, intrinsic OIDC distinction and same local names on multiple APIs.
- [x] 1.3 Add Resource Server `slug` and Scope `qualified_name` contracts in both modes, reject slug/local-name edits, and protect Role/Client-referenced scope deletion; verify API tests cover invalid input, duplicate slug, foreign resource, immutability, successful description edits and 409 deletion conflicts.

## 2. Explicit migration tooling and activation

- [x] 2.1 Add the Python read-only report command and documented JSON manifest for slug assignments and permission-to-scope-ID mappings, including a current-configuration digest; verify reports change no data and flag every unresolved permission without matching by name.
- [x] 2.2 Implement atomic/idempotent apply with stale-digest checks, configuration locking, Role revision updates, safe audit evidence and preserved assignment checks; verify invalid/foreign/duplicate references, empty mappings, unused unmapped permissions, oversized Role unions, rollback and repeated identical manifest cases against isolated upgraded databases.
- [x] 2.3 Implement pending/active readiness and legacy interaction/code/consent/family invalidation, leaving login sessions and signing keys intact; verify new empty Realms initialize active, upgraded incomplete Realms fail issuance closed, old grants fail after activation and management remains usable.

## 3. Role entitlements and public contracts

- [x] 3.1 Replace Role create/update `permissions` with `scope_ids`, return owned scope summaries, and preserve optimistic revisions and transactional audit; verify Roles can bundle multiple same-Realm APIs and invalid/duplicate/stale requests leave membership unchanged.
- [x] 3.2 Replace effective permission resolution with the direct/active-Group union of scope IDs, excluding disabled resources, and share it between previews and issuance; verify deduplication, disabled User/Group/resource behavior and management-plane exclusion.
- [x] 3.3 Remove Application Permission API routes and contract types for both modes without accepting legacy payloads; regenerate both OpenAPI inventories and TypeScript clients, then verify retired URLs return 404, legacy Role bodies fail and `vp run contracts:check` plus `uv run scripts/test-api-contracts.py` pass.

## 4. Delegated and machine token authority

- [x] 4.1 Enforce exact qualified scope resolution, Client allowance, separate Client access and User entitlements through authorize/login/consent; verify explicit `invalid_scope` for overbroad requests, no silent narrowing, valid OIDC-only authorization and no cross-resource name/audience leakage.
- [x] 4.2 Revalidate transactional authority and original scope-ID/audience bindings during code exchange; verify consent-to-exchange revocation, audience changes, reused names, cross-Realm references and concurrent removal cannot produce excess authority.
- [x] 4.3 Enforce current authority and non-expanding scope ceilings through refresh rotation, including explicit subset narrowing and safe errors; verify removed Role/Group/Client grants, additional later grants, duplicate/unknown scopes, failed rotations and replay-family revocation.
- [x] 4.4 Emit `authz_model: "resource_scopes_v1"`, qualified `scope`, and exact audiences while removing `roles`/`permissions` access-token claims; verify identity, DPoP, lifetime, family and OIDC ID-token behavior remain correct.
- [x] 4.5 Update Client-credentials issuance to use exact owned scope identities and the model marker; verify no human authorization dependency, unchanged omitted-scope rule, active resource checks, allowed/disallowed qualified scopes and no human claims or refresh material.
- [x] 4.6 Update discovery and introspection for qualified scopes, model activation, metadata cache invalidation and legacy-token rejection; verify both old machine/delegated tokens become inactive and existing introspection authentication and Realm isolation remain enforced.

## 5. Console and downstream enforcement

- [x] 5.1 Add slug input/read-only identity presentation, qualified scope CopyValue and description-only Scope edits to shared managed/standalone features; verify initial SSR labels, Field validation, immutable edits and direct-loading pages in production browser journeys.
- [x] 5.2 Replace Role permission pickers with Resource Server-grouped scope-ID selection and update detail/effective-authority views; remove Application Permissions navigation/routes; verify multi-API selection, disabled-resource explanation, stale draft preservation, permission guards and context switching in both modes.
- [x] 5.3 Require the model marker in the independent resource server and update qualified required-scope configuration and runnable examples; verify invalid/missing marker rejection even without an optional required scope, valid machine/delegated tokens, wrong audience and no Role/permission fallback.

## 6. Finalization, documentation and integrated verification

- [x] 6.1 Implement explicit finalize checks and subsequent forward-only legacy catalog removal; verify incomplete Realm migrations block finalization, successful finalization preserves assignments and no retired write paths remain. Rehearse maintenance and forward recovery against isolated fixtures without touching customer databases.
- [x] 6.2 Update affected READMEs, architecture/deployment/development guides, route/contract inventories and downstream migration checklist; reconcile dependent authentication/provisioning/broker planning before applying them. Verify relative links and document that offline JWT revocation requires version-enforcing verifiers and coordinated issuer replacement.
- [x] 6.3 Run frontend lint/type/unit/build, Rust fmt/clippy/workspace tests, contract checks and the production browser fixture harness with build-secret verification; record only executed results, applicable route coverage in both modes, concurrency/migration evidence and remaining deployment actions in a verification artifact.
- [x] 6.4 Validate this change strictly, review each scenario against implementation evidence, and sync/archive only after implementation acceptance; verify no task is checked merely because planning is complete.

Implementation and scenario review evidence: [verification.md](verification.md). Task 6.4 implementation acceptance was provided with the archive request on 2026-10-21. Strict validation, scenario review and spec sync are complete; this record accompanies archival.
