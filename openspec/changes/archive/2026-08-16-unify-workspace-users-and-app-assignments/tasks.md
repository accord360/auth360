## 1. Baseline and Contract Mapping

- [x] 1.1 Inventory every Operator, Realm User, credential, session, role/grant, invitation, creator, audit, API route, shared DTO, BFF state, and console reference affected by the unified model.
- [x] 1.2 Define and test the complete legacy-to-unified permission mapping, including `*_read` and `*_manage` values to canonical `*:read` and `*:write` codes.
- [x] 1.3 Add migration fixtures covering an Operator in multiple Workspaces, Realm Users across multiple Realms, duplicate email text, pending invitations, disabled identities, and existing audit/session references.

## 2. Shared Contracts

- [x] 2.1 Add transport-safe Account, Workspace User, Workspace context, Realm subject, role/grant, invitation, and Client assignment identifiers and DTOs in `packages/shared`.
- [x] 2.2 Replace Operator-named authentication and management contracts with Account/User contracts while retaining only the bounded compatibility types required for migration.
- [x] 2.3 Add redacted secret-bearing signup, login, verification, credential, and invitation request types plus serialization and `Debug` tests.
- [x] 2.4 Add canonical permission-code parsing and compatibility mapping tests without adding API, SQLx, or Dioxus dependencies to `shared`.

## 3. Forward-Only Unified Schema

- [x] 3.1 Add Account, verified identifier, credential, Account session, and refresh-family tables with lifecycle, revision, verifier-only secret storage, constraints, and indexes.
- [x] 3.2 Add Workspace User, Realm subject link, Workspace role/grant assignment, membership invitation, and Client User assignment tables with same-Workspace composite constraints.
- [x] 3.3 Add nullable compatibility references for Account and Workspace User attribution to existing creators, grants, sessions, tokens, invitations, and audit records.
- [x] 3.4 Backfill each Operator into one Account and its Workspace memberships into Workspace Users while preserving credentials, identifiers, role/grant authority, and audit provenance.
- [x] 3.5 Backfill Realm Users into Workspace Users and Realm subject links, preserving `usr_` subject IDs and creating claim-required migration Accounts when authenticated identity equality is unproven.
- [x] 3.6 Backfill role/grant, permission, creator, invitation, session, token, and audit references and emit bounded parity/collision counts with no credential or identifier leakage.
- [x] 3.7 Add SQLx migration tests for uniqueness, same-Workspace enforcement, duplicate-email non-merging, retry safety, foreign-object rejection, and rollback-window compatibility.

## 4. Account and Workspace User API

- [x] 4.1 Implement Account credential verification, generic failure/rate-limit behavior, revocable Account sessions, logout, and safe legacy-session exchange.
- [x] 4.2 Implement signup, verification, resend, personal Workspace creation, immediate existing-Account invitation activation, and pending unknown-email activation atomically.
- [x] 4.3 Implement current Account context, visible Workspace memberships, Workspace selection, authorization/session revisions, and non-disclosing membership failures.
- [x] 4.4 Implement Workspace User collection/detail/profile/lifecycle repositories and routes with optimistic revisions and Account-versus-Workspace disablement consequences.
- [x] 4.5 Implement Realm subject creation/resolution for Workspace Users without duplicating credentials and reject every cross-Workspace Realm link.
- [x] 4.6 Add focused API and PostgreSQL tests for signup races, login enumeration resistance, multi-Workspace switching, lifecycle invalidation, unsafe email matches, and cross-Workspace disclosure.

## 5. Unified Management Authorization

- [x] 5.1 Replace Operator authorization context with Account plus selected Workspace User context in every protected management handler and transaction.
- [x] 5.2 Implement Workspace-, Realm-, and Client-scoped User role/grant assignments with canonical permissions and reserved platform-Workspace enforcement.
- [x] 5.3 Preserve Workspace ownership, creator attribution, owner visibility, direct-grant visibility, immediate revision invalidation, and foreign-object non-disclosure.
- [x] 5.4 Migrate built-in roles and prove old/new effective-access parity before enabling unified writes.
- [x] 5.5 Attribute all unified mutations to Account and Workspace User and retain safe historical Operator/Realm User migration provenance.
- [x] 5.6 Add database-backed authorization tests for owners, delegated readers/writers, revoked roles, stale revisions, Client-only grants, platform roles, and concurrent membership changes.

## 6. Client User Assignments

- [x] 6.1 Implement bounded list/create/update/revoke Client assignment repositories and Workspace-scoped management routes with revision and audit behavior.
- [x] 6.2 Require active Workspace User, Realm subject, and exact Client assignment before interactive application authentication can continue.
- [x] 6.3 Keep management roles and Client assignments independent in API authorization and add tests proving neither relationship implies the other.
- [x] 6.4 Add tests for foreign Users, disabled Users/Clients/Realms, duplicate assignments, revocation, stale assignment state, and non-disclosing denials.

## 7. Console BFF and Dioxus UI

- [x] 7.1 Replace Operator login/callback/logout BFF state with Account sessions and selected Workspace context behind the opaque HttpOnly handle.
- [x] 7.2 Make landing login/signup and authentication denial render working Dioxus pages on port 3000, including generic errors and Dioxus icon-based password visibility controls.
- [x] 7.3 Add a Workspace picker/switcher that clears prior Workspace state and reloads server-derived permissions without exposing tokens or credentials.
- [x] 7.4 Replace Operator copy and views with Workspace User collection/detail, Account-safe security metadata, roles, Realm subjects, invitations, and lifecycle controls.
- [x] 7.5 Add distinct Client assignment management UI that never implies or mutates administration authority.
- [x] 7.6 Add BFF/component tests proving secrets remain absent from SSR, hydration, URLs, browser storage, logs, errors, and raw inspectors across login and Workspace switching.
- [x] 7.7 Validate both Dioxus server and `wasm32-unknown-unknown` web feature builds after every shared/UI contract change.
- [x] 7.8 Inventory every JSON/code block and user-useful identifier, issuer, URL, command, and intentionally displayed one-time value; render the shared Dioxus clipboard-icon copy control consistently and add component/SSR tests for exact copying, accessible labels, feedback, and prohibited-secret absence.
- [x] 7.9 Replace every placeholder Auth360 `A` mark with the supplied teal lock asset, wire the matching favicon/touch/application icon variants, preserve accessible product naming, and add source/render tests covering all branding surfaces.
- [x] 7.10 Apply and verify a shared responsive outer gutter, section gap, and panel spacing on Realm and OAuth Client detail pages, including narrow-width behavior without horizontal overflow.
- [x] 7.11 Replace the bare transport statuses returned by the console verification-link route with a rendered signed-out page offering sign-in and resend, using identical wording for consumed, expired, malformed, and claimed-email links, and add BFF tests asserting the rendered page and the absence of any cause-revealing difference.

## 8. Compatibility Cutover and Cleanup

- [x] 8.1 Add disabled-by-default unified identity readiness and deployment checks; keep legacy reads only for the documented exchange window and route all new writes to unified storage.
- [x] 8.2 Switch API and UI reads, then writes, to unified storage; disable legacy Operator and Realm-owned User writes and advance global authorization/session revisions.
- [x] 8.3 Revoke remaining Operator-era sessions, codes, tokens, and refresh families; remove Operator routes, DTOs, modules, console copy, and capability publication.
- [x] 8.4 Retire the Realm-owned human identity runtime: remove the Realm User management module and its `/v1/realms/{realm_id}/users/*` routes, remove the per-Realm User authentication module and its interaction/session routes, and delete the Realm User DTOs they depend on. The unified Workspace User routes and the Account authentication, session-resolution, and application-access routes are their complete replacement; a per-Realm human login is not reintroduced.
- [x] 8.5 Remove the `principal_identity_enabled` and `user_authentication_enabled` configuration flags, their startup validation and interdependency checks, their environment examples and Compose entries, and the conditional router branches that mount the retired modules.
- [x] 8.6 Remove the Realm User console surface: the Realm-scoped Users collection/detail feature, its routes, and its server functions, leaving Workspace Users as the only human directory in the console.
- [x] 8.7 After parity and rollback windows close, add a later forward-only cleanup migration dropping obsolete `operator_*` tables plus the Realm-owned human identity tables (`users`, `principals`, `user_identifiers`, `user_password_credentials`, `user_sessions`, `user_authentication_interactions`, `user_auth_attempts`), legacy columns, and compatibility indexes. Resolve the remaining foreign keys into `principals` from `legacy_realm_user_identity_mappings` and `audit_event_legacy_identity_provenance` before dropping, preserving migration provenance under neutral names.
- [x] 8.8 Update architecture, database, onboarding, management authorization, local development, environment examples, deployment, migration, and incident-revocation documentation, including removal of the retired principal-identity and user-authentication capability documents.

## 9. Validation and Acceptance

- [x] 9.1 Run `cargo fmt --all --check`, strict locked Clippy for API/shared and both UI features, and all focused unit tests.
- [x] 9.2 Run PostgreSQL-backed SQLx tests for migration, Account/User lifecycle, authorization, invitation, Realm subject, audit, and Client assignment behavior, and assert that the retired Operator and Realm-owned human identity tables are absent after the cleanup migration and that no query references them.
- [x] 9.3 Run all Compose profile configuration checks and affected API/UI container builds with API port 3001 and UI web port 3000. All four profile configuration checks (`apps`, `test`, `app_deps`, `full`) pass; both images build; the `apps` profile comes up healthy with API on 3001 and UI on 3000, and both validation scripts pass against the containerized stack. The UI image needs more than 2 GB to build `dioxus-cli` — it fails with `ResourceExhausted` on a default Colima VM and was built with 4 CPU / 8 GB.
- [x] 9.4 Run browser journeys for signup, verification-log capture, login failure/success, Workspace switching, invitation activation, Realm creation, role delegation/revocation, Client assignment/revocation, and logout. Automated as `scripts/unified-identity-journeys.sh`; 32 checks pass against the running stack. Driven over HTTP against the API rather than a headless browser.
- [x] 9.5 Run secret scans and security tests for enumeration, fixation, replay, CSRF, stale revisions, unsafe identity linking, cross-Workspace access, and SSR/hydration leakage. Automated as `scripts/unified-identity-security-checks.sh`; 18 checks pass.
- [x] 9.6 Run `openspec validate unify-workspace-users-and-app-assignments --strict`, reconcile every failure, and record any environment-dependent skipped validation honestly.
