## 1. Preserve legacy applications and establish new boundaries

- [x] 1.1 Record the legacy/customer command, package, image, migration and path-reference inventory; verify it covers root manifests, scripts, CI, Compose, generated clients and app/package docs before renaming.
- [x] 1.2 Rename the legacy API/web directories and package/binary identities, update consumers and add explicit legacy commands; verify legacy Cargo metadata, Node workspace resolution, contract generation and both managed/standalone build targets still resolve.
- [x] 1.3 Create the new platform domain/application/adapters crates, API/worker composition roots and UI workspace with existing pinned tooling; verify inward dependency checks and a minimal API/UI health slice builds.
- [x] 1.4 Add platform-specific configuration, installation ownership guard and forward migrations for principals, authentication transactions, sessions, workspaces and audit; verify fresh/restart/concurrent startup and foreign-database rejection against PostgreSQL.
- [x] 1.5 Add the independent generated platform client and contract-check command, retaining customer/legacy inventories; verify deterministic regeneration and no import from the old API or product persistence.

## 2. Enable explicit self-service OIDC client admission

- [x] 2.1 Add a forward customer migration and domain model for assigned_only versus verified_directory_members admission, defaulting all existing clients to assigned_only; verify upgrade preservation and invalid policy/client combinations.
- [x] 2.2 Integrate current verified-directory admission into authority preview, authorization, code exchange, refresh and online validation without API scope grants; verify parity, unverified/disabled/foreign users, policy revocation and unchanged assigned-only behavior in real PostgreSQL tests.
- [x] 2.3 Add permission/revision/audit-protected policy configuration and safe customer console controls; verify unauthorized/stale changes and audit rollback, then regenerate customer contracts and the UI operation catalog.

## 3. Bootstrap Auth360 authentication independently

- [x] 3.1 Declare the protected Customer Identity API/UI dependency and shared platform PostgreSQL with isolated platform/platform_auth schemas and loopback mail capture in root docker-compose.yml under app_deps with persistent separate secrets; verify docker compose --profile app_deps up -d starts them without platform/workforce services or host Python.
- [x] 3.2 Package resumable Python bootstrap as a one-shot root Compose service with health/completion gates and runtime secret inputs suitable for future Terraform deployment, using product bootstrap/admin APIs for administrator rotation, directory, signing custody, OIDC client and exact callbacks; verify reruns do not duplicate resources or rotate completed credentials.
- [x] 3.3 Configure verified-directory-member admission for the OIDC-only platform client and supported signup/verification/recovery policies; verify a new customer signs up, verifies and completes a real code/PKCE exchange without manual assignments.
- [x] 3.4 Document and rehearse operator recovery with platform API/UI/DB unavailable; verify authentication resources cannot be addressed by customer lifecycle jobs and secrets remain outside Git/logs.

## 4. Deliver platform login and personal workspace

- [x] 4.1 Implement API-owned OIDC transactions with BFF-authenticated start/complete endpoints, protected PKCE/nonce/state and one-use callbacks; verify invalid issuer/audience/signature/nonce/state/redirect and expired/replayed transactions fail closed.
- [x] 4.2 Implement atomic issuer/subject enrollment, personal workspace ownership and opaque sessions with protected upstream tokens; verify concurrent first login, duplicate email isolation and no machine/product-administrator enrollment.
- [x] 4.3 Implement current introspection, serialized refresh, idle/absolute expiry and local logout with bounded upstream cleanup; verify revocation, provider outage, refresh races, ambiguous refresh recovery and immediate local logout denial.
- [x] 4.4 Build SSR sign-in/callback/logout and the authenticated workspace overview using shared identity-core-ui; verify cookie/origin/CSRF behavior, no secret hydration and a production-built signup-to-personal-workspace journey.

## 5. Add team workspaces and product catalog

- [x] 5.1 Implement team creation, workspace lists/switching and Owner/Admin/Developer/Business Analyst/Viewer authorization; verify cross-workspace IDs, revoked membership, revision conflict and mutation/audit rollback through API/PostgreSQL tests.
- [x] 5.2 Implement Owner/Admin-managed invitations with a non-owner delegation ceiling for Admins, verified-recipient native acceptance, expiry/revocation and durable email delivery; verify concurrent acceptance, wrong recipient, lost delivery retry and no email-based identity merging.
- [x] 5.3 Implement role changes, Admin non-owner delegation and last-owner protection with explicit product-authority guidance; verify all five role boundaries, concurrent owner removals, Admin attempts to modify/grant Owner and unauthorized escalation.
- [x] 5.4 Publish Customer Identity available and Workforce Identity coming-soon catalog contracts/UI; verify direct workforce creation and unknown products fail without jobs, reservations or containers.
- [x] 5.5 Build workspace settings/membership/catalog pages and bounded safe audit/operational reporting with shared forms and request-scoped state; verify Business Analyst reporting access versus Viewer denial, keyboard/mobile behavior and delayed responses during workspace changes cannot expose previous context.

## 6. Persist deployment intent and protected configuration

- [x] 6.1 Add deployment/job/lease/endpoint/secret-reference schema with workspace composite keys, timestamps and installation ownership; verify constraints, forward migration and scoped collection pagination.
- [x] 6.2 Implement typed lifecycle transitions, create/retry/start/stop/retirement commands and desired/observed status contracts; verify legal/illegal transitions and safe conflict/not-found responses.
- [x] 6.3 Implement atomic create intent with authorization, audit, quota/port reservation and payload-bound idempotency; verify concurrent duplicate submissions, key conflicts and no external side effects before commit.
- [x] 6.4 Implement protected deployment configuration and one-time administrator delivery envelopes; verify encryption context/key rotation, expiry/consumption, secret canary exclusion and no regeneration over initialized storage.
- [x] 6.5 Implement worker leases, fencing, bounded retry and admission permission rechecks; verify expired workers cannot commit progress and revoked initiators cannot begin queued external work.

## 7. Provision actual local Customer Identity stacks

- [x] 7.1 Add the fixed managed-service template and automatically loaded root Compose override generator, pinned image manifest, UUID labels, private network/database and declared persistent volumes in the same root project; verify merged root configuration rejects arbitrary image, mount, command and path input, with atomic concurrent manifest writes and no per-deployment project names.
- [x] 7.2 Implement Docker execution in the separate trusted worker with bounded concurrency/resource limits; verify API/UI/customer containers have no Docker socket and commands use structured arguments rather than display-name interpolation.
- [x] 7.3 Implement stable loopback endpoint allocation and canonical/internal routing configuration; verify container-side port conflicts and OIDC/API connectivity on Colima; document the accepted native macOS host-forwarding conflict limitation and explicitly unverified Docker Desktop/Linux coverage.
- [ ] 7.4 Implement resumable create/bootstrap/readiness stages using persisted secrets and existing product contracts; verify two isolated real deployments become ready with API/UI health and mandatory administrator rotation.
- [x] 7.5 Implement resource inspection, drift reporting and retry after worker/API restarts; verify crash-after-create, conflicting labels, stale work and partial database initialization do not duplicate or erase resources.
- [x] 7.6 Implement stop/start and owner-confirmed retained-data retirement with revision checks; verify stable issuer/data on restart, runtime removal without volume purge and protection of unrelated/authentication stacks.

## 8. Complete deployment UX and product handoff

- [x] 8.1 Build full-page Customer Identity creation and bounded deployment list/detail with progress, observed freshness, versions and safe retry guidance; verify pending/failure/ready states against the real API.
- [ ] 8.2 Add native one-time credential reveal, expiry/loss recovery guidance and independent customer console navigation; verify Owner/Admin/Developer versus Business Analyst/Viewer access, no hydration/cache leakage, product password rotation and separate product sessions.
- [x] 8.3 Add start/stop/retirement confirmations with current impact and retained-storage explanation; verify stale previews, cancellation, keyboard focus and no misleading destructive-delete claim.
- [x] 8.4 Reuse shared appearance, sidebar/account components, theme tokens and Field controls throughout; verify light/dark palettes, mobile navigation, keyboard-only operation, meaningful initial HTML and no-JS sensitive forms.

## 9. Package and document the complete local platform

- [x] 9.1 Add platform API/UI/worker images and root Compose profiles with separate platform/auth/product persistence, secret mounts, health and graceful shutdown; verify build secrets are absent and independent service stop/restart works.
- [x] 9.2 Add bounded structured logs, correlation and optional telemetry for platform requests/jobs without secret/PII fields; verify collector outage and secret canaries do not affect correctness or leak values.
- [x] 9.3 Add operator backup/restore, retained-volume inventory, failed-provision recovery, exact root full-reset command and pinned-image upgrade procedures; verify a restored customer copy in isolated resources without modifying its source.
- [x] 9.4 Update root/app/package READMEs, design/architecture/development/deployment docs, AGENTS.md, OpenSpec context and examples with new versus legacy ownership and exact commands; verify links and manifest/script agreement.
- [ ] 9.5 Wire targeted CI plus separate legacy/customer/platform contract checks and default platform commands after acceptance; verify each build target selects the intended app/image/database and legacy fallback remains runnable.

## 10. Verify acceptance and record evidence

- [x] 10.1 Run `openspec validate rebuild-auth360-platform --strict`, `git diff --check`, Cargo formatting, targeted Clippy/tests and strict Rustdoc for changed Rust boundaries; record exact commands/results without treating ignored database tests as executed.
- [x] 10.2 Run real PostgreSQL platform/customer suites covering admission, session/refresh races, workspace isolation, last-owner rules, atomic audit, idempotency, leases and retention; record fixture isolation and results.
- [x] 10.3 Run `vp run typecheck`, relevant `vp test run` projects, production UI builds and all three contract inventories; verify legacy app path changes and shared-package consumers as well as the new UI.
- [ ] 10.4 Run a production-built browser journey: new platform signup/verification/login, personal workspace, team invitation, catalog, real local creation, credential rotation, customer directory/client setup and independent relying-party authentication; verify workforce remains unavailable.
- [ ] 10.5 Run real Docker fault/recovery tests: duplicate create, two isolated deployments, port collision, failed bootstrap, crash/retry, stopped platform, stopped issuer, stop/start, retirement and restored data; report unsupported host coverage explicitly.
- [ ] 10.6 Write verification.md mapping requirements to evidence, remaining operational limits and separately unverified live-provider tests; confirm no unchecked acceptance task is described as complete and obtain archive approval only after implementation matches the reviewed plan.

## 11. Verify unified Compose ownership and reset

- [x] 11.1 Register every managed service/network/volume in the automatically loaded root override before Docker effects, retaining declarations for retired data; verify plain root Compose config and targeted worker invocations resolve the same project and resources.
- [x] 11.2 Add installation-marker-aware containerized initialization/reconciliation for generated manifests; verify ordinary restarts preserve resources while post-reset app_deps startup drops stale definitions without starting old customer servers or requiring host Python.
- [x] 11.3 Rehearse root docker compose down -v on an isolated test project containing platform/auth dependencies, two managed servers and a retired retained volume; verify every owned container/network/data volume is removed across profiles without extra -f/-p/profile/orphan flags, while unrelated projects remain intact.
- [x] 11.4 Document root app_deps startup, runtime image/configuration/secret contracts for future Terraform, and the destructive scope of root down -v; verify configuration files/images/external secrets are not falsely described as removed and fresh signup works after reset.

## 12. Share appearance across products

- [x] 12.1 Establish the shared browser appearance contract with legacy-cookie fallback; apply it before SSR paint in platform and Customer Identity console/hosted pages, document Workforce adoption, and verify both navigation directions and invalid values without sharing credentials.

## 13. Same-host route setup

- [x] 13.1 Add validated runtime Customer Identity UI base paths covering SSR/hydration, assets, server functions, native forms and redirects; verify standalone and mounted builds.
- [x] 13.2 Scope and bind product cookies to the deployment path, preserve host-wide appearance, and separate API origin validation from hosted UI base URLs; verify cross-deployment rejection and prefixed email/callback URLs.
- [x] 13.3 Add the independent root Compose gateway using installation-owned routing inventory, update console/handoff links and managed templates, and preserve existing data and API issuers.
- [x] 13.4 Verify two same-origin deployments, deep links, forms, assets, outages, retirement and standalone fallback against production builds; stop test containers after checks and record migration limitations.

- [x] 13.5 Keep dedicated platform authentication root-mounted on port 3112, remove its gateway route, and verify login rendering and canonical hosted links after restart.

## 14. Hosted consent presentation

- [x] 14.1 Implement branded responsive native consent, readable permissions and expandable technical details while preserving agent disclosures and approval/denial behavior.
- [x] 14.2 Verify native markup, unknown scopes, escaping, themes, keyboard/mobile layout and production output; update evidence.

## 15. Consistent authenticated layout

- [x] 15.1 Keep all authenticated platform pages in the right pane of a shared shell, including native sensitive pages; verify navigation and viewport behavior.
- [x] 15.2 Tighten consent spacing without reducing browser zoom or hiding disclosures; verify production layout.

## 16. Guided platform experience

- [x] 16.1 Add a persistent getting-started guide modeled on the Customer Identity console, covering workspace, deployment, handoff and product setup boundaries.
- [x] 16.2 Add role-aware, deployment-state-aware next-step guidance without inferring product setup completion from readiness.
- [x] 16.3 Group supported sidebar destinations with icons and active states; retain Workforce as catalog-only and verify role restrictions.
- [x] 16.4 Verify empty/existing workspace guidance, restricted roles, mobile navigation, normal-zoom density and consistency across authenticated routes; record evidence.

- [x] 16.5 Add the sidebar workspace selector and verify SSR, current selection, bounded lists and switching without stale workspace content.

## 17. Reported presentation regressions

- [x] 17.1 Fix mobile content scrolling and SSR stylesheet URL/MIME mismatch; verify production output and bottom-of-page reachability.
- [x] 17.2 Show session-aware landing actions after logout and verify signed-in/signed-out states without public workspace hydration.
- [x] 17.3 Use a dashboard sign-out modal with focus restoration, native POST and themed no-JavaScript fallback; verify cancel and confirmed logout.
- [x] 17.4 Preserve appearance in native failure/cancellation pages and distinguish denied consent from service failure; verify both modes and all palettes without callback-data leakage.
- [x] 17.5 Require hosted login on each new platform sign-in and verify logout → Sign in does not skip to consent; preserve unrelated sessions.
