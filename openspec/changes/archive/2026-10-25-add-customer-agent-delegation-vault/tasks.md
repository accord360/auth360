## 1. Review and implementation contract

- [x] 1.1 Record user acceptance or revisions to the review decisions in design.md before implementation; verify proposal/specs/design remain coherent and `openspec validate add-customer-agent-delegation-vault --strict` passes.
- [x] 1.2 Define the endpoint/permission/state/error inventory and acceptance matrix from all four deltas; verify each scenario maps to a focused test or explicitly operator-run rehearsal.

## 2. Shared core and OAuth integration contracts

- [x] 2.1 Extract pure delegation/connection values and rules into identity-core-domain and narrow policy, atomic store and provider ports into identity-core-application; verify core imports no customer/workforce crates, SQL or HTTP frameworks.
- [x] 2.2 Implement shared consent finalization, execution admission and vault refresh/disconnect orchestration plus constrained provider adapters in existing core crates; verify customer use cases compose these implementations without duplicate policy engines or refresh workflows.
- [x] 2.3 Add trusted product/deployment context for new custody purposes; verify cross-namespace rejection and unchanged existing encoding fixtures.
- [x] 2.4 Run the same core contract suite with customer and workforce-like policy/store hosts; verify independent employer-policy denial, isolated state and common consent, expiry, budget, refresh and revocation behavior.
- [x] 2.5 Integrate agent authorization into existing Authorization Code + S256 PKCE with exact resource/local scope mapping and validated connector selector; verify existing assignment/entitlement checks, independent upstream state and rejection of arbitrary destinations.
- [x] 2.6 Bind consent, local code, access token and optional refresh family to customer, client, connection generation, scope mapping revision and delegation; verify atomic issuance/audit, client credentials alone denial and no silent scope expansion.
- [x] 2.7 Preserve local session revocation and refresh-family replay protections; verify refresh cannot extend delegation lifetime and Google renewal does not renew local authority.
- [ ] 2.8 Verify production browser flow from authenticated agent conversation through provider connection and local consent back to the same task; cover existing connection reuse, local denial after provider success and safe missing-authority guidance.
## 3. Connect a personal service without granting agent access

- [x] 3.1 Add distinct core cryptographic purpose tags and separately configured vault custody using existing ports/adapters; verify old encoding fixtures and wrong-purpose/owner/record/generation/key rejection tests across local and KMS test adapters.
- [x] 3.2 Add forward migrations for connector registrations, connections, encrypted credential generations and one-use transactions with timestamps/revisions/scoped foreign keys; verify fresh/upgrade and cross-directory direct-write rejection tests on disposable PostgreSQL.
- [x] 3.3 Add core domain connection transitions and application connect/reconnect contracts with customer policy integration with injected custody/network/store capabilities; verify pure transition tests and absence of HTTP/SQL/runtime dependencies in inner crates.
- [x] 3.4 Implement directory-authorized connector setup with fixed Google endpoints and independent credentials; verify permission-subset checks, write-only secrets, disabled/unconfigured behavior and sanitized configuration errors.
- [x] 3.5 Implement native start/callback connection consent with same-customer/browser binding, PKCE, state, nonce, exact redirect, one-use consumption and verified upstream subject; verify cancellation, replay, substitution, config-change and scope/no-refresh-token cases with a fake provider.
- [ ] 3.6 Implement safe connection metadata and customer Connections UI; verify production SSR/no-JavaScript submission, no token hydration/storage/logging and that connect alone grants no runtime access.

## 4. Delegate and execute one bounded action

- [x] 4.1 Add customer agent/grant/execution tables using core typed IDs, grant limits and immutable consent/security generation binding; verify scoped foreign keys, stale revisions, atomic budget reservation and created_at/updated_at behavior.
- [x] 4.2 Implement directory-authorized agent registration bound to a confidential interactive OAuth client and explicit invocation resource/scope/audience; verify registration cannot silently grant client scope, accept a machine-only client or impersonate a human.
- [x] 4.3 Add a narrow runtime authentication port integrating current customer-subject delegated-token validation without widening the public introspection API; verify wrong issuer/audience/type, expired/revoked client/token, missing scope and required DPoP rejection.
- [x] 4.4 Implement existing hosted OAuth consent integration and grant listing/detail/revocation with recent authentication for creation; verify one-hour default, maximum lifetime/budget, unsupported actions, customer ownership and security-generation changes.
- [x] 4.5 Implement the shared core execution rules with customer policy integration as a separate capability from credential retrieval; verify all current gates, wrong actor, known-ID/no-grant denial, organization membership non-authority and cross-directory/product rejection.
- [x] 4.6 Implement the fixed primary-calendar availability action and projected response with constrained outbound transport; verify window bounds, denial of foreign calendar/arbitrary URL/write actions, body limits and no event contents or token outputs.
- [x] 4.7 Implement serialized final admission, operation-scoped idempotency and attributed intent/completion audit; verify concurrent budgets, revoke/admit ordering, changed-argument conflicts and unknown outcomes after dispatch/completion failure.
- [ ] 4.8 Add guided Agent access consent/list/detail/revoke and administrator agent/setup readiness screens; verify accessible keyboard/narrow/theme behavior, resource-specific labels, model-data disclosure and absence of customer-token or administrator-impersonation controls.

## 5. Renew, reconnect and disconnect safely

- [x] 5.1 Implement encrypted access-token cache and persistent single-flight refresh fencing across replicas; verify one upstream exchange per generation, bounded wait, expiry margin, retained refresh token when omitted and atomic token replacement before use.
- [x] 5.2 Implement refresh failure classification and uncertain-outcome recovery; verify rotating provider response-loss/crash scenarios never trigger blind lease-takeover replay, invalid_grant requires reconnect and transient/rate-limit errors remain distinguishable.
- [x] 5.3 Implement reconnect with verified same-account identity, new consent generation and invalidation of prior grants; verify changing upstream accounts cannot silently repoint existing delegations.
- [x] 5.4 Implement local disconnect, credential-cache eviction and bounded encrypted upstream-revocation work with a 24-hour retry limit; verify immediate local denial during provider outage, late-refresh discard, status distinctions and purge without reactivation.
- [x] 5.5 Add UI recovery and revocation guidance plus safe activity evidence; verify no permanent-access promise, explicit in-flight request limitation, scope-loss guidance and no raw provider errors or calendar content in telemetry.

## 6. Demonstration and deployment

- [x] 6.1 Add an optional example runtime with server-held client credentials and local delegated tokens, bounded tool schema and deterministic execution mode; verify prompt/tool-result secret canaries and that model arguments cannot change subject/grant bindings.
- [x] 6.2 Implement independent relying-party customer sessions, trusted Connect initiation and registered code callback with state/PKCE, issuer/subject and conversation/action binding; verify one-time resumption, account mismatch revocation, expiry, cancellation and changed-argument denial.
- [x] 6.3 Generate customer OpenAPI/TypeScript contracts and document all new operations/errors; verify `vp run customer-contracts:generate` followed by `vp run customer-contracts:check` and no secret-bearing metadata DTOs.
- [x] 6.4 Add optional Docker runtime wiring and example connector/vault/runtime secret configuration without committed credentials; verify Compose validation, independent customer API/UI boot with feature absent, and configured demo profile startup without workforce/platform services.
- [ ] 6.5 Update affected package/app READMEs and deployment/demo guide with callback setup, permission provisioning, separate custody, reconnect, retention and downgrade instructions; verify documented commands/links and a fresh-operator setup walkthrough.

## 7. Acceptance evidence and handoff

- [x] 7.1 Run focused Rust domain/application/adapter tests, `cargo fmt --all --check`, and affected-crate clippy with `--locked --all-targets -- -D warnings`; verify results are recorded with any unavailable prerequisites.
- [x] 7.2 Run disposable PostgreSQL/provider tests for isolation, rollback, refresh fencing, response-loss, disconnect races and current actor/customer eligibility; verify real persistence rather than mocked authorization is exercised.
- [ ] 7.3 Run relevant frontend lint/typecheck/unit/build checks using vp and production browser journeys for connect/consent/action/revoke, invalid callbacks and native secret boundaries; verify passed versus skipped cases are recorded separately.
- [ ] 7.4 Rehearse against a real Google test account: connect, deny no-grant use, consent, execute availability, demonstrate a real renewal and deny use after revoke; verify evidence omits tokens/data and distinguishes live-provider behavior from fake-provider rotation tests and optional live-model narration.
- [x] 7.5 Run secret-canary checks over browser output, runtime/model traces and API logs; verify no provider credentials or runtime authentication material is exposed, while safe scoped audit attribution remains available.
- [ ] 7.6 Record demo limitations and verification evidence, validate the OpenSpec change strictly and run `git diff --check`; verify no task is marked complete without corresponding evidence and no production-readiness claim exceeds checks performed.


## 8. Explicit console UI acceptance

- [x] 8.1 Add admin Connected apps create/detail/edit/disable screens with Google client ID, write-only secret replacement, masked eye control, exact callback copy and Google Cloud/test-user instructions; verify no stored secret is returned or hydrated and Google credentials require no deployment files.
- [x] 8.2 Add admin Agents setup with eligible application/connector/action selectors and assignment, entitlement and callback readiness guidance; verify invalid configurations are rejected by the API and UI options do not confer authority.
- [x] 8.3 Add polished customer Connections and Agent access lists/details with owned metadata, status, limits, safe activity, reconnect/revoke/disconnect and actionable empty states; verify keyboard, narrow viewport, themes and isolation.
- [x] 8.4 Extend native hosted consent with connected account, agent, actions, data disclosure and limits; verify cancellation and missing prerequisites never yield an approved grant.
- [ ] 8.5 Verify the deployed demo Connect button, progress/error feedback and same-conversation return, including denied/expired callbacks and no token exposure in HTML, hydration, browser storage or telemetry.

## 9. Shared shadcn UI library

- [x] 9.1 Rename identity-console-ui to identity-core-ui; update manifests, imports, lockfile, Tailwind scanning, Docker paths and current guides without rewriting archived history.
- [x] 9.2 Extract all reusable shadcn primitives and shared presentation controls from the UI apps into the library; deduplicate common controls, centralize shared themes/palettes/appearance controls and keep preference persistence and product/session/server dependencies in host integrations.
- [x] 9.3 Configure shadcn components.json in the shared library and consuming apps with compatible aliases and exports; document the shared component inventory and verify CLI resolution.
- [x] 9.4 Verify both apps with typecheck, relevant UI tests and production builds; verify library boundaries, native secret forms and Docker image dependency resolution.

## 10. Creation page consistency

- [x] 10.1 Render all console creation flows as addressable pages, including agent and customer organization creation; verify navigation and deploy the UI.

## 11. Multiple connectors
- [x] 11.1 Add forward-compatible multiple agent bindings with isolated consent, execution and revocation.
- [x] 11.2 Add reusable custom OAuth/Salesforce configuration, bounded transport and projected read execution.
- [x] 11.3 Add full-page connector catalog/setup and agent binding management with accurate guidance.
- [x] 11.4 Verify multiple-binding isolation, provider security, refresh/revocation, UI and generated contracts.
- [x] 11.5 Rebuild/restart Docker services and record automated versus live-provider evidence.

## 12. First-class actors and automatic setup
- [x] 12.1 Provision and backfill connector-owned resource servers and supported action scopes with scoped constraints and safe linkage.
- [x] 12.2 Atomically provision an agent, dedicated OAuth client, one-time secret and multiple selected action bindings; preserve customer authority and compatibility.
- [x] 12.3 Build native guided creation and automatic additional-service mapping; expose reciprocal links, concise page descriptions and consistent bot/plug navigation and empty-state icons.
- [x] 12.4 Test rollback, callbacks, scope/connector isolation, permissions and native secret handling; regenerate contracts and update setup guidance.
- [x] 12.5 Rebuild and restart containers, verify readiness and record test evidence.

## 13. Safe deletion and shared console polish
- [x] 13.1 Add forward migrations for retirement, explicit generated-dependency ownership and cleanup snapshots; preserve legacy/shared records, scoped FKs and timestamps.
- [x] 13.2 Implement permission-checked, bounded dependency previews and revision/snapshot-checked idempotent agent deletion with atomic audit, revocation and owned-client retirement.
- [x] 13.3 Implement connector deletion, scoped binding/grant invalidation, owned-resource retirement and durable provider cleanup with truthful bounded status and credential purging.
- [x] 13.4 Add Disable/Delete UI, impact confirmation, stale-preview recovery and cleanup guidance; regenerate API contracts and update lifecycle documentation.
- [x] 13.5 Move shared appearance/theme controls to the top-right header in both admin and customer consoles, align desktop footer boundaries and present compact provider-neutral connection cards. Reuse a shared identity-core-ui account footer in customer/admin consoles with avatar/name and adjacent Sign out, preserving host-owned sessions and native logout.
- [x] 13.6 Synchronize all custom dropdown/disclosure arrows with real open state; verify keyboard, Escape, outside click, selection and reduced-motion behavior.
- [x] 13.7 Test permissions, foreign-directory isolation, shared ownership, rollback, repeated deletion, multi-binding preservation, callback/refresh/execution races and cleanup retry/expiry/unsupported providers.
- [x] 13.8 Run production browser checks for deletion confirmation, shared footer and dropdown states; run relevant backend/UI/contracts checks, rebuild/restart Docker and record readiness and actual verification evidence.

- [x] 13.9 Add shared shadcn desktop sidebar resizing (220–360px, default 240px), preserve mobile/SSR/footer alignment, verify and rebuild/restart the UI.
