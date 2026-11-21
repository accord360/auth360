## 1. Provider configuration and persisted authorization

- [x] 1.1 Load fullstack, schema and validation skills; define provider-scope configuration and backend-delivery DTOs beside their owning APIs. Verify documented request/response examples distinguish Auth360 login scopes from exact upstream scopes and include safe error/not-found responses.
- [x] 1.2 Implement forward migrations for application/connector scope allowances and customer authorizations with generation, account and client binding. Verify real PostgreSQL fresh/upgrade fixtures retain users, existing custody and audit and never convert legacy action grants into token-delivery grants.
- [x] 1.3 Generalize maintained Google Calendar/Gmail/Salesforce presets and configurable OAuth/OIDC authorization settings without action definitions. Verify provider scope validation, supported identity proof, unsafe endpoint rejection and custom-provider setup using fixtures.

## 2. Hosted connection and credential brokerage

- [x] 2.1 Implement hosted client/customer provider authorization with exact callbacks, state, S256 PKCE, one-use code and separate provider-scope consent. Verify callback replay, changed account/browser/client, denial, partial scopes and external-login-without-consent failures.
- [x] 2.2 Implement the confidential-backend access-token delivery endpoint and policy ports, keeping provider refresh/client secrets in custody. Verify intended audience/client authentication and denial for ID tokens, machine-only tokens, administrator sessions, foreign customer/directory/client and guessed authorization IDs.
- [x] 2.3 Enforce the actual upstream token permission ceiling and truthful expiry on initial delivery and refresh. Verify partial/expanded Google consent, broad existing credentials, changed scopes and provider inability to narrow; prove metadata truncation cannot authorize overbroad token delivery.
- [x] 2.4 Integrate durable refresh fencing, consent generation checks, disconnect and revocation with metadata-only transactional audit. Verify concurrent refresh, uncertain rotation, revocation racing delivery, late responses, bounded cleanup and the documented residual lifetime of already delivered tokens.

## 3. UI, contracts and retirement

- [x] 3.1 Update native administrator/customer setup and consent screens to show provider scopes, application/account binding and backend-delivery/revocation consequences. Verify SSR, no secret hydration, CSRF, keyboard access and write-only connector secrets in built browser tests.
- [x] 3.2 Retire action execution contracts, generated connector resources and action-bound grant authority, preserving unrelated first-party scopes/resources and legacy audit. Verify old runtime calls fail safely without provider API dispatch and ordinary OAuth/OIDC applications remain functional.
- [x] 3.3 Regenerate customer OpenAPI and TypeScript contracts with repository-owned commands. Verify contract inventories/drift and remove active documentation references requiring connector actions or local scope aliases.

## 4. Rehearsal and handoff

- [x] 4.1 Update Customer Identity, shared-core, deployment and example compatibility documentation with backup/upgrade/reconsent and token-custody boundaries. Verify referenced commands/links and clearly mark the old Node demo incompatible pending its separate replacement.
- [x] 4.2 Run focused Rust tests, disposable PostgreSQL/browser OAuth fixtures, cargo fmt/clippy, relevant vp UI/build/contract checks and isolated container migration/restore checks. Verify no real provider credentials or live databases are used as fixtures; record exact commands, exclusions and failures.
- [x] 4.3 Validate this OpenSpec change and audit every requirement against evidence, including standard first-party login/resource behavior. Verify the downstream Sales Genie proposal consumes the finalized broker contract; do not claim a live Google/model rehearsal from fake-provider tests or automatically change live image pins.
