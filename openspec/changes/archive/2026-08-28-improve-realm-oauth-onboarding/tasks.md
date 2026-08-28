## 1. Contracts and persistence

- [x] 1.1 Extend shared Realm, Client, onboarding, endpoint/readiness, and provisioning contracts—including `OAuthApplicationType`, Client revisions, and refresh-token TTL—and verify shared serialization/default/redaction tests pass.
- [x] 1.2 Add a forward-only SQL migration for Client application type/revision and Realm refresh-TTL backfill, preserving current behavior for every existing row; verify migration application and rollback-compatible old-field reads with SQLx tests.
- [x] 1.3 Centralize preset expansion and Realm/Client security validation in the API domain layer; verify unit tests cover all four presets, safe bounds, compatible edits, and every rejected grant/auth/PKCE/credential transition.

## 2. Realm administration API

- [x] 2.1 Move or adapt Client registration, read/update, callback, credential, and allowed-scope operations behind shared Realm-scoped application services with managed and standalone bindings; verify permission, revision-conflict, exact-callback, one-time-secret, and cross-Realm SQLx tests.
- [x] 2.2 Move or adapt resource-server, scope, and signing-key operations behind the same Realm core and both deployment bindings, including a permission-gated resource-server list endpoint (with nested scopes) so the dedicated Resource Servers console page has real data to render; verify creation, listing, activation, duplicate/cross-Realm rejection, production-backend refusal, and key-overlap SQLx tests.
- [x] 2.3 Implement the safe `RealmOnboardingSummary` endpoint and shared readiness predicate used by discovery, including permission-aware action states; verify new/partial/interactive-ready/machine-ready/disabled/foreign-Realm SQLx tests and assert serialized responses contain no secret-shaped values.
- [x] 2.4 Extend Realm policy read/update behavior with refresh-token TTL and the full validated revision-safe security contract; verify default, valid update, unsafe range, unsupported OIDC, stale revision, and mixed-version JSON tests.
- [x] 2.5 Define and validate the public protocol origin used for Realm issuers independently of the UI origin; ensure Realm creation/update, discovery, token claims, DPoP binding, and onboarding summaries use the canonical routable issuer, and verify split-port local and shared-origin reverse-proxy configurations.

## 3. Realm test-user activation

- [x] 3.1 Implement managed-mode provisioning from a Tenant-visible management User into a new claim-required Realm User without a durable cross-plane identity mapping; verify self, other User, unverified email, duplicate Realm email, unauthorized, and foreign-Tenant SQLx tests.
- [x] 3.2 Reuse the Realm recovery flow for single-use activation and add bounded delivery/resend behavior plus audit events; verify activation, replay/expiry/wrong-Realm refusal, delivery-failure retry, and non-disclosure tests.
- [x] 3.3 Route local activation through `DevelopmentConsoleCommunication` and non-local activation only through the configured provider; verify captured local stderr format and tests proving non-local links never reach normal logs or fallback console output.

## 4. Machine-to-machine protocol

- [x] 4.1 Implement `client_credentials` validation at the Realm token endpoint, including confidential Client authentication, configured grant, active credential, allowed active scopes/resources, omitted-scope ambiguity, and DPoP policy; verify focused OAuth protocol tests for each success and bounded error case.
- [x] 4.2 Issue and persist revocable Client-principal access tokens with Realm issuer, Client subject, derived audiences/scopes, TTL, and optional DPoP confirmation but no human/session/refresh/OIDC claims; verify JWT, introspection, revocation, expiry, credential-revocation, and claim-isolation tests.
- [x] 4.3 Add Client-attributed Realm-plane audit evidence for successful and denied machine issuance; verify transactionality and assert credentials, proofs, and tokens are absent from events and diagnostic output.

## 5. Console onboarding and Client experience

- [x] 5.1 Add managed and standalone BFF functions for onboarding and the new Realm administration contracts, preserving cookies/CSRF and typed safe errors; verify server-feature tests and source assertions that the UI does not import the API crate.
- [x] 5.2 Replace the Realm overview with copyable trusted connection details, permission-aware readiness checklist, mandatory access/refresh settings, and an advanced security editor; display the API-returned public protocol issuer rather than deriving it from the browser UI origin, and verify SSR snapshots for new, partial, ready, read-only, conflict, and validation states.
- [x] 5.3 Build the four-card Client creation experience modeled on application use cases, with required callback collection for interactive presets and a separate one-time secret action for confidential Clients; verify server and web tests for preset payloads, validation, navigation, and secret acknowledgement.
- [x] 5.4 Add Client advanced protocol editing and effective-configuration display, including revision conflict recovery and credential-transition guidance; verify compatible changes, blocked unsafe transitions, exact callback management, and accessible form/card interaction tests.
- [x] 5.5 Add the managed test-user selector/provisioning action and activation/resend status to the checklist while retaining direct Realm-user creation in standalone mode; verify identity-plane wording, permission gating, duplicate handling, and local-console guidance in SSR tests.
- [x] 5.6 Add fixed-template, safely encoded environment and curl snippets for authorization-code/S256 and client-credentials flows plus the basic protected-resource call; verify hostile URI/scope fixtures cannot inject shell syntax and SSR/hydration output contains no code, verifier, secret, access token, or refresh token.
- [x] 5.7 Add the separate Realm sidebar section with a Realm selector and dedicated Resource Servers, OAuth Clients, Users, and Groups destinations; preserve Management Users, Management Groups, and Resource Sets under Management, support managed and standalone routing, and verify Realm switching, identity-plane labels, permission-aware entries, SSR, and web navigation tests.

## 6. Client and Resource Server detail pages

- [x] 6.1 Add callback removal (by id), a credential list and per-credential revocation, and a BFF-wired allowed-scope grant/revoke for OAuth Clients; extend the Client detail response with callback ids, the credential list, and the allowed-scope list; verify permission, not-found, and cross-Realm SQLx tests for each new operation, and that a credential list or revoke response never contains secret material.
- [x] 6.2 Add a `config_revision` field and a revision-safe update (name, audience, `require_dpop`, status) and delete for Resource Servers, plus rename/description update and delete for a Resource Server's scopes; reject deleting a Resource Server that still has any scope and reject deleting a scope still allowed to any Client; verify revision-conflict, dependency-guard, and cross-Realm SQLx tests.
- [x] 6.3 Build a dedicated OAuth Client detail page (`.../clients/:client_id`, managed and standalone) replacing the inline list-expansion editor, covering every existing protocol setting plus callback removal, on-demand additional credential creation, the credential list with revoke, and allowed-scope grant/revoke; verify SSR/web tests for permission gating, revision-conflict recovery, and that no credential list or grant view ever renders secret or token material.
- [x] 6.4 Build a dedicated Resource Server detail page (`.../resources/:resource_id`, managed and standalone) with revision-safe rename/audience/DPoP/status editing and per-scope rename/delete; surface the dependency-guard rejection (scope still allowed to a Client, or Resource Server still has a scope) as an actionable message rather than a generic error; verify SSR/web tests for the same permission/revision/guard states.

## 7. Documentation and end-to-end verification

- [x] 7.1 Update the basic example README/environment values and administrator/development documentation so console quick-start values, local activation logs, token commands, audience/scope verification, public issuer/proxy routing, and production cautions agree; verify documented commands against a running local stack with split UI/API ports.
- [x] 7.2 Add an end-to-end journey that signs up/verifies a management User, creates `Finsnap Dev`, completes the guided API and Client setup — including opening the Client and Resource Server detail pages to grant an allowed scope and confirm it — provisions and activates a distinct Realm User from the local console link, exercises authorization code, exercises client credentials, and calls `apps/examples/basic-example`; verify reruns use isolated throwaway identities and leak no secrets.
- [x] 7.3 Run `openspec validate improve-realm-oauth-onboarding --strict`, `cargo fmt --all --check`, focused API/UI tests, all locked workspace/API and UI-server checks, the wasm32 web clippy build, and relevant container/E2E checks from the validation skill; record every command that ran and any skipped mobile/container check with its reason.
