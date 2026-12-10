# Design

## Context

See proposal.md for scope. Evidence inspected on 9 December 2026:

| Evidence | What it establishes |
| --- | --- |
| User's public journey report | Signup, activation email, sign-in, Your workspaces, automatic Personal workspace and the creation form were observed; no product server was created or production provisioning tested. |
| `apps/auth360-ui/src/routes/workspaces/index.tsx` and `features/getting-started.tsx` | Workspace choice, Customer/Workforce discovery and role/status guidance already exist; refine these rather than introduce another dashboard. |
| `features/create-deployment.tsx` | Addressable two-field form, TanStack Form/Zod, per-mount request key, generic error and unconditional local Compose/reset copy. |
| `server/platform.functions.ts` | Create is BFF-only, hardcodes Customer Identity, collapses all 429 errors into operator capacity guidance and discards the returned server identity. |
| `platform-adapters/src/enrollment.rs` | Trusted issuer/subject enrollment atomically reuses or creates one Personal workspace. |
| `platform-adapters/src/deployments.rs`, `runtime.rs` | Existing server responses contain backend and persisted endpoints; trusted installation runtime is available to the API before a server exists. |
| `infra/kubernetes/base/resources.json` | Checked-in public provisioning configuration selects Kubernetes. This is configuration evidence, not a probe of live production. |
| Accepted `platform-console`, `platform-authentication`, `platform-workspaces`, `platform-product-catalog`, `platform-local-provisioning` | Existing SSR, session, role, native-secret, catalog and retained lifecycle guarantees remain binding. |
| Active `deploy-auth360-on-k0s` | Adds Kubernetes backend/public endpoint contracts, with remaining acceptance tracked there; not all accepted specs have been synced yet. |

## Goals / Non-Goals

**Goals:** give a first-time user one understandable next action at each stage and accurate environment guidance; retain existing navigation, role authority, security controls and independent product administration.

**Non-Goals:** redesign every platform page, change signup or email transport, add product configuration to the platform, invent readiness observations, enable Workforce, implement billing or redefine entitlements. This request produces planning artifacts only.

## Decisions

### 1. Refine the existing route sequence

Keep `/` public and `/workspaces` as post-login destination. Explain on Your workspaces that Personal workspace was created automatically and offer Open workspace as the first action; do not force an extra workspace creation or redirect away from users with multiple memberships. Within the selected workspace, retain catalog cards and existing server list, with a concise next-step panel and one primary action. Keep Workforce visible but marked Coming soon, without create links. No broader navigation or visual-system replacement is needed.

On `/workspaces/$workspaceId/new`, show three progressive sections on the same addressable page: understand the server; enter Server name and Product administrator email; review workspace, fields, environment and the companion allowance panel, then Create. This can be a single form with a review step, not a new wizard framework. Explain that the email identifies the initial administrator of this particular product console; the user can choose themselves, but uses independent product credentials. Do not promise an administrator invitation email. The initial password is retrieved separately through the existing authorized native handoff.

### 2. Runtime truth comes from the API

Add a bounded safe `GET /v1/workspaces/{workspace_id}/provisioning-context` response in API-owned contracts containing only the supported installation backend and presentation category (managed or local developer). Authorize current workspace status access and return non-disclosing not-found for foreign workspaces. It is additive to the generated platform contract and independent of the companion entitlement response. Domain code remains responsible for supported backend semantics; adapters read the already validated runtime record. The BFF fetches this for SSR and passes a safe typed projection to the form. Do not duplicate `AUTH360_PROVISIONING_CONFIG_FILE` in the UI or infer backend from `auth360cloud.com`, localhost or proxy headers.

Existing deployments always use their persisted backend and canonical endpoints; do not rewrite links, issuers or passkey identities. Public copy can say “A managed Customer Identity server with its own customer data and product administrators.” Explain retention without cluster mechanics. Local developer copy can describe root Compose in an explicitly local section and link operator reset documentation. Never put global reset commands in a public customer's setup card. Metadata failure disables creation with Retry, rather than silently choosing a backend.

### 3. State-specific next actions

| State | Presentation and next step |
| --- | --- |
| Empty | Describe Customer Identity and independent product data; show eligible role's Create action alongside the companion allowance panel. |
| Requested/provisioning/starting | Display safe persisted stage and observed time; link/focus the accepted server, refresh status, and avoid suggesting another create. |
| Stopping/retiring | Show transition and retained-data effects; do not claim a slot has been freed. |
| Ready | Open product console; explain the initial handoff window, product login/password change, directory creation and application registration. Runtime ready does not certify OAuth configuration. |
| Failed | Safe reason and valid Retry action against the existing deployment; no raw infrastructure diagnostics or automatic replacement. |
| Stopped | Explain retained data and offer authorized Start for the same server. |
| Retired | Explain retained data, no initial handoff and no claim of automatic capacity release; offer appropriate operator recovery information. |
| Unavailable/not found/permission changed | Show bounded retry, return-to-workspaces or ask-an-authorized-member guidance without stale workspace details. |

Use per-server state for next actions; a pending server must not hide a ready server's valid console link. Loading and initial HTML remain useful, without indefinite success spinners.

### 4. Preserve intent through interruption and editing

Keep payload-bound idempotency. Preserve a request key for a possibly accepted payload through resubmission; use the API's accepted deployment ID to focus its status. If remount/reload recovery requires a browser-side pending-request reference, persist only a non-secret request key and workspace/payload association in tab-scoped state; never product passwords or upstream tokens. Resolve the prior attempt before generating a key for edited payload. The API remains authoritative and repeated clicks cannot mint another server.

Use existing shared Field/Button, semantic themes, TanStack Form and Zod. Compose label, help and error IDs; move focus to invalid input or actionable error. SSR provides product explanation and loaded metadata; hydration enhances non-secret input and progress only. Credential, signup, callback and handoff forms retain native non-hydrated/no-store boundaries. Keep QueryClient and router state request scoped and clear previous workspace content on switch.

### 5. Companion boundary and delivery order

`define-platform-server-entitlements` owns safe summary fields, allowance panel, paid/free facts, reasons and upgrade action. This change places that component in workspace discovery and review and adapts surrounding next-step guidance. Do not introduce a second plan resolver, hardcoded count or checkout. Land entitlement contracts/component before the integrated review, or leave the integration task uncompleted; environment-copy improvements can ship independently. Active k0s artifacts own infrastructure behavior, not this layout.

## Risks / Trade-offs

- Missing runtime metadata blocks creation → deploy additive API support first and provide Retry; never fall back to misleading local copy.
- Expired one-time handoff can frustrate a new user → surface the fifteen-minute window promptly and existing operator recovery, without secret hydration or password resets.
- Extra review can slow setup → keep only the existing two fields and a compact editable summary; avoid requesting infrastructure details.
- Copy can overstate public verification → use configured managed-service language and observed statuses; record live Kubernetes provisioning as untested in this planning phase.

## Migration Plan

No data migration is expected. Deploy the safe API contract, regenerate the platform client and update BFF/SSR consumers, then form/status views and companion panel integration. Preserve existing deep links and form acceptance constraints. Roll back UI presentation independently while retaining additive API support and persisted endpoints. Update the platform UI/API READMEs and applicable local/public guides with shared links instead of duplicate operator procedures.

## Open Questions

- Final English microcopy and illustration/icon choices can be reviewed against the existing shared design system without changing requirements.
- Commercial decisions remain exclusively in the companion design; none is answered by this UX proposal.
