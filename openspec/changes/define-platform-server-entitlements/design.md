# Design

## Context

See proposal.md for motivation. Source inspection on 9 December 2026 establishes:

- `platform-adapters/src/enrollment.rs` keys principals by trusted issuer/subject and creates one Personal workspace; `workspaces.rs` permits team creation, with a separate lifetime safety bound of twenty per principal. Neither workspace count nor email is a suitable commercial entitlement identity.
- `deployments.rs::create` serializes admission and checks five non-retired servers per workspace and twenty installation-wide, reuses actor/workspace/payload-bound idempotency, and reserves backend/endpoints/custody with durable jobs/audit. These are infrastructure bounds, not Free/Paid entitlements.
- `platform-domain/src/deployment.rs` marks Workforce unprovisionable; catalog/API tests expect `product_unavailable`. Reserving a workforce namespace does not enable the product.
- `runtime.rs`, `kubernetes` and active `deploy-auth360-on-k0s` implement approved Kubernetes profiles and fenced lifecycle. A profile stays occupied with retained data even after retirement. Checked-in public provisioning selects Kubernetes; local Compose remains supported. No live server was created or production provisioning verified for this request.
- `apps/auth360-ui/src/server/platform.functions.ts` maps all 429 failures to capacity guidance. There is no current plan/sponsor model or payment integration evidenced by this flow. Accepted `platform-workspaces`, `platform-product-catalog`, `platform-local-provisioning` and the active k0s deltas remain authoritative for their existing concerns.

## Goals / Non-Goals

**Goals:** one account-wide policy projection for UI and admission, immutable attribution despite collaboration, atomic quota use, safe retained-resource lifecycle and an explicit commercial decision record.

**Non-Goals:** checkout or billing implementation, prices, purchases, automatic cluster expansion, arbitrary workforce servers, identity deduplication by email, destructive storage reclamation or live rollout. These artifacts are proposals, not approval of commercial terms.

## Decisions

### 1. Sponsoring account is the quota boundary

Proposed baseline: create one entitlement account for each platform principal. The principal's Personal workspace and every team workspace they create share that sponsor. Authorized members consume the workspace sponsor's allowance rather than their own; otherwise inviting another free member would replenish quota. Adding workspaces, transferring Owner roles or removing the original creator does not change sponsorship. A workspace cannot select a different sponsor from client input; sponsorship transfer is unsupported in this scope. Keep the sponsoring account when its human principal is disabled so quota and data cannot be orphaned into a fresh allowance.

Existing workspaces need an explicit backfill: Personal maps to its existing personal principal; team creation audit can establish the original creator if unique and valid. Conflicting or incomplete records require reviewed operator mapping, not whichever current Owner happens to log in. Multiple Owners remain valid workspace authorization and do not imply multiple sponsors. The UI calls this the “sponsoring account,” distinguishes it from “your plan” for collaborators, and exposes only a permitted account label plus aggregate counts.

Alternatives: per-workspace Free enables the bypass described by the user; per-acting-principal charges encourage collaborator rotation; a pooled organization billing entity adds transfer/commercial decisions not needed for this initial scope. A dedicated future organizational account can be proposed separately. This boundary limits one trusted account across workspaces; creating many separate verified identities is a separate abuse problem. Keep existing edge, login, team-creation and global infrastructure safeguards; do not claim this proposal prevents all multi-account abuse.

### 2. Policy and storage placement

Domain code defines plan/product eligibility, reservation accounting and safe reasons; application use cases combine those decisions with current workspace permissions. Adapters own PostgreSQL transactions and worker integration. API DTOs and OpenAPI belong to the platform boundary; generate `packages/auth360-platform-api-client`. Neither UI nor product databases resolve allowance.

Add forward platform migrations for entitlement accounts (principal anchor, plan assignment and revision), workspace sponsorship, deployment charge attribution and reservation state. Enforce a single immutable sponsor per workspace and one reservation per deployment with composite workspace/deployment integrity. Keep a policy revision and auditable administrative assignments. Active reservations are the authoritative usage ledger; counters, if used, must be transactionally maintained and reconciled. Prevent mapping changes through ordinary workspace rename/membership operations.

Free defaults to one retained Customer Identity reservation. Paid requires an explicit finite configured Customer Identity limit greater than one; no unlimited/null fallback. Operator versioned configuration supplies limits and a safe upgrade-information destination. Reject missing/invalid policy rather than grant capacity. Reserve plan assignment to a narrowly trusted administrative procedure with audit, outside workspace roles. The implementation may use an operator-only administrative command; it must not expose arbitrary plan assignment through the browser. No billing provider, purchase endpoint or automatic recurring subscription is added.

### 3. Admission sequence and production worker enforcement

Reuse durable intent and infrastructure reservation instead of adding an asynchronous quota service. Transaction order must be consistent across create, plan update, release and worker admission: lock the sponsoring account/policy, then workspace authority, then shared capacity/profile and affected deployment rows. Resolve a candidate sponsor before locking, then revalidate its immutable binding; migration/admin operations follow the same ordering. This revises existing workspace-first admission ordering and needs deadlock/race coverage.

1. Validate supported product and request; establish current resource authority without disclosing foreign sponsor data.
2. Under locks, resolve current authority and replay accepted idempotency before considering a new slot. Conflict on changed payload; return the original deployment for same payload even at the limit. Do not return a replay after actor authority is removed.
3. Evaluate current sponsor policy and reservation usage. Reserve one slot together with existing installation/workspace/port/custody bounds, durable intent, request key, job and audit. Any failure rolls back all new records/reservations. Existing twenty/five bounds remain independent until an operator explicitly configures/reviews safe replacements; Paid is not a bypass.
4. Before the first external effect, the trusted worker verifies current sponsor binding, valid reservation, current eligibility/policy revision, actor authority and lease/fence. Reuse one shared decision model across Compose and Kubernetes. An unstarted intent affected by policy withdrawal is held with an actionable policy reason. If a downgrade leaves too many unstarted reservations, select eligible admissions deterministically by persisted admission order under account lock; hold the excess. A policy update cannot fabricate extra admission or consume someone else's reservation.
5. Once effects have occurred, retries reconcile that existing reservation and retain data even if the account is now over limit. Established deployments remain operable. A reservation is not a claim of successful runtime readiness or future infrastructure availability.

The API is the synchronous admission boundary; worker checks close delayed execution and policy races. Client-side disabled buttons alone are insufficient. Preserve existing fencing, ownership, capacity, profile isolation and immutable endpoint guarantees from the active k0s change without editing that change's manifests.

### 4. Count retained servers, not just running containers

| Lifecycle event | Account allowance treatment |
| --- | --- |
| Accepted intent, requested, provisioning | Reserve immediately; admission failure before commit consumes nothing. |
| Ready, starting, stopping, stopped | Same slot; stopping does not free disk/custody. |
| Failed or interrupted with partial/unknown effects | Keep reservation and reconcile; retry the same deployment. |
| Retiring and retired with retained data | Keep slot and profile. No purge or automatic replacement is introduced. |
| Verified no-effect cancellation/failure | Audited one-time release only after fencing and confirming no runtime, data, secrets, backup or custody claim remains. |
| Existing deployments above limit or downgrade | Preserve reservations/data and data-preserving lifecycle; block additional creation. |

There is no current end-user Cancel provisioning action. Do not present one until a separately verified cancellation transition exists. The initial safe cancellation path can remain operator-only. Release never follows an HTTP disconnect, UI Back action, timeout, failed job status or retirement alone. Existing retained-data behavior means some failures require operator assistance rather than instant replacement; disclose that trade-off. Preserve idempotency tombstones: replay of a released request reports its original terminal intent and does not recharge or resurrect it; a deliberate new request requires a new key and full admission.

### 5. API/UI parity and upgrade communication

Add a workspace-scoped safe entitlement summary endpoint, proposed `GET /v1/workspaces/{workspace_id}/entitlements`, authorized for current members with no foreign resource disclosure. Return plan, eligible product(s), scope, used/reserved count, finite limit, remaining count clamped to zero, over-limit flag, policy revision, current can-create/reason and allowed upgrade-information action. Restrict account identifiers and upgrade management to permitted principals; aggregate usage cannot include names/IDs of other workspaces or customer identities. Permission denial takes precedence over offering a working Create control.

Admission and summary use the same policy model. The display is a timestamped snapshot, not a slot hold. Use stable bounded reason codes: `entitlement_limit_reached` (429), `capacity_unavailable` (429), `product_unavailable` (422), invalid fields (422), conflict (409), policy/sponsorship unavailable (503), current-role forbidden (403), and missing/foreign (404). Preserve compatible generic error structure where possible, extend the documented enum and update all BFF mappings. Failures contain no raw cluster diagnostics. If older consumers only understand generic quota, retain a documented compatibility projection during API-first rollout; never teach the new UI that every 429 means Upgrade.

The entitlement-owned summary component appears in workspace and creation review. Explain Free: one real Customer Identity server with the existing independent product setup/lifecycle; do not imply unavailable extra features. Explain Paid: configured higher eligible-server allowance, still subject to capacity. No extra collaborators, storage, support tiers or SLAs are promised. The companion UX change owns the surrounding route layout and environment copy and embeds this component rather than defining a second allowance calculation.

At a Free plan limit, a sponsor sees View upgrade options/Request a higher limit with a configured safe information/contact destination. Collaborators see Ask the sponsoring account owner. The link creates no payment or message automatically; if unavailable, say upgrades are not yet available and use existing support guidance. No made-up support address, price, checkout or instant activation. A successful trusted entitlement assignment refreshes the same policy projection but does not provision anything automatically.

SSR fetches the safe summary via the server-only BFF, keeps tokens/credentials out of hydration and preserves per-request caches, no-store and workspace isolation. Interactive review refreshes stale decisions after rejection. Native credential handoff remains untouched.

## Proposed assumptions requiring policy review

These are proposed acceptance rules, not claims about the current service or final commercial approval:

- Free means one retained Customer Identity server per sponsoring principal account across its workspaces, not one concurrent running server.
- Newly created team workspaces retain the creator's sponsor; membership changes never transfer quota.
- Stopped, failed-with-resources and retired-with-data servers continue counting. Only verified no-effect release is initially supported; no destructive purge is offered.
- Paid is a trusted operator assignment with a configurable finite allowance above Free; no online payment is needed to test enforcement.
- Existing resources above limits are preserved and creation-restricted, with existing data-preserving lifecycle allowed.

## Open commercial and rollout decisions

The user explicitly requested these remain visible. They are review gates, not choices silently resolved by the proposed baseline. If a chosen policy changes the rules above, revise proposal/specs/tasks before implementation or rollout.

| Decision | Current proposal posture | Gate |
| --- | --- | --- |
| Free scope/count approval | One retained Customer Identity server per sponsoring account | Product approval before implementation of fixed policy |
| Paid plan names, numeric limits and infrastructure guard configuration | No numbers promised; finite Customer Identity limit above one | Approved configuration before Paid activation; usable total is bounded by capacity |
| Workforce availability and future Free/Paid allowance | Remains catalog-only and rejected for both plans | Separate approved product/provisioning change before any enablement |
| Prices, currency, taxes, billing interval, trials and commercial terms | Unspecified; no published or charged price | Separate commerce approval |
| Billing provider, payment events, subscription reconciliation and refunds | Unselected; no payment implementation | Separate billing proposal and provider selection |
| Upgrade request destination and who approves exceptions | Configurable information/contact path; no automatic message or checkout | Approved real destination and operator process before advertising a request action |
| Existing team sponsor ambiguities and legacy exceptions | Explicit inventory/mapping; preserve all resources | Reviewed mapping and exceptions before enforcement cutover |
| Retained failed/retired resources, replacement/reclamation and retention duration | Count retained resources; no purge | Product/operations review before alternative slot-release or data policy |
| Downgrade timing, grace periods, expiry and special legacy plans | Preserve existing operation and block net-new creation; no automatic suspension | Approved rollout policy before enabling timed plan changes |
| Multi-account abuse controls beyond current safeguards | No claim that account quota prevents separate signups | Separate abuse/operations review for public scale |

## Risks / Trade-offs

- Sponsorship differs from current Owner → display the scope clearly, audit mappings and block unresolved attribution instead of granting a fresh Free allocation.
- Retained storage makes a retired server consume Free allowance → disclose before creation/retirement and offer operator review; do not weaken custody or introduce deletion to make counts look smaller.
- Split API/worker versions can bypass policy → stage migrations/contracts, drain or pause new admission during worker cutover, require a supported policy-aware worker version before enabling new creates.
- Account/global locks can contend → short transactions without external effects, consistent lock ordering, bounded retries and concurrency tests across workspaces and assignment changes.
- Paid capacity can be exhausted → separate entitlement and capacity reasons, retain installation bounds and never promise availability from payment.

## Migration Plan

1. Review baseline and decision gates. Inventory existing workspaces, deployments, jobs and retained custody; produce explicit account mappings and over-limit report without changing resources.
2. Add forward nullable schema and backfill idempotently in reviewable batches. Record all retained deployments, including retired ones; uncertain resources stay charged pending reconciliation. Quarantine missing mappings for new admission.
3. Deploy additive contracts and policy-aware API/worker with admission paused for cutover. Drain/fence old workers; reconcile queued/in-flight jobs and reservations. Do not resume creation with an old bypassing worker. Finish constraints only after mapping validation.
4. Enable one policy revision in both API admission and summary, then UI plan components; verify concurrency and data retention in disposable local fixtures and approved isolated Kubernetes rehearsals. Never use a production purchase or an unrequested product server as validation.
5. Roll back presentation independently. For enforcement faults, pause new creates, keep policy-aware workers or disable their new-create path, and retain schema/ledger/data. Do not downgrade to an API/worker combination that ignores reservations or erase quota history. Roll forward corrections with migrations.

## Open Questions

Final support wording and safe component placement can be resolved during UI review. All unresolved commercial and rollout policies are explicitly tracked in the decision table; schema readiness does not close those gates.

## Implementation decision record — 9 December 2026

The user explicitly approved the proposed Free baseline in this implementation chat: one retained Customer Identity server per sponsoring account across workspaces, including stopped and retained retired servers. Paid values, pricing/billing, upgrade destination, reviewed legacy mapping/exception decisions and production activation remain gated as listed above. Implementation is authorized; live activation is not.

### Reconciled workspace restriction

The saved, implemented `restrict-additional-workspaces` change takes precedence over the earlier assumption that new team creation is currently available. Keep `create_team` denied until a separately authorized subscription change. Sponsor/allowance aggregation covers Personal and explicitly mapped existing teams; no Paid server assignment enables additional workspaces. Tests seed legacy teams directly. Future team enrollment must reuse the creator sponsor if separately enabled.
