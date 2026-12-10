# Platform server allowance and operator cutover

A sponsoring account is anchored to a validated platform principal, never an email
or the collaborator who presses Create. Free permits one retained Customer Identity
server across its sponsored workspaces. Stopped, failed and retained retired servers
continue counting. A retry or start uses the existing reservation. Workforce remains
unavailable. Paid is an audited operator assignment with a finite configured limit
above Free; it adds eligible server allowance, subject to independent infrastructure
capacity. No price, support tier, SLA, checkout or billing subscription is defined.

Additional workspace creation remains denied by `restrict-additional-workspaces`.
A Paid server assignment does not enable workspace creation. Personal enrollment
binds the new workspace to its principal account; existing teams require reviewed
mapping. Invitations, membership and Owner changes never transfer sponsorship.
Disabling a principal does not discard its charged resources.

## Review before activation

Migration 8 adds nullable legacy sponsorship and a reservation ledger without moving,
stopping or changing any deployment or endpoint. Missing policy or unresolved
sponsorship blocks new creation. Existing authorized status and configuration access
remain available. Do not activate on an installation until its legacy mappings and
exceptions are reviewed and all workers are policy aware. No production cutover was
authorized as part of this implementation.

Use the platform installation's existing `AUTH360_PLATFORM_DATABASE_URL` (or `_FILE`)
and `AUTH360_PLATFORM_INSTALLATION_ID`. Never point these at a product database.
The trusted command has no HTTP counterpart and requires database/operator custody;
workspace roles cannot assign a plan. It never sends a message or provisions a server.

1. Pause new admission and drain/stop old workers. Keep the platform's normal
   installation ownership checks; apply the forward migration with the new binary.
2. Run `cargo run --locked -p auth360-api --bin platform-entitlements -- inventory`.
   This command uses a read-only connection, checks the existing installation/schema,
   and never migrates. Review workspace IDs, Personal principals, recorded creator
   candidates, all retained server counts, account usage and over-limit indicators.
   This inventory is privileged operator data, never a browser response.
3. Record an audit/change reference in `AUTH360_PLATFORM_OPERATOR_REFERENCE` and set
   `AUTH360_PLATFORM_ENTITLEMENT_CONFIRM=reviewed-policy-aware-workers` only after
   reviewing the worker cutover. Use `... -- map WORKSPACE_UUID ACCOUNT_UUID` for each
   approved mapping. Personal history identifies its principal; ambiguous team
   creation history needs an explicit decision. Mapping is idempotent, does not
   transfer existing sponsorship, and charges every retained deployment, including
   retired ones. Uncertain legacy effects are treated as established.
4. Supply reviewed policy JSON to `... -- configure /absolute/path/policy.json`.
   Each change requires a strictly increasing positive `revision`. The shape is
   `{"revision":1,"enabled":false,"paid_limit":null,"upgrade_url":null}`.
   Keep `enabled:false` through the cutover. A Paid limit must be an explicit integer
   from 2 through 1,000,000; this validation ceiling is not a commercial allowance
   or infrastructure capacity promise. No production Paid value is supplied here.
   An optional upgrade URL must be HTTPS without userinfo or a fragment; approve
   the real information/contact destination before advertising it.
5. Deploy policy-aware API and workers, reconcile outstanding jobs/reservations and
   review the inventory again. Configure a new policy revision with `enabled:true`
   only after approval. `... -- assign ACCOUNT_UUID paid` requires a valid configured
   Paid limit; `... -- assign ACCOUNT_UUID free` preserves established resources.
   Drain old workers rather than relying on process restart alone. Migration 8's
   effect-gate trigger rejects old workers starting an unreserved new intent.
6. Deploy the additive API before the UI. Validate the summary, create admission,
   no-store native handoff and retained lifecycle in an approved isolated rehearsal.

The CLI argument placeholders above denote reviewed UUIDs and file paths. The `...`
means the same `cargo run --locked -p auth360-api --bin platform-entitlements` prefix.
All configuration, assignment, mapping and no-effect release writes record the
operator reference. Operator outputs contain no product secrets.

## Admission and recovery

Create preflights current authority, locks policy/account before workspace and shared
capacity, rechecks authority, and replays accepted payload-bound keys before checking
new allowance. The reservation, deployment, custody/port allocation, idempotency,
job and audit commit together. The worker checks the current policy again before
its first effect. Established effects retain their reservation through reconciliation.
After a downgrade, established resources have priority; unstarted reservations are
considered in persisted admission order. Excess intents show a policy hold and retry
after policy review, without exhausting worker retries or losing their reservation.

Five non-retired servers per workspace, twenty installation-wide, available local
ports and independent Kubernetes custody profiles remain capacity limits. Retired
custody profiles and port identities are not recycled by an allowance change.
Account allowance is not a claim that infrastructure or OAuth setup is ready.

Only a Compose intent with a durable proof that it never crossed the effect gate,
no protected material, observations, installed version or custody claim can use
`... -- release-no-effect WORKSPACE_UUID DEPLOYMENT_UUID`. This operator-only action
locks the workspace/account, fences queued/leased jobs and leaves a terminal
idempotency tombstone. Repeated release cannot grant another slot. Kubernetes
profile claims and uncertain effects cannot be released by this procedure; ask the
operator to reconcile them. No purge or end-user cancellation is introduced.

For enforcement faults, configure a newer disabled policy, retain the ledger and
keep policy-aware workers. Roll UI presentation back independently. Do not downgrade
to an API/worker pair that ignores reservations, erase reservations, reset passwords
or delete customer data to recover allowance. Established data-preserving operations
remain available, including over-limit recovery. Roll corrections forward.

## What users see

Workspace and creation review show the same API summary: effective plan, eligible
product, sponsoring-account scope, used/limit/remaining, over-limit state, policy
revision, observation time and current create reason. Aggregates expose no identities
from other workspaces. A snapshot never holds a slot. An unavailable summary disables
new intent; an accepted uncertain request can still be resumed with its original key.

An entitlement denial offers the configured information path to the sponsor, or asks
a collaborator to contact the sponsoring account owner. Without a destination,
upgrades are explicitly unavailable. Capacity denial asks for operator review and
does not suggest upgrading as a remedy. No UI action assigns Paid.

Unresolved production decisions remain: actual Paid limits, pricing/currency/taxes,
billing provider/events, approved upgrade destination and exception authority,
legacy mappings, downgrade timing, retention/reclamation policy and future Workforce
eligibility. Schema and local test readiness do not close these decisions.
