# Proposal

## Why

Existing five-per-workspace and twenty-installation server bounds do not express a free account allowance and can be approached across multiple workspaces. Public onboarding needs a clear free trial workflow and account-wide admission rules that protect real infrastructure under concurrent creation without promising capacity or commercial terms that have not been decided.

## What Changes

- Propose Free with one retained Customer Identity server per sponsoring platform account, aggregated across its Personal and team workspaces. An account is a trusted platform principal, not an email, workspace, or whichever collaborator presses Create.
- Bind each workspace to one stable sponsoring account and each deployment to its charged entitlement account; membership/Owner changes do not refresh allowances. Existing ambiguous sponsorship requires explicit reviewed mapping.
- Define Paid as an operator-authorized entitlement with configurable finite limits above Free for eligible products, subject to independent installation, workspace, custody-profile and cluster capacity limits. No numeric paid allowance, price, SLA or feature bundle is promised.
- Reserve allowance atomically with authorized intent/idempotency/jobs/audit; preserve the reservation through provisioning, retries, stop, failure and retained retirement. Release only with verified absence of retained resources; no purge is introduced.
- Show the effective plan, scope, usage, free capabilities and configured paid benefits in the workspace and before provisioning, using the same policy as API/worker admission. Distinguish entitlement exhaustion from unavailable capacity, permissions and unavailable products.
- Define a non-purchasing upgrade request/contact path until commercial and billing decisions are made; only trusted administrative changes can activate Paid.
- **Behavior change:** a new server creation that fit today's per-workspace bounds can be denied by the new cross-workspace entitlement. Preserve existing deployments and data, including over-limit resources, with a reviewed rollout/backfill.

## Capabilities

### New Capabilities

- `platform-server-entitlements`: account sponsorship, Free/Paid allowances, transactional admission and reservation lifecycle, safe allowance display, upgrade path and non-destructive rollout.

### Modified Capabilities

- `platform-local-provisioning`: qualify creation and multiple-server acceptance by product entitlement as well as infrastructure limits, preserving local isolation and retained lifecycle.

## Impact

Future work spans API-owned platform contracts, platform domain/application/adapters, forward PostgreSQL migrations, durable worker admission, BFF/UI and the independently generated platform client. Add trusted versioned plan/limit configuration and administrative entitlement assignment; no browser-supplied plan, payment provider, checkout, charges, product server, deployment or infrastructure purchase is part of this request.

`refine-platform-first-server-experience` owns the surrounding onboarding layout and environment wording; this change alone owns plan facts, allowance components and block/upgrade semantics. Active `deploy-auth360-on-k0s` already provides Kubernetes reservations and capacity/custody guards; retain those independent gates and add entitlement checks without redefining its manifests or custody lifecycle. Workforce is currently catalog-only and rejected by API/domain code: Free and Paid remain unable to provision it. Future Workforce eligibility, pricing, billing provider, exact paid limits, legacy sponsorship and rollout/downgrade exceptions remain explicit review decisions in design.md. Planning completion is not approval of these commercial policies or live capability evidence.
