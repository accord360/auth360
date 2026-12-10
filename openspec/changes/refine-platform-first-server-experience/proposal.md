# Proposal

## Why

A verified new user reaches an automatically created Personal workspace, but the first-server form describes local Docker even on the public Kubernetes configuration. The first-use journey should explain what Customer Identity creates, who administers it, and the next useful action without suggesting that runtime readiness completes application setup.

## What Changes

- Refine the existing public entry → signup/activation/sign-in → Your workspaces → Personal workspace → Customer Identity discovery → guided creation → status → administrator handoff journey; keep `/workspaces` as the sign-in destination.
- Explain that the Personal workspace already exists, a server owns independent customer data and product administrators, and workspace roles grant no product session.
- Make the addressable creation page an understandable guided flow with field help, review, validation, safe resubmission, and recovery for empty, pending, failed, stopped, retired and ready states.
- Derive deployment copy from trusted API runtime configuration and persisted deployment backend. Public Kubernetes screens use managed-service language; applicable local Compose guidance stays in local developer contexts and operator documentation.
- Consume the allowance summary and block/upgrade reasons owned by `define-platform-server-entitlements`; do not define plan policy or duplicate its entitlement requirements.
- Keep Workforce visibly coming soon and uncreatable. No product launch, platform redesign, payment flow, authentication redesign or provisioning implementation is included in this planning request.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `platform-console`: first-use guidance, environment-aware creation and status presentation, administrator explanation, and recovery without weakening existing SSR or secret boundaries.

## Impact

Future implementation touches `apps/auth360-ui` routes/features and server-only BFF, safe API runtime presentation contracts in platform adapters, and generated `packages/auth360-platform-api-client`. No product persistence or identity-plane changes are intended. No database migration is expected for this change; existing deployment backend/endpoints are already persisted. A safe additive installation presentation contract is needed before creation. Deploy API support before UI consumers; missing configuration must never default to local copy. Update affected UI/API/deployment guides.

Overlap: active `deploy-auth360-on-k0s` owns backend selection, public endpoints, custody, capacity and delivery. This proposal consumes those implemented boundaries and corrects presentation only; it does not edit that active change or claim its remaining live acceptance. `relay360-identity-mail` owns mail delivery, not a new activation flow here. The companion entitlement proposal owns all plan display facts and upgrade semantics; this change owns their placement in the observed journey. Implementation requires reviewed planning; no code, deployment, purchases or pushes are authorized here.
