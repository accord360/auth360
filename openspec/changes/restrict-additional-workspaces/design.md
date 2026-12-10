# Design

## Context

Enrollment owns atomic personal workspace creation. The authenticated POST /v1/workspaces endpoint and Start server function call the additional-team operation, which previously permitted twenty lifetime creations.

## Decisions

Deny at the shared additional-team operation with the existing Forbidden result. Retain BFF/session authentication, closed request validation and the existing safe HTTP 403 mapping. No user or configuration value can enable creation. Leave enrollment and deployment creation unchanged.

Replace the overview form with static availability guidance, remove obsolete creation instructions from help/settings, and retain existing workspace navigation. No working upgrade destination or subscription implementation is introduced.

Existing team membership and invitation semantics remain intact. Tests seed legacy teams directly to retain coverage of their authorization and concurrency behavior. Existing invitations can still add a membership; a strict personal-only access policy would require a separate decision and migration, outside this scope.

## Risks and validation

Consumers previously creating teams receive 403. No schema or contract shape changes. Verify direct operation denial, authenticated HTTP denial, personal enrollment and existing membership behavior using disposable PostgreSQL fixtures. Verify SSR presentation, typechecks and production builds. The separate directory fix restores existing terminal-retirement behavior in presentation and preserves API authority/revision checks.

## Non-goals

Billing, entitlement assertion, upgrading, identity-server limits, membership revocation, live data changes and deployment.
