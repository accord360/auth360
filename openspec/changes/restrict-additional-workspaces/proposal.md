# Proposal

## Why

Additional workspaces must require premium entitlement, but no authoritative subscription system exists. Deny creation until one exists while keeping signup and personal workspace use working.

## What Changes

- **BREAKING**: deny user-created additional workspaces through the platform API and remove the creation form.
- Explain current unavailability without a billing provider, caller-asserted entitlement or upgrade destination.
- Preserve automatic personal enrollment, existing team data, memberships and invitations, and identity server creation.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `platform-workspaces`: suspend additional workspace creation pending authoritative subscription support.

## Impact

Platform workspace operation, overview/help/settings presentation, focused tests and documentation. Existing POST contract remains, returning 403 after current authentication. No database, configuration or deployment change. Existing teams and invitation acceptance remain governed by current access policy; revoking access is outside this request. Local implementation explicitly requested by the user; no publication or deployment.
