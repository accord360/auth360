## Why
The Customer Identity Audit log requests a nonexistent created_at field and hides the actual event timestamp, target and attribution plane returned by the API.

## What Changes
Display occurred_at_seconds using existing viewer-local date/time formatting, plus actor, target and localized attribution plane. Preserve search, cursor pagination and missing-actor behavior. No API, database, authentication or shared-component changes.

## Capabilities
### New Capabilities
- `audit-event-presentation`: Accurate administrator audit table projection.
### Modified Capabilities
None.

## Impact
Customer Identity console workflow, presentation and English/Hindi catalogs; UI-only local image upgrade. Existing data and API remain unchanged.
