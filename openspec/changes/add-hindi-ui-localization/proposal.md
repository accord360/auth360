# Proposal

## Why

Auth360 currently exposes English and a test pseudolocale, and opaque message keys make its catalog hard to maintain. The user requested Hindi first, with English and हिन्दी as the only visible language options, plus readable camelCase keys throughout the migrated set.

## What Changes

- Add a natural Hindi catalog with exact English key and placeholder parity.
- Present English and हिन्दी in language controls; retain the pseudolocale for internal tests.
- Reuse request-scoped locale negotiation, preference persistence, hydration continuity and browser-zone formatting.
- Rename opaque keys to descriptive camelCase names and update direct/indirect references, tests and maintained generated inputs.
- Audit and fill missing application-owned text across current platform and Customer Identity administrator/customer/hosted screens, preserving technical values and existing components.

## Capabilities

### New Capabilities

- `ui-localization`: Hindi availability, maintainable key names, full catalog parity and public-language selection; additive to the paused internationalization proposal.

### Modified Capabilities

None. Existing authentication, route and storage behavior remains binding.

## Impact

Auth360-owned catalogs/runtime, maintained UI text sites, generated field-label inputs, language controls, tests and documentation. No API, database, infrastructure or billing changes. No legacy/example expansion, new shared-component adoption, commit, push or deployment. The broader OpenSpec changes remain paused; this Hindi and key-renaming request is explicitly authorized for implementation after planning validation.
