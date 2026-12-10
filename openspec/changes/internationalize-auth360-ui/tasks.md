# Tasks

## 1. Locale and message foundation

- [x] 1.1 Inventory maintained, preserved legacy and example surfaces and existing localization; document scope and component-adoption hold, verifying app indexes and imports.
- [x] 1.2 Add Auth360-owned English catalog/runtime and pseudolocale with safe parameter, number and plural handling; verify missing locale/message fallback, escaping and count tests.
- [x] 1.3 Resolve locale per request and preserve it in browser initial document/hydration; add safe preference selection and verify concurrent locale isolation and unsupported preference fallback.
- [x] 1.4 Document catalog ownership, adding messages/locales and safe preference behavior; verify documented commands and no new Accord360 component imports.

## 2. Maintained text surfaces

- [x] 2.1 Externalize platform landing, shell/workspace, first-server, status, settings/reports, validation/errors and native invitation/handoff wording and accessibility text; verify English and pseudo rendered/unit cases and unchanged credential boundaries.
- [x] 2.2 Externalize Customer Identity administrator/customer console workflow, fields/help/navigation/errors and accessibility text; verify catalog coverage, current imports, scoped context and existing unit tests.
- [x] 2.3 Externalize hosted login/signup/recovery/consent/passkey/activity and native administrator text; verify production native forms, CSP, no hydration of credentials and authentication browser regressions.
- [x] 2.4 Update affected guides with maintained/legacy scope, English defaults and test-locale usage; verify relative links and explicit shared-component adoption hold.

## 3. Viewer-local instants

- [x] 3.1 Audit every maintained instant display and add a shared viewer-IANA formatter with honest initial SSR placeholder; verify invalid input fallback, date-only/duration preservation and hydration consistency.
- [x] 3.2 Integrate platform and Customer Identity hydrated/native instant presentation without changing API/storage UTC; verify multiple browser zones, midnight rollover and New York DST boundaries.
- [x] 3.3 Document first-request fallback and display-only native script behavior; verify CSP/secret boundaries and no server-zone flash in production HTML.

## 4. Integrated acceptance

- [x] 4.1 Run maintained UI typechecks, unit tests, lint/format and production builds plus relevant contract/diff checks; record exact results and any unavailable cases.
- [x] 4.2 Run production browser English/pseudo, locale preference/fallback, concurrent SSR, 320px/keyboard, native authentication and timezone cases; inspect evidence and report precise limitations.
- [x] 4.3 Run strict OpenSpec validation and reconcile each scenario with evidence, ensuring no shared-component migration, legacy expansion or deployment is claimed.

## Workflow follow-up

- Sync/archive after implementation review and acceptance; no production activation is part of this request.
