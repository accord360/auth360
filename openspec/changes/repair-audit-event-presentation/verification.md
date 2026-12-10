# Verification — 10 December 2026

All three tasks passed. The audit workflow now selects action, actor_id, target_id, plane and occurred_at_seconds from actual API rows. Existing ViewerInstant supplies neutral SSR and browser-local date/time/zone. Attribution labels/values use matching English/Hindi keys; unknown planes retain raw text and missing actor remains an em dash.

- Both maintained UI suites: 228 tests passed in 32 files, including three new audit regressions (API-shaped row, nullable actor/target/time presentation, unknown plane and Hindi attribution).
- Both maintained UI typechecks passed. Customer Identity production Docker build passed.
- Strict validation: all 12 active changes passed. Whitespace integrity passed.
- Built only the Customer Identity UI; reviewed image sha256:2c46930ecdac295a23661706a86585652a9ae61cb4fe37bdffd0b53e249775eb. UI-only helper preserved database/API/mail pins and data volumes. Previous rollback manifests were copied and verified offline at /private/tmp/auth360-audit-20261210 before the next upgrade. All 12 Auth360 services healthy afterward.
- Actual signed-in managed Passkey Playground audit route through localhost:3000 showed 25 populated events, target IDs, Administrator/Customer/Protocol attribution, missing actor markers and formatted November 14 event dates with times and GMT+5:30 (English) / IST (Hindi). Browser formatting replaced neutral initial placeholders. Filtering passkey reduced visible results to five matching rows; clearing and Next page loaded different populated rows and preserved cursor navigation. Hindi translated headings/plane values/time format; English restored. No account/credential mutations or database fixture operations were used.

Screenshots and logs stay outside Git: /private/tmp/auth360-audit-20261210/audit-filtered-en.jpg and audit-hi.jpg, /private/tmp/auth360-audit-tests.log, auth360-audit-types.log, auth360-audit-build.log, auth360-audit-upgrade.log. User-owned browser tabs were preserved; temporary verification tab closed. No production deployment, push or OpenSpec archive.
