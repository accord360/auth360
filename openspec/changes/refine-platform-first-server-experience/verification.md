# Implementation verification — 10 December 2026

## Existing implementation reconciled

The saved checkout already implements trusted provisioning-context API/BFF projection, backend-specific developer/managed wording, Personal workspace discovery, guided two-field review, durable tab-scoped creation intent and per-server retained lifecycle/handoff guidance. Entitlement display consumes the companion authoritative summary/panel. Additional workspace creation remains denied by its separate change; no Paid server assignment changes that restriction.

## Task/scenario evidence

| Tasks | Verified behavior |
| --- | --- |
| 1.1–1.3 | Real PostgreSQL/HTTP session_lifecycle fixtures verify trusted Compose/Kubernetes presentation, missing runtime 503 and foreign 404, with generated platform contract drift/coverage passing. Browser Kubernetes creation uses managed copy without Compose commands; existing servers use persisted backend/endpoints. Owning guides describe the API/BFF boundary. |
| 2.1 | Real signup/activation/sign-in/consent/callback reaches the automatically created Personal workspace. Screenshot inspected; empty/returning/restricted-role rendering, Workforce coming-soon and no extra workspace creation are covered by maintained UI tests. |
| 2.2–2.3 | Production browser tests exercise labelled validation/focus, Tab navigation at 320px, Edit/review, accepted-ID focus, retained input after stale quota, and identical request key/payload after possible-commit error plus reload/resume. The UI now uses an explicit BFF conflict flag rather than comparing translated prose. A confirmed conflict offers Review existing servers and an explicit Start a new request action; the Hindi browser case verifies the old intent is retained until that choice, no request is sent by clearing it, and edited submission uses a new key. Uncertain results never offer that abandonment action. |
| 2.4 | UI README/getting-started/handoff guidance matches native, no-store, independent product administration and truthful no-invitation behavior. |
| 3.1–3.2 | GettingStarted/status/handoff tests cover pending+ready coexistence, failure/retry, stopped/retired retention, missing/untrusted address metadata, consumed/expired handoff and restricted roles. Production native handoff/recovery tests preserve secrets and independent product login. The never-rotated recovery database test passes. |
| 3.3–3.4 | Companion panel/summary is embedded in workspace and review. Tests cover Free/Paid configured values, preserved over-limit resources, collaborator guidance, capacity denial and unavailable policy without client-side quota constants, checkout or fictional pricing. |
| 4.1–4.3 | 224 UI tests, both UI typechecks/builds, focused lint/format, generated contracts, diff and strict validation pass. Real disposable signup→activation→sign-in→Personal workspace passes. Deterministic production API fixtures cover discovery→review→accepted status→native handoff/recovery→independent product console links, with keyboard/mobile/reduced-motion and secret checks. |

## Limits

The journey is verified across real disposable identity APIs and controlled provisioning/API/browser fixtures, not a live worker creating a public Kubernetes/Compose customer stack. No live Kubernetes/provider/product-server readiness is claimed. Current deployment/operator policy is not configured or bypassed by these tests. Commercial rollout values remain owned by the entitlement change. Logs: /private/tmp/auth360-openspec-resume-20261210. No production deployment, account reset, purchase or external email occurred.
