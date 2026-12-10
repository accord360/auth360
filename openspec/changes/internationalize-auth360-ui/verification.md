# Implementation verification — 10 December 2026

## Saved state and scope

Applied in /Users/akshaypc/Developer/auth360 on main at f0d22bd0e31b50f5c8870b857c1a11ddfb380cb6, preserving all existing dirty edits. The original a3b7 worktree is clean at snapshot 3324964bd70bb2c4e451f6792ce772c0e26760f2, whose parent/base is saved main; the saved checkout already includes that snapshot's work plus later changes. No merge/reset/checkout synchronization was performed. Starting patch/hashes and exact before-edit copies are preserved in /private/tmp/auth360-openspec-resume-20261210.

The maintained platform and Customer Identity apps/console already contained the English/Hindi catalogs, request-local runtime, pseudo locale and viewer-IANA formatter. Legacy apps were subsequently retired by their own active change; examples remain outside localization scope. The separately saved LanguageSwitcher adoption and vendor archive were preserved; this apply introduces no new Accord360 imports or migration. Further shared-component migration remains outside scope.

## Task/scenario evidence

| Tasks | Evidence |
| --- | --- |
| 1.1, 1.4, 2.4 | App/package indexes, localization README, app READMEs and reconciled design document maintained/legacy/example boundaries, catalog ownership, English defaults, internal en-XA and unchanged stored timestamps. |
| 1.2, 1.3 | localization.test.tsx and hindi-localization.test.tsx verify English/unsupported fallback, safe unknown messages/interpolation, number/plural cases, request cookie/Accept-Language selection, concurrent lazy metadata and safe preference POST/redirect validation. |
| 2.1–2.3 | Catalog reference/placeholder tests, 225 maintained UI tests and production routes cover platform discovery/workspaces/creation, administrator/customer consoles and hosted signup/recovery/proof/error/passkey/consent. Real disposable signup, local captured activation email, password sign-in, consent, callback and Personal workspace passed, with independent administrator session denial. |
| 3.1–3.3 | instantDate/ViewerInstant/NativeInstant preserve explicit instants versus dates/durations and render neutral SSR placeholders. Added bounded fallback for out-of-range epoch values in console projections; connected-service counts now use selected locale. Production browsers assert viewer zones, date rollover and New York DST, including native passkey activity under CSP without a module/hydration script or session serialization. |
| 4.1–4.3 | Both UI typechecks/builds, focused lint/format, contract drift/coverage, diff checks and strict validation pass. Production browser matrix: 144 EN/HI routes at 320/1280px in Kolkata/Honolulu; four English/pseudo New York DST cases, concurrent English/pseudo SSR, reduced-motion/keyboard guided creation, native language fallback and no page/hydration errors. |

Production browser output is in /private/tmp/auth360-openspec-resume-20261210/browser.log. The real API signup-to-workspace fixture result is in real-hosted-signin.log; its screenshot was inspected. Build/type/unit/lint/contract outputs are alongside those logs. Native forms retain their bounded display-only/hash-authorized enhancements and normal security boundaries. All catalogs retain exact English/Hindi key/placeholder parity.

No live provider/Kubernetes/production rollout or credential reset was performed. Browser creation/handoff/console steps use deterministic API fixtures; real signup/activation/sign-in/callback uses new disposable API databases and a local mail sink. These scopes are distinct and no real managed server provisioning is claimed.


## Managed gateway language regression — 2026-12-10

Reproduced the reported failure on the authenticated managed `/customer-identity/f7a73e63-c96d-40d2-bdfa-723ad908581a/admin/account` page through localhost:3000: selecting Hindi reverted to English. Both the gateway and product mounted-request cookie boundary omitted `auth360_locale`; the gateway also discarded its response cookie. They now allow the exact display-preference cookie alongside appearance. Root Path/no-Domain response restrictions and platform/sibling credential isolation remain enforced.

Gateway regressions passed (2 tests), both maintained UI suites passed (225 tests in 31 files), and Customer Identity typecheck passed. Added mounted POST/redirect/follow-up Hindi rendering coverage and malformed preference/platform-cookie isolation assertions. Rebuilt the customer UI and gateway locally, pinned the reviewed UI image using the existing UI-upgrade helper, and verified all services healthy. Actual Chrome selection on the managed administrator login page translated to Hindi and persisted after reload; screenshot: `/private/tmp/auth360-local-restart-20261210/managed-language-hi.jpg`. English was restored afterward. The earlier session-expiry limitation was resolved in a subsequent authorized retest: a fresh temporary Chrome tab reached the signed-in managed `/admin/account` page using the existing session. Selecting Hindi changed the heading to `आपका खाता`, profile labels and actions translated, and Hindi remained selected after reload on the same account URL. Switching back to English restored `Your account` and English labels. No credentials were entered/reset, profile fields submitted or sessions replaced; the temporary tab was closed. Screenshot: `/private/tmp/auth360-local-restart-20261210/managed-account-hindi-reload.jpg`.
