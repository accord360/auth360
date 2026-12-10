# Verification

English and Hindi catalogs contain 1788 identical keys with exact placeholder parity. All 1,524 opaque keys were migrated bijectively to semantic keys; no opaque keys remain in maintained apps/packages/scripts. All 1,532 retained original English values remain unchanged. Eight additional verified DOM/HTTP nonmessage artifacts were restored as literals and removed from both catalogs. Complete-message compositions were added for counts and Hindi word order; original fragments remain available.

Maintained UI regression suite: 198 tests across 31 files pass, including Hindi key/placeholder checks, preference negotiation/persistence, request isolation, generated field metadata, validation, escaped interpolation and real native login/consent in both languages. Platform and Customer Identity typechecks and production builds pass. Focused lint and formatting pass. API field catalog generation produces identical output on consecutive runs.

`scripts/test-hindi-localization.mjs` passes 20 production route renders across English/Hindi and Asia/Kolkata/Pacific/Honolulu: platform discovery, workspaces and first-server creation, Customer Identity administrator and hosted customer login. Browser-zone timestamps include date rollover, preferences survive native form submission and reload, and no page/hydration errors occur. The test uses disposable API responses and automatically stops previews; it does not exercise live authentication or mutate a database. Native consent is covered by rendered-route unit tests with sealed security cookies. Existing timezone unit tests also cover New York DST.

The browser found opaque Origin submissions caused by the existing no-referrer policy. Preference POSTs now also accept opaque origins when browser-controlled Fetch Metadata explicitly says same-origin; cross-site/same-site-only/missing proof is rejected by focused tests. Authentication form guards remain unchanged.

Legacy apps/examples and shared-component adoption remain outside this localization change. No production activation or deployment occurred. Broader paused OpenSpec work remains paused.

A final fallback audit also localized missing account/directory names, record/service labels and the overview fallback without translating supplied user values.

Consent layout selectors use stable data attributes rather than translated accessibility labels; platform account sidebar copy is also localized.


## Managed gateway language regression — 2026-12-10

Reproduced the reported failure on the authenticated managed `/customer-identity/f7a73e63-c96d-40d2-bdfa-723ad908581a/admin/account` page through localhost:3000: selecting Hindi reverted to English. Both the gateway and product mounted-request cookie boundary omitted `auth360_locale`; the gateway also discarded its response cookie. They now allow the exact display-preference cookie alongside appearance. Root Path/no-Domain response restrictions and platform/sibling credential isolation remain enforced.

Gateway regressions passed (2 tests), both maintained UI suites passed (225 tests in 31 files), and Customer Identity typecheck passed. Added mounted POST/redirect/follow-up Hindi rendering coverage and malformed preference/platform-cookie isolation assertions. Rebuilt the customer UI and gateway locally, pinned the reviewed UI image using the existing UI-upgrade helper, and verified all services healthy. Actual Chrome selection on the managed administrator login page translated to Hindi and persisted after reload; screenshot: `/private/tmp/auth360-local-restart-20261210/managed-language-hi.jpg`. English was restored afterward. The earlier session-expiry limitation was resolved in a subsequent authorized retest: a fresh temporary Chrome tab reached the signed-in managed `/admin/account` page using the existing session. Selecting Hindi changed the heading to `आपका खाता`, profile labels and actions translated, and Hindi remained selected after reload on the same account URL. Switching back to English restored `Your account` and English labels. No credentials were entered/reset, profile fields submitted or sessions replaced; the temporary tab was closed. Screenshot: `/private/tmp/auth360-local-restart-20261210/managed-account-hindi-reload.jpg`.
