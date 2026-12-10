# Design

## Context

See proposal.md. The current platform, Customer Identity native hosted documents and
Customer Identity administrator/customer console package have no existing translation
catalog or locale negotiation. Visible strings are embedded in TSX and workflow
metadata. Several activity screens hardcode UTC or use server-default formatting;
platform pages print raw API instants. Native documents already use bounded scripts
with explicit CSP hashes and never hydrate credentials.

The maintained surfaces are `apps/auth360-ui`, `apps/customer-identity-ui` and their
Auth360-owned `packages/customer-identity-console` presentation. Shared primitive
mechanics stay in `packages/identity-core-ui`; app-specific wording stays in Auth360.
`auth360-web-old` and `auth360-api-old` are explicitly preserved legacy deployables
according to the app index and project instructions. Sales Genie and basic-example
are examples, not the current platform/Customer Identity UI entry points. They are
included in the inventory but not implementation absent a separate expansion decision.
No existing locale system in these preserved surfaces is adopted by the new apps.

## Goals / Non-Goals

**Goals:** external catalogs for application-owned text and accessible names; safe
English fallback; pseudolocale verification; request/browser locale continuity;
viewer-browser IANA time-zone correctness for real instants.

**Non-goals:** production translations into an unrequested language, translating
user data or protocol fields, API/database changes, modifying stored instants,
shared-component adoption, legacy/example expansion, deployment or billing.

## Decisions

1. Keep a small Auth360-owned localization runtime and catalogs, reusable by the two
   maintained apps and their console presentation. Use explicit stable message IDs,
   parameter substitution and native Intl number/plural/date formatting. No external
   translation service, provider key or dependency is necessary for English and the
   pseudolocale. Missing translations resolve to reviewed English. Catalog entries
   contain text, never executable HTML.
2. Resolve supported locale from a non-secret preference and bounded browser language
   negotiation. Server resolution is request scoped, never a mutable selected-locale
   global. Browser initial locale comes from the server document language. Preference
   changes use safe same-origin navigation and reload so hydration begins consistently.
   Keep authentication return paths and credential forms intact. A test pseudolocale
   expands/accent-marks prose while preserving interpolation placeholders and identifiers.
3. Bind all app-owned JSX text, accessibility attributes, validation/action errors and
   workflow/help metadata to catalogs. Do not translate user names, emails, identifiers,
   URLs, JSON examples or protocol enums. Treat runtime error codes with the existing
   bounded friendly message mapping, never expose upstream diagnostics as translations.
4. Distinguish instants from date-only/duration fields at presentation boundaries.
   Render instants with machine-readable datetime and a neutral server placeholder;
   format in the browser with its `Intl.DateTimeFormat().resolvedOptions().timeZone`.
   Initial hydration uses the same placeholder. A bounded display-only native-document
   formatter runs under the existing CSP script-hash mechanism; it does not hydrate
   native forms or read secret inputs. Avoid server environment zone defaults and
   never rewrite API/storage timestamps. Show a zone label to make offsets unambiguous.
5. Test actual production SSR/native and hydrated content in multiple browser zones,
   including midnight rollover and New York DST. Concurrent English/pseudo renders
   must be isolated. Retain existing imports pending Storybook review.

## Risks / Trade-offs

- First-request browser zone is unavailable to SSR → neutral initial placeholder;
  render the correct local time after browser capability is available, never guess.
- Catalog extraction may touch protocol values → audit against routes/contracts,
  typechecks and authentication browser regressions, retaining data unchanged.
- Native CSP forbids added scripts without hashes → use the existing explicit hash
  construction; verify native forms contain no hydration bundle or secret serialization.
- Locale request contamination → concurrency tests plus production SSR locale checks;
  no shared selected-locale variable.
- Long pseudo text can expose layout issues → check 320px, keyboard and enlarged text.

## Migration Plan

No persistence or API migration. Validate planning before product changes, then add
runtime/catalogs, connect locale to maintained server/browser entry points, externalize
text and replace instant presentation. Run unit/type/build/browser and secret checks.
Rollback app presentation independently; no stored data or protocol semantics change.

## Authorization

The user requested implementation of internationalization and viewer-browser timezone
support, then explicitly directed strict OpenSpec planning before product code and
application of the validated work. That authorizes apply after planning validation;
there is no additional commercial or deployment approval implied.

## Saved-checkout reconciliation — 10 December 2026

The maintained platform, Customer Identity UI and console localization/runtime are already implemented, with English/Hindi public choices and an internal pseudolocale. The legacy apps were subsequently removed by the separate `remove-retired-auth360-apps` change; their historical records and the examples remain outside localization implementation. This supersedes the original inventory's preservation status, without expanding scope.

The saved checkout also already contains a separately supplied Accord360 LanguageSwitcher archive and its narrowly adopted locale control, documented in `vendor/README.md`. Preserve that existing work. This apply adds no Accord360 imports or broader migration; further component adoption remains outside this change. Verify imports against the saved starting state instead of reverting independent changes to recreate the older planning baseline.
