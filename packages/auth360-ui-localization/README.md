# Auth360 UI localization

Maintained platform and Customer Identity administrator, customer and hosted screens use English (`en`) and हिन्दी (`hi`). The legacy console and example apps are outside the maintained localization scope. Public controls offer these two languages; `en-XA` remains an internal test locale.

A saved `auth360_locale` cookie takes precedence over weighted browser language preferences. Hindi variants such as `hi-IN` resolve to Hindi. Unsupported locales fall back to English. Preference changes use the existing same-origin POST with a local return path. SSR resolves language per request; lazy module metadata resolves at render time, avoiding cross-request language leakage. Hydrated content uses the document language.

Use descriptive camelCase message keys, with a meaningful namespace for related plural or validation messages. Never generate opaque hash keys. English and Hindi catalogs must have identical keys and interpolation placeholders. Keep complete sentences together so Hindi can change word order. Use `msg`, `plural` and `number` for application text; interpolation is text, escaped by the renderer. Keep product/protocol names, authority values and user-provided data intact. Never localize CSS, HTTP headers, identifiers or other machine values.

Use `messageRef` inside `localized` for module-level metadata. Use `translateKnown` only for trusted application-owned source text; never apply it to arbitrary user data. Form errors are localized at presentation time. Real instants use the existing browser IANA-zone display helpers; UTC storage/API values, date-only values and durations stay unchanged.

`scripts/customer-ui-catalog.py` resolves API-owned field labels/descriptions through the existing semantic English catalog. Add corresponding English/Hindi messages before generating a new label. Generation fails clearly for missing field copy and never invents hash keys. Wire names, paths and enum values remain untranslated.

Run both maintained UI test projects and their typechecks after changes. `hindi-localization.test.tsx` checks catalog/placeholder parity, language selection/persistence, concurrent request isolation, generated metadata, validation, controls, formatting and native hosted login. `localization-catalog.test.tsx` checks references and prevents styling extraction artifacts.

LocaleControls only wires Auth360's public options, translated labels and same-origin
preference POST to LanguageSwitcher from the server-safe
`@accord360/ui/language-switcher` entry. The reusable control belongs to Accord360 UI;
Auth360 maintains no duplicate selector markup. Native hosts include
`nativeLocaleScript` under an exact CSP hash, while hydrated hosts submit through
the form change handler. The shared no-JavaScript submit fallback stays available.

Import `@auth360/ui-localization/styles.css` after Auth360's shared styles. It imports
Accord360's scoped stylesheet, maps its language-control tokens to the current
Auth360 theme, and prevents Tailwind from translating the arrow a second time.
The installed archive and checksum are documented in [vendor provenance](../../vendor/README.md).

Native passkey activity and hydrated platform instants are production-browser tested in multiple IANA zones, including local date rollover and New York DST. Initial SSR uses a neutral placeholder; the display-only native formatter is CSP-hash authorized and never reads credential fields. Invalid/out-of-range epochs render the bounded unavailable label instead of throwing. Stored/API timestamps, date-only values and durations are not rewritten.

Historical legacy apps were retired separately; examples remain outside maintained localization. Preserve the separately supplied language control described above; this localization completion adds no broader shared-component migration. Further adoption still requires its separate review.
