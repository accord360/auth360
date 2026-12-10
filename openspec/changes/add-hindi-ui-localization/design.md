# Design

## Context

Build on the saved localization runtime and cleaned English catalog in the regular checkout. English has 1,540 entries. No maintained English extraction tool exists; the OpenAPI field generator must preserve semantic text references when updated. Preserve all unrelated dirty work.

## Decisions

Use `hi` as the supported Hindi locale and accept bounded `hi-*` browser preferences. Keep `en-XA` internal; public controls show only English and हिन्दी. Cookie preferences remain same-origin and non-secret, and the document language carries the SSR locale into hydration. Select Hindi messages with an English fallback; use Intl with the actual locale for numbers/plurals/dates while retaining browser IANA time zones and UTC storage.

Use descriptive camelCase keys based on meaning; retain existing meaningful locale/instant/plural namespaces. Resolve name collisions explicitly using short contextual prefixes, never hashes or numeric suffixes. Rename all direct calls and lazy metadata references together; source-string lookups retain their values. Do not translate identifiers, URLs, CSS, secrets or protocol parameters. Correct module-initialized English metadata to resolve text at render/request time.

Write natural Devanagari Hindi while keeping intentional product/provider/protocol names. Preserve placeholder sets exactly; convert fragmented plural/dynamic prose into full messages where word order requires it. Audit visible JSX, accessibility labels, friendly validation errors, navigation and native form/script text. Existing components and identity-plane authority remain unchanged.

## Risks / Trade-offs

Locale-sensitive module constants can leak English → lazy references and concurrent render tests. Opaque-key collisions can lose text → bijective mapping, exact value preservation and whole-source reference checks. Hindi can expand layouts → representative production route/mobile checks. Generator drift can reintroduce English → update its text mapping boundary and verify deterministic output without changing API contracts.

## Validation

Check exact key/placeholder parity, descriptive-key uniqueness, no opaque keys, English fallback, Hindi preference/normalization, public option list, concurrency, escaped dynamic input, browser-zone formatting, native hosted and platform/console rendering. Run focused/full maintained UI unit tests, typechecks, lint/format and production builds. Use only disposable local previews; never production data or providers.

## Catalog cleanup during Hindi audit

Eight additional DOM IDREF, rel, MIME, cache, permissions-policy and viewport values were restored to literal technical values and removed from the message catalogs. This is separate from the earlier 190-entry styling/protocol cleanup. Real UI text and original English values are retained.
