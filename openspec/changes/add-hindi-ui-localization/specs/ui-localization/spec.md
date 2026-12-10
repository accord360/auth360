# Spec Delta

## Purpose

Make Auth360 usable in English and Hindi with complete, maintainable message catalogs and consistent server/browser language selection.

## ADDED Requirements

### Requirement: Public English and Hindi language support

Maintained Auth360 platform and Customer Identity administrator, customer and hosted surfaces SHALL display application-owned text and accessible names in the selected English or Hindi locale. Hindi SHALL use natural Devanagari with intentional technical names preserved. Public controls SHALL show English and हिन्दी only; the pseudolocale SHALL remain available for internal testing.

#### Scenario: Hindi preference and persistence
- **WHEN** a user selects हिन्दी or supplies a supported Hindi browser preference
- **THEN** subsequent SSR and browser content use Hindi consistently, with the selected preference persisted through the existing safe mechanism

#### Scenario: Native authentication and fallback
- **WHEN** hosted login/consent or an administrator/native form renders in Hindi or encounters a missing translation
- **THEN** it preserves native security/authority behavior and safely uses the English default for a missing message

### Requirement: Exact catalog and formatting parity

English and Hindi SHALL have identical valid message keys and interpolation placeholders. Locale selection SHALL apply to validation, accessibility, dynamic messages, plurals and Intl formatting without translating user data, technical values or changing stored timestamps.

#### Scenario: Parameters and counts
- **WHEN** Hindi displays an application name, count or instant
- **THEN** interpolation remains escaped, Hindi word order and plural formatting are correct, and real instants retain browser IANA-zone display

### Requirement: Readable stable message keys

Migrated messages SHALL use descriptive camelCase keys, retaining meaningful existing namespaces. All direct and indirect references SHALL resolve without collisions or opaque hash keys. Maintained generation inputs SHALL preserve those names.

#### Scenario: Complete key migration
- **WHEN** catalogs and source references are checked after renaming
- **THEN** every referenced key resolves in both catalogs, no opaque hash keys remain, and existing English values and placeholders are preserved except explicitly revised whole-message compositions

### Requirement: Maintained surface coverage

Application-owned visible copy, accessible labels and friendly errors missed by the initial catalog SHALL be externalized across the current platform and Customer Identity surfaces. Existing component imports, routes and authentication continuations SHALL remain intact.

#### Scenario: Representative routes in both languages
- **WHEN** platform discovery/creation and customer administrator/login/consent routes render in English and Hindi
- **THEN** their application-owned copy follows the selected language without English-only metadata, credential hydration or changed submission identifiers
