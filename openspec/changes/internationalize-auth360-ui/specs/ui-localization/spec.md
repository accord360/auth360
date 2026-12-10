# Spec Delta

## Purpose

Provide consistent Auth360-owned localized UI text and browser-local instant display while preserving authentication, SSR correctness and API/storage timestamp semantics.

## ADDED Requirements

### Requirement: Auth360-owned localized messages

Maintained platform and Customer Identity administrator, customer and hosted UI SHALL obtain application-owned visible text, accessibility labels and user-actionable errors from external message catalogs. English SHALL remain the stable default. Missing translations SHALL fall back safely to English without exposing message keys. User data and protocol identifiers SHALL NOT be translated.

#### Scenario: Default and unsupported locale
- **WHEN** no supported locale preference is supplied or a requested locale is unsupported
- **THEN** the UI renders English messages with correct document language and preserves current routes and authentication behavior

#### Scenario: Pseudolocale coverage
- **WHEN** the test locale is selected
- **THEN** application-owned text and accessibility labels visibly use that locale while user data, URLs, identifiers and secret values are unchanged

#### Scenario: Missing message translation
- **WHEN** a supported locale lacks a message translation
- **THEN** its English default is rendered with parameter values safely escaped

### Requirement: Request and hydration locale continuity

Locale selection SHALL be request scoped on the server and agree with the browser's initial hydrated content. Locale preference SHALL grant no authority and SHALL NOT place credentials in hydration or change authentication continuations. Concurrent requests with different locales SHALL remain isolated. Native credential forms SHALL remain non-hydrated.

#### Scenario: Concurrent locale requests
- **WHEN** English and test-locale requests render concurrently
- **THEN** each response uses its own locale without text from the other request or hydration mismatch

#### Scenario: Locale preference change
- **WHEN** a user changes a supported locale preference
- **THEN** subsequent server and browser content use the same selected locale with safe local navigation and no external redirect

#### Scenario: Native hosted authentication
- **WHEN** a localized customer login, recovery, consent, passkey or administrator form is rendered
- **THEN** its text is localized while native submission, CSRF/origin protections and independent identity-plane authority remain unchanged

### Requirement: Locale-aware text parameters and counts

Messages SHALL support escaped parameters and locale-appropriate number and plural formatting where UI counts or formatted values require them. Translation SHALL preserve the meaning of dynamic messages and SHALL NOT treat user-supplied labels as message keys.

#### Scenario: Count and dynamic text
- **WHEN** UI displays zero, one or multiple retained resources in the test locale
- **THEN** the selected plural form and formatted number are correct and interpolated user input remains text

### Requirement: Browser time zone for real instants

Every real instant displayed by maintained Auth360 UI SHALL use the viewer browser's configured IANA time zone. Server/database/API timestamps SHALL remain UTC and unchanged. When the server cannot know the browser zone, initial HTML SHALL use an honest neutral placeholder until browser formatting is available, without a server-zone flash or hydration mismatch. Date-only values and durations SHALL retain their semantics.

#### Scenario: First visit in a different zone
- **WHEN** initial server HTML is rendered without a browser time-zone signal and opened in Asia/Kolkata
- **THEN** it contains no misleading server-zone formatted instant and the browser displays the instant in Asia/Kolkata

#### Scenario: Date rollover and daylight saving
- **WHEN** the same instants are viewed in Pacific/Honolulu and America/New_York across local midnight and a daylight-saving transition
- **THEN** each browser shows the correct local date, offset and wall-clock time without modifying the source timestamp

#### Scenario: Date-only value and duration
- **WHEN** a UI value is a calendar-only date or an elapsed/remaining duration
- **THEN** instant time-zone conversion is not applied to it

#### Scenario: Native document instant
- **WHEN** a non-hydrated native document displays an audit or credential-activity instant
- **THEN** bounded display-only browser formatting uses the configured browser zone without hydrating credentials or changing form behavior

### Requirement: Existing components and maintained surface scope

Localization SHALL retain existing Auth360 UI component imports and SHALL keep application-owned text in Auth360. Adoption of new Accord360 shared components SHALL remain gated on user Storybook review. Legacy console and examples SHALL be inventoried and their preservation status documented; implementation SHALL NOT expand to them without a separate user decision.

#### Scenario: Component adoption hold
- **WHEN** maintained screens are localized
- **THEN** they continue using their existing Auth360 components without new Accord360 imports

#### Scenario: Legacy and examples inventory
- **WHEN** implementation scope is reviewed
- **THEN** planning identifies preserved legacy deployables and examples separately from maintained platform/Customer Identity surfaces and records no assumed expansion approval
