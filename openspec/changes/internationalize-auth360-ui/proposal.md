# Proposal

## Why

Auth360's maintained platform and Customer Identity screens currently embed English text and render some instants as raw UTC or in the server's time zone. Users need consistent locale-aware application text and browser-local instants without changing authentication or stored timestamps.

## What Changes

- Externalize application-owned visible/accessibility text, errors and formatting into Auth360-owned message catalogs with stable English defaults and a pseudolocale for verification.
- Resolve locale per request and preserve that exact locale for hydration; provide a safe non-secret preference mechanism, unsupported-locale fallback and concurrent-request isolation.
- Display real instants in the viewer browser's IANA time zone, using an honest initial placeholder when the server cannot know that zone; preserve date-only values, durations and API/storage data.
- Cover platform, hosted customer/native forms, administrator and customer console entry points, and inventory preserved legacy/example surfaces explicitly.
- Retain all existing Auth360 component imports. Accord360 shared component adoption remains gated on the user's Storybook review.

## Capabilities

### New Capabilities

- `ui-localization`: Auth360-owned messages, request/browser locale continuity, pseudolocale and viewer-local instant presentation.

### Modified Capabilities

None. Existing authentication, routing, authorization and credential constraints remain binding.

## Impact

Auth360 UI applications and their owned presentation package, message catalogs, request entry points, native documents and browser/unit fixtures. No API contract, database or production deployment change. No production translation language, billing behavior or shared component migration is implied. The user explicitly requested implementation of internationalization and browser-time-zone correctness in this chat; this scope is authorized for local implementation and validation.
