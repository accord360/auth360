# console-operations Specification

## Purpose

The console home is mainly a navigation page, audit history is write-only, and administrators cannot selectively manage Realm sessions. Real operational data and actionable notifications are needed for an administration dashboard.

## Requirements

### Requirement: Show truthful context-aware operational summaries
The console SHALL display permitted live resource summaries, Realm readiness tasks and attributed recent activity, and SHALL distinguish missing permission, no data and temporary failure.

#### Scenario: Successful overview
- **WHEN** an administrator opens an authorized overview
- **THEN** the page shows current summaries and links to the underlying resources

#### Scenario: Partial failure
- **WHEN** one summary source is unavailable
- **THEN** only that section reports an unavailable state and the rest of the dashboard remains usable

### Requirement: Read audit and manage sessions safely
Authorized callers SHALL be able to paginate safe audit history and list/revoke sessions within their authority; revocation SHALL invalidate the selected session and associated refresh authorization without exposing session secrets.

#### Scenario: Revoke one Realm session
- **WHEN** an administrator with session-revoke authority selects a Realm User session
- **THEN** that session and its refresh families stop being usable while unrelated sessions remain unchanged

#### Scenario: Foreign session request
- **WHEN** a caller requests session or audit metadata outside their authorized context
- **THEN** the API returns a non-disclosing refusal with no secret or foreign actor metadata

### Requirement: Persist actionable notifications per recipient
Auth360 SHALL persist deduplicated in-app notices and recipient read state, expose an accurate unread count, and allow only authorized recipients to read or mark their notices.

#### Scenario: Read persists
- **WHEN** a recipient reads a notification and later signs in again
- **THEN** the read state remains and the unread count reflects it

#### Scenario: Authority removed
- **WHEN** a recipient loses access to the source resource
- **THEN** the notification list, count and deep link reveal no now-inaccessible resource details

### Requirement: Deliver notification effects atomically
Security-event notifications SHALL originate from committed changes and SHALL tolerate delivery retries without duplicate notices; condition-based notices SHALL track current actionable state.

#### Scenario: Mutation rolls back
- **WHEN** a mutation fails before commit
- **THEN** no success notification or success audit record survives

#### Scenario: Event delivered twice
- **WHEN** the same outbox entry is processed more than once
- **THEN** each intended recipient sees one notice
