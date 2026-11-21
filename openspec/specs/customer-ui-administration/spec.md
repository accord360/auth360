# customer-ui-administration Specification

## Purpose

Let independently authenticated product administrators manage customer identity deployments through the customer API.

## Requirements

### Requirement: Administrator authentication and security

The UI SHALL support administrator login, required initial password rotation, own profile/password/sessions, logout, invitation acceptance and recovery. Rotation SHALL invalidate the old UI session and require login again.

#### Scenario: Bootstrap owner
- **WHEN** an initial owner logs in with rotation required
- **THEN** only password rotation and safe exit/recovery actions are accessible

#### Scenario: Recovery link
- **WHEN** an administrator opens a valid management recovery link
- **THEN** a native form completes management recovery without consuming a customer challenge

### Requirement: Complete administration screens

The UI SHALL provide API-backed screens for directories/settings/lifecycle, administrators/status/grants/invitations, customers/invitations/status/sessions, organizations/members/ownership/invitations, groups/members, resources/scopes, roles/mappings, clients/assignments/effective-authority preview, providers/secrets and signing-key lifecycle. Collections SHALL be bounded and mutations revision-checked.

#### Scenario: Scoped delegate
- **WHEN** a delegate selects an authorized directory
- **THEN** only currently permitted administration actions are available and forged requests remain denied by the API

#### Scenario: Conflicting edit
- **WHEN** another administrator changes an entity before a save
- **THEN** the UI reports a conflict and offers a fresh read without silently overwriting

#### Scenario: Last owner or live dependency
- **WHEN** a requested action violates owner protection or dependency rules
- **THEN** the API denial is explained and the UI shows no false success

### Requirement: Safe secret and audit presentation

The UI SHALL show directory-scoped audit events only with current audit permission. Existing secrets SHALL never be retrieved for display. One-time client secrets SHALL be delivered only in an explicitly requested non-hydrated no-store document with a clear copy/save instruction.

#### Scenario: Secret rotation
- **WHEN** an authorized administrator explicitly rotates a client secret
- **THEN** the new value appears once outside hydrated state and is absent after navigation or reload

#### Scenario: Stored provider credentials
- **WHEN** an administrator opens provider settings
- **THEN** only secret-presence metadata is shown and replacement is a write-only form

#### Scenario: Audit scope
- **WHEN** an administrator requests audit events outside their authorized directory
- **THEN** no event data from that directory is disclosed
