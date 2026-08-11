# human-user-lifecycle Specification

## Purpose

Defines Realm-scoped human User profiles, email identifiers, bounded administration, lifecycle, permissions, and audit behavior without introducing application-user authentication.

## Requirements

### Requirement: Create a User transactionally
Auth360 SHALL create a User Principal, User profile, required primary email identifier, optional initial password credential, and allowlisted audit evidence as one management transaction.

#### Scenario: Create a User without a password
- **WHEN** an operator with `user_manage` submits a valid display name and unused email in an active assigned Realm
- **THEN** Auth360 returns an active User at revision `1` with one unverified primary email and no password credential

#### Scenario: Create a User with an initial password
- **WHEN** an operator also has `user_credentials_manage` and supplies a valid initial password
- **THEN** Auth360 creates the User and password credential atomically without returning the password, hash, or verifier

#### Scenario: Password permission is missing
- **WHEN** an operator with `user_manage` but without `user_credentials_manage` supplies an initial password
- **THEN** Auth360 denies the complete request and creates no Principal, User, identifier, credential, or success audit event

#### Scenario: Any creation step fails
- **WHEN** identifier uniqueness, password validation, authorization, audit persistence, or another required creation step fails
- **THEN** the transaction creates no partial User state and returns a structured safe error

### Requirement: Model User identifiers separately from identity
Auth360 SHALL store User identifiers as lifecycle-managed records separate from the stable User identity and SHALL support only email identifiers in this change.

#### Scenario: Read User identifiers
- **WHEN** an authorized operator reads a User detail
- **THEN** Auth360 returns each identifier's stable ID, kind, preserved display value, primary state, verification state, lifecycle metadata, and no secret material

#### Scenario: Verification has not occurred
- **WHEN** an email identifier has no verification evidence because this change provides no verification flow
- **THEN** Auth360 returns it as unverified and neither API nor console implies that verification occurred

#### Scenario: Submit an unsupported identifier kind
- **WHEN** a caller submits a username, phone number, or another unsupported identifier kind
- **THEN** Auth360 returns a field validation error and changes no User state

### Requirement: Normalize email identifiers deterministically
For comparison, Auth360 SHALL trim surrounding whitespace, require the documented bounded ASCII email form, lowercase the complete address, preserve the trimmed submitted form separately for display, and SHALL NOT apply provider-specific dot, plus-tag, alias, or delivery normalization.

#### Scenario: Create a mixed-case email identifier
- **WHEN** a caller submits ` Person.Name+tag@Example.COM `
- **THEN** Auth360 preserves `Person.Name+tag@Example.COM` for display and compares it as `person.name+tag@example.com`

#### Scenario: Provider-specific aliases differ
- **WHEN** two syntactically distinct email values differ only by provider-specific dot or plus semantics
- **THEN** Auth360 treats them according to exact normalized characters and does not guess that the provider delivers them to one mailbox

#### Scenario: Submit an internationalized or malformed address
- **WHEN** an address is outside the documented initial ASCII syntax or length bounds
- **THEN** Auth360 returns a deterministic email field error without silently transforming or accepting it

### Requirement: Enforce active identifier uniqueness within a Realm
An active normalized identifier SHALL be unique for its kind within one Realm, SHALL be reusable in another Realm, and duplicate detection SHALL remain correct under concurrent requests.

#### Scenario: Duplicate email in one Realm
- **WHEN** two requests attempt to create or activate the same normalized email in one Realm
- **THEN** at most one succeeds and the other receives a conflict without partial identity state

#### Scenario: Same email in separate Realms
- **WHEN** authorized operators create Users with the same normalized email in two different Realms
- **THEN** both Users can exist and neither Realm can discover the other through duplicate handling

### Requirement: Maintain one active primary identifier
Every User SHALL have exactly one active primary email identifier; identifier addition, update, primary promotion, and removal SHALL be revision-safe and SHALL preserve that invariant.

#### Scenario: Add a secondary email
- **WHEN** an operator with `user_manage` adds an unused valid email at the current User revision
- **THEN** Auth360 creates an active non-primary identifier, advances the User revision, and records safe audit evidence

#### Scenario: Promote an identifier
- **WHEN** an operator selects another active email as primary at the current revision
- **THEN** Auth360 changes the primary designation atomically, leaves exactly one primary email, and advances the User revision

#### Scenario: Remove the only primary identifier
- **WHEN** an operator attempts to remove the User's only active primary email without promoting a replacement
- **THEN** Auth360 rejects the operation and preserves the current identifiers and revision

#### Scenario: Update an identifier to a duplicate
- **WHEN** an operator changes an email to a normalized value already active in the Realm
- **THEN** Auth360 returns a conflict and preserves both Users' existing identifier state

### Requirement: Provide bounded User collection and detail reads
The management API SHALL provide Realm-scoped User list and detail operations with deterministic `(created_at, id)` cursor ordering, bounded page size, status filtering, exact normalized email filtering, stable IDs, and no unrestricted fuzzy directory search.

#### Scenario: List Users in an assigned Realm
- **WHEN** an operator with `user_read` requests a valid bounded page
- **THEN** Auth360 returns only that Realm's User summaries with display name, primary email, stable User ID, status, revision, and timestamps plus an opaque next cursor when present

#### Scenario: Filter by exact email
- **WHEN** an authorized operator filters with a valid email value
- **THEN** Auth360 normalizes it using the documented policy and returns only an exact normalized match in the route Realm

#### Scenario: Supply an unsupported or oversized filter
- **WHEN** a collection request uses an unknown, fuzzy, or out-of-bounds filter
- **THEN** Auth360 returns a structured validation error and does not broaden the query

#### Scenario: Read a foreign-Realm User
- **WHEN** an operator supplies another Realm's valid User ID in the route Realm
- **THEN** Auth360 returns the established non-disclosing response without cached or identifier leakage

### Requirement: Update User profile with optimistic revision control
Auth360 SHALL allow `display_name` as the only User-profile field directly mutable in this change and SHALL require the current User revision.

#### Scenario: Update the current revision
- **WHEN** an operator with `user_manage` submits a valid display name against the current revision
- **THEN** Auth360 updates the name, advances the revision, and records attributed audit evidence without changing identifiers or credentials

#### Scenario: Submit a stale revision
- **WHEN** another mutation has advanced the User revision
- **THEN** Auth360 returns a conflict with the current revision and does not overwrite the newer state

### Requirement: Disable and re-enable Users explicitly
Auth360 SHALL provide separate revision-safe disable and enable operations, SHALL preserve the User and audit history, and SHALL NOT claim application Session or token revocation before those capabilities exist.

#### Scenario: Disable an active User
- **WHEN** an operator with `user_manage` confirms disablement at the current revision
- **THEN** the Principal becomes disabled, the revision advances, future authentication must treat it as inactive, and current behavior claims no nonexistent Session revocation

#### Scenario: Re-enable a disabled User
- **WHEN** an operator with `user_manage` enables the User at the current revision
- **THEN** the Principal becomes active and the revision and audit evidence advance without authenticating the User

#### Scenario: Disable an already disabled User
- **WHEN** a caller submits a lifecycle transition that is not valid from the current state
- **THEN** Auth360 returns a conflict and changes no identity state

### Requirement: Authorize User actions with explicit permissions
User reads SHALL require `user_read`; profile, identifier, and lifecycle mutations SHALL require `user_manage`; password participation in creation and all password operations SHALL additionally require `user_credentials_manage` in the route Realm.

#### Scenario: Auditor reads but cannot mutate
- **WHEN** an Auditor assigned to a Realm reads a User and then attempts a profile or credential mutation
- **THEN** the read succeeds while each mutation is denied by the API and changes no state

#### Scenario: Security Administrator manages a credential but not profile
- **WHEN** a Security Administrator has `user_read` and `user_credentials_manage` without `user_manage`
- **THEN** safe User and credential metadata plus credential mutations are available while profile, identifier, and lifecycle mutations are denied

### Requirement: Audit every User and identifier lifecycle mutation
Successful User creation, profile update, disable, enable, identifier add, identifier update, primary change, and identifier removal SHALL commit attributed append-only evidence in the same transaction and SHALL use the User ID as the queryable audit object.

#### Scenario: Record an identifier change
- **WHEN** an identifier mutation commits
- **THEN** the audit event includes the Realm, User ID, event type, identifier kind and safe identifier record ID, operator and request correlation, and resulting revision without the email value

#### Scenario: Audit persistence fails
- **WHEN** required User audit evidence cannot be persisted
- **THEN** the identity mutation rolls back and the caller receives a safe error
