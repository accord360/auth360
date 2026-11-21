# customer-authentication-methods Specification

## Purpose

Make supported customer authentication methods discoverable and safely configurable for each identity directory, with consistent hosted authentication and API enforcement.

## Requirements

### Requirement: Directory authentication methods page

The administrator console SHALL provide an Authentication methods sidebar link and dedicated page for the selected directory. It SHALL show Passwords and Passkeys with persisted status, distinguish Allow passkeys from Require passkeys, and link eligible administrators to the existing Identity providers configuration for external sign-in. It SHALL show no unsupported method placeholders or invented provider readiness. Directory settings and provider pages SHALL guide users to this page without maintaining duplicate policy controls.

#### Scenario: Find and configure methods
- **WHEN** an authorized administrator opens Authentication methods
- **THEN** the page names the selected directory, shows its current supported method policy, and offers only actions allowed by current scoped permissions

#### Scenario: Change directory or open a foreign link
- **WHEN** the administrator changes directories or requests an unauthorized or missing directory
- **THEN** prior directory policy is cleared and only authorized current data is shown; missing and foreign objects disclose no private directory information

#### Scenario: Read failure
- **WHEN** policy or readiness cannot be loaded
- **THEN** the page reports an unavailable state without presenting disabled defaults as saved policy or enabling a blind save

### Requirement: Revision checked method policy without lockout

Directory password allowance SHALL default to enabled for existing and new directories. Method changes SHALL reuse the existing authorized preview/apply policy boundary with revision checks, transactional audit and safety re-evaluation at apply time. Disabling methods SHALL preserve a usable permitted method for each active customer and at least one configured usable authentication route. Requiring passkeys SHALL remain a separate stricter rule with existing enrollment and application-dependency blockers. Existing credentials SHALL NOT be deleted or rewritten by these settings. Administrator authentication SHALL remain unaffected.

#### Scenario: Allow optional passkeys
- **WHEN** the administrator enables Allow passkeys and leaves Require passkeys off
- **THEN** customers can use passkeys or other enabled methods without being forced to enroll a passkey

#### Scenario: Disable passwords safely
- **WHEN** password allowance is disabled and an active customer lacks another usable permitted method
- **THEN** preview explains the blocker and apply rejects the change without mutation or credential loss

#### Scenario: Unsafe requirement or no viable route
- **WHEN** a proposal requires unavailable passkeys, strands customers, conflicts with application requirements, or disables all configured usable routes
- **THEN** preview reports the reason and apply rejects it even if no active customers currently exist

#### Scenario: Stale preview or direct mutation
- **WHEN** policy or customer eligibility changes after preview, or an unauthorized caller forges an apply request
- **THEN** apply rechecks revision, current authority and safety and denies unsafe or unauthorized changes without partial writes

### Requirement: Hosted method projection and enforcement

Hosted signup/login SHALL display only current eligible authentication methods using API-owned options. The API SHALL enforce password allowance on password signup, invitation acceptance and password authentication, including direct calls and policy races. Disabled password authentication SHALL NOT be restored by recovery, password setup or stale sessions. Existing online session/token policy checks SHALL reject evidence no longer permitted by method policy; issued offline tokens retain their documented expiry. Passkey requirements, provider eligibility, signup gates and native secret-safe forms SHALL remain enforced.

#### Scenario: Optional passkeys and passwords
- **WHEN** both methods are allowed and passkeys are not required
- **THEN** hosted signup/login offer both methods and valid use of either succeeds

#### Scenario: Passwords disabled
- **WHEN** passwords are disabled
- **THEN** hosted entry pages omit password forms and password-recovery links, direct password registration/authentication is denied, and eligible passkey/external methods remain available without deleting stored passwords

#### Scenario: Passkeys required
- **WHEN** Require passkeys is enabled
- **THEN** hosted pages and API access require passkey evidence even if password allowance remains saved as enabled

#### Scenario: Policy changes during authentication
- **WHEN** a password flow or session predates a policy change that disallows its evidence
- **THEN** completion and subsequent online authorization cannot bypass current method policy, and the UI offers a fresh permitted sign-in path

#### Scenario: Non-open signup
- **WHEN** signup is closed or invitation-only
- **THEN** enabling a method does not expose public account creation or bypass invitation and verification gates

### Requirement: Clear scope-bound policy review

Policy preview SHALL show labeled Current and Proposed values for password
allowance, passkey allowance and passkey requirement, visually identify changes,
and separately show impact and lockout results. Directory review SHALL remain
bound to its selected directory without an editable Client id. Apply changes and
Back to edit SHALL be explicit; the submitted proposal and revision SHALL survive
review without defaulting Disabled to Allowed. Native review SHALL use the admin
shell without hydrating credentials or enabling scope switching.

#### Scenario: Disable passkeys and review the exact proposal
- **WHEN** an administrator selects Disabled for previously allowed passkeys and previews a safe directory change
- **THEN** the comparison shows Current Allowed and Proposed Disabled, the apply proposal retains false, and there is no editable client selector

#### Scenario: Edit and apply a reviewed disablement
- **WHEN** the administrator returns to edit, previews again and applies the safe change
- **THEN** the Disabled choice remains selected, the API persists disabled passkeys, and hosted signup/login omit passkey options while retaining other allowed methods

### Requirement: Actionable application dependency blockers

A directory change blocked by application passkey requirements SHALL prominently
show why Apply is unavailable and an obvious disabled Apply action. Authorized
administrators SHALL see actual same-directory application names and direct links
to their authentication settings, where the requirement is viewable/editable via
the existing application safety preview. Unauthorized application metadata SHALL
remain undisclosed. Bounded lists SHALL state total count and incompleteness.
Requirements SHALL NOT be changed automatically to make a directory proposal pass.

#### Scenario: Sales Genie requires passkeys
- **WHEN** a directory passkey disablement conflicts with Sales Genie's saved requirement
- **THEN** review names Sales Genie, links its same-directory authentication section and disables Apply with an explanation while preserving both saved policies

#### Scenario: Resolve a requirement deliberately
- **WHEN** an authorized administrator follows a blocker link and deliberately previews/applies a changed application requirement
- **THEN** only that scoped application's revision/requirement changes and directory disablement must be previewed again against current state

#### Scenario: Foreign retired or unauthorized applications
- **WHEN** a directory delegate previews a change
- **THEN** foreign/retired/non-blocking applications are excluded and names require client-read permission; missing permission yields actionable administrator guidance without private names

### Requirement: Saved policy remains distinct from unsaved draft

Saved method cards and Current preview values SHALL reflect persisted API state.
Draft dropdown/query selections SHALL be labeled Unsaved changes when different.
Editing, preview GET/POST and Back to edit SHALL NOT mutate policy or revision;
only successful authorized Apply SHALL commit after current checks.

#### Scenario: Edit and leave without applying
- **WHEN** an administrator changes a draft, previews it or returns to edit without applying
- **THEN** saved cards, current comparison values, persisted policy and revision remain unchanged while the draft is explicitly marked unsaved


#### Scenario: Native confirmation at desktop and mobile widths
- **WHEN** a policy apply confirmation renders without hydration under the native security policy
- **THEN** header and footer span the available management workspace, readable content stays aligned, and a narrow viewport shows the return action without horizontal overflow
