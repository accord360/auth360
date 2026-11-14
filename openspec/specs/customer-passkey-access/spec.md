# customer-passkey-access Specification

## Purpose

Allow Customer Identity application users to establish and retain independent directory-local accounts using passkeys, with secure enrollment, hosted authentication, management and lost-passkey recovery.

## Requirements

### Requirement: Discoverable administrator authentication methods

The selected identity directory SHALL expose a dedicated Authentication methods page and direct sidebar entry, consolidating authentication method controls outside Directory settings. It SHALL distinguish Allow passkeys from Require passkeys, show persisted/effective status and use existing scoped safety preview/apply. It SHALL link external Identity providers configuration, show only supported methods, and reflect effective methods on hosted signup/login without weakening API authorization, signup gates or lockout protection. The linked customer-authentication-methods capability defines independent password allowance and enforcement.

#### Scenario: Enable optional passkeys
- **WHEN** an authorized administrator previews and applies Allow passkeys with Require passkeys off
- **THEN** eligible hosted signup/login offer passkeys alongside other permitted methods without forcing enrollment

#### Scenario: Unsafe requirement or disablement
- **WHEN** a proposal would strand customers or violate readiness/application policy
- **THEN** preview explains the blocker and apply rejects the unsafe transition at the current revision

#### Scenario: External sign-in configuration
- **WHEN** an administrator needs external sign-in setup
- **THEN** a permitted contextual link opens the existing Identity providers page without a duplicate editor or future-method placeholders

### Requirement: Password-free account creation

Every Customer Identity deployment SHALL support passkey-only signup when directory admission and local authentication policy permit it, without a plan/tier restriction or a password prerequisite. Required identifier verification and invitation acceptance SHALL precede credential enrollment. A new account SHALL become active only after its first verified user-verifying passkey and acknowledged offline recovery setup commit. Pending journeys SHALL grant no normal session, OAuth authorization or organization membership before all required admission steps complete. Existing identifiers SHALL never be overwritten or implicitly linked.

#### Scenario: New open-directory customer
- **WHEN** a new customer verifies their email, creates a supported passkey and confirms recovery setup
- **THEN** one active scoped account exists with no password credential and the customer can sign in with that passkey

#### Scenario: Invited new customer
- **WHEN** the exact invited recipient verifies and completes passkey signup under current invitation policy
- **THEN** the account and intended membership activate once without creating a password

#### Scenario: Duplicate, closed or abandoned signup
- **WHEN** an existing identifier, forbidden registration or abandoned/failed ceremony is submitted
- **THEN** no existing account is changed, no active incomplete account is created and public start responses do not reveal existence

### Requirement: Fresh owner verification for enrollment and changes

Only an eligible customer SHALL enroll or manage their own passkeys. An old session SHALL NOT suffice. First enrollment SHALL require fresh verification using a currently allowed existing authentication method; when a passkey already exists, further enrollment, naming, removal and recovery-code rotation SHALL require a fresh user-verified assertion by an existing passkey. Fresh proof SHALL be browser/subject/action-bound, single-use and at most five minutes old. Product administrators SHALL NOT enroll, view private credential data, reset passkeys into another owner's account or bypass proof requirements. Ordinary authorized account suspension remains available.

#### Scenario: Existing password or federated account
- **WHEN** an eligible customer freshly proves a permitted existing credential and enrolls their first passkey
- **THEN** the same account gains a passkey after recovery setup without replacing its other permitted methods

#### Scenario: Stolen old session or another customer's credential
- **WHEN** enrollment/management lacks the required fresh scoped proof or targets another customer
- **THEN** the operation is denied without target disclosure or mutation

#### Scenario: Add a backup
- **WHEN** a customer freshly verifies an existing passkey and registers another authenticator
- **THEN** the distinct backup becomes usable only for the same directory account

### Requirement: Hosted sign-in and method-aware authority

Hosted sign-in SHALL offer explicit passkey authentication and issue a directory customer session only for an active verified account satisfying current directory, application and organization policy. The supported first release SHALL use identifier-first sign-in with non-disclosing begin/failure behavior. Successful authentication SHALL carry accurate passkey evidence through authorization, code exchange, refresh, online validation and UserInfo/session checks without changing application scopes, assignments, organization admission or provider consent. Existing protected OAuth continuations SHALL be preserved without reassigning a bound interaction.

#### Scenario: Passkey-only customer signs in
- **WHEN** the customer supplies the correct identifier and completes a valid scoped user-verified assertion
- **THEN** a passkey session is issued after atomic audit commit and only eligible application authorization may continue

#### Scenario: Unknown, missing or foreign passkey
- **WHEN** the identifier is unknown, no matching credential exists or a foreign-directory credential responds
- **THEN** no session is issued and public options/failure do not reveal whether the account exists

#### Scenario: Policy changes after login
- **WHEN** a session or grant no longer satisfies current authentication or admission policy
- **THEN** exchange, refresh and online use fail or require the appropriate fresh authentication instead of treating password, federation and passkey evidence as interchangeable

### Requirement: Usable passkey inventory and safe removal

Customers SHALL list only their own safe passkey metadata, name passkeys, add backups and remove owned passkeys with required verification. Inventory SHALL disclose creation/last-use times, available backup-state information and recovery readiness without claiming a synced copy is an independent backup. Names SHALL be bounded and safely rendered. Foreign/missing targets SHALL share the same unavailable result. Removal SHALL invalidate affected sessions and refresh families and stale authentication attempts atomically. It SHALL NOT leave the customer without a currently policy-permitted sign-in method; recovery codes alone do not count as a normal method.

#### Scenario: Remove one of several passkeys
- **WHEN** a freshly verified owner removes an owned passkey and another usable method remains under applicable policy
- **THEN** the removed credential and authority derived from it cannot be used online and unaffected accounts remain unchanged

#### Scenario: Last usable credential or concurrent removals
- **WHEN** removal, including two concurrent removals, would leave no currently permitted method
- **THEN** the unsafe transition is denied and the UI explains how to add a replacement first

### Requirement: Recovery established with enrollment

Passkey activation SHALL establish an owner-only offline recovery-code kit and verified recovery email. Codes SHALL be high-entropy, stored only as scoped purpose-bound verifiers and displayed only on explicit generation; confirmation SHALL acknowledge saving them before activation. Rotation SHALL require fresh passkey verification, revoke the prior kit atomically and never retrieve existing code values. Existing credentials SHALL remain usable if first-passkey recovery setup is abandoned. The UI SHALL encourage an independently usable backup passkey and explain that synchronized copies can share a failure domain.

#### Scenario: First kit saved
- **WHEN** first-passkey signup or enrollment completes recovery-kit acknowledgment
- **THEN** the passkey becomes active and recovery readiness is visible without revealing stored codes

#### Scenario: Rotate or lose the displayed kit
- **WHEN** an authorized customer generates a replacement kit or the original response is lost
- **THEN** old codes are invalid after committed rotation, codes are not retrievable and a newly verified rotation can safely replace them

### Requirement: Restricted lost-all-passkeys recovery

Recovery SHALL require both one unspent code from the current kit and a single-use proof sent to the account's preexisting verified email. Neither email alone, an active stale session, password reset, code alone nor administrative intervention SHALL satisfy it. Start responses SHALL remain non-disclosing. After both proofs, authority SHALL be restricted to registering a replacement user-verifying passkey and confirming a new recovery kit within a browser-bound expiring transaction. No application or management access SHALL be granted by recovery evidence. Successful completion SHALL atomically retire prior passkeys/codes, revoke sessions and refresh families, advance security revisions and record audit/notification intent. The customer SHALL perform a new passkey sign-in afterward.

#### Scenario: All authenticators lost but recovery prepared
- **WHEN** an eligible customer proves an unspent recovery code and their existing verified email, enrolls a replacement passkey and saves a new kit
- **THEN** access can resume only through a fresh replacement-passkey sign-in and prior passkeys, codes and online sessions no longer work

#### Scenario: Replayed, mismatched or insufficient recovery
- **WHEN** either proof is absent, expired, spent, foreign, changed to another email or used by another browser
- **THEN** no replacement authority or normal session is granted

#### Scenario: Recovery is interrupted
- **WHEN** the replacement ceremony is canceled, expires or fails
- **THEN** existing credentials remain unchanged, the reserved proof cannot be replayed and a safe restart with another code and fresh email proof is available

#### Scenario: No remaining proof
- **WHEN** all passkeys and all saved recovery codes or recovery email access are lost
- **THEN** the UI explains the unrecoverable condition and does not offer an email-only or administrator bypass

### Requirement: Explicit product policy and deployment readiness

Directory administrators with current scoped security-setting permission SHALL control passkey availability; application administrators SHALL be able to require passkey authentication for their own application within directory policy. Passkeys SHALL NOT bypass enforced federation, membership or lifecycle policy. Enabling a requirement SHALL use a preview and reject a configuration that removes all configured permitted paths; users lacking the required credential SHALL receive setup/recovery guidance without a forbidden fallback. RP ID and exact browser origins SHALL be operator-owned, validated, pinned and independent of OAuth redirect URIs or untrusted forwarded headers. Production SHALL require HTTPS, no wildcard origins, no cross-origin iframe ceremonies and no mutable RP ID after credential activation.

#### Scenario: Enforced federation
- **WHEN** organization policy requires its trusted SSO path
- **THEN** a local passkey alone cannot satisfy that policy, and passkey-only plus incompatible SSO-only requirements are rejected rather than silently weakened

#### Scenario: Deployment configuration mismatch
- **WHEN** RP ID, allowed origin, UI/API origin agreement or secure-context configuration is invalid or drifts from persisted activation settings
- **THEN** activation or startup fails with a sanitized actionable diagnostic and existing data is preserved

#### Scenario: Disable feature with enrolled customers
- **WHEN** a configuration would strand customers whose only permitted method is a passkey
- **THEN** it is rejected until a safe migration path exists; there is no silent password reset or account deletion

### Requirement: Discoverable setup and recovery guidance

Documentation SHALL cover new-user and existing-user journeys, policy permissions, RP/origin setup, browser interaction, supported authenticator behavior, backup/removal, lost-all-passkey recovery, deployment/rollback constraints and a relying-application example. Troubleshooting SHALL distinguish cancellation, unsupported browser, wrong RP/origin, no matching passkey, exhausted recovery and service unavailability without exposing credentials or account existence. Biometric/PIN activation SHALL be described as local to the authenticator.

#### Scenario: Developer sets up passkeys
- **WHEN** a developer follows the documented local and production examples
- **THEN** they can configure compatible hosted origins, exercise password-free signup and sign-in, enroll an existing user and test recovery with disposable accounts without exposing real credentials


#### Scenario: Review a directory method change clearly
- **WHEN** an administrator previews disabling passkeys on the dedicated methods page
- **THEN** an admin-shell Current/Proposed comparison preserves Disabled, highlights the changed value, presents lockout/impact separately and offers Apply changes or Back to edit without asking for a client selector


#### Scenario: Actionable blocked policy and unsaved drafts
- **WHEN** an application requirement blocks directory passkey disablement
- **THEN** authorized review names the actual application and links its editable same-directory policy, Apply is visibly blocked, and editing/previewing drafts never changes saved policy until an explicit safe Apply
