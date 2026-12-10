# Spec Delta

## ADDED Requirements

### Requirement: Customer-facing hosted presentation

Hosted customer pages SHALL use concise task and product language without exposing directory, developer or administrator terminology as customer instructions. Login SHALL identify the intended product and present one visually primary next action; other permitted methods and account-help actions SHALL remain accessible. Presentation SHALL retain the product's own visual identity and existing authentication sequencing and policy.

#### Scenario: Platform sign-in
- **WHEN** a customer opens the dedicated Auth360 platform hosted login
- **THEN** the main heading identifies sign-in to Auth360 platform, the field is labeled Email address or username while the existing API accepts both, and the current sign-in step has one primary submit action
- **AND** there is no “Your account belongs to this identity directory” instruction or requirement to understand Customer Identity deployment administration

#### Scenario: Other supported identifier inputs
- **WHEN** the same renderer serves a configuration that actually accepts a non-email identifier or multiple identifier kinds
- **THEN** the field label, description, input behavior and validation describe those accepted inputs in ordinary language, such as Username or Email address or username
- **AND** email-only browser validation does not reject an otherwise valid supported input and no new identifier kind is enabled by presentation alone

#### Scenario: Existing method policy
- **WHEN** password, passkey or external-provider methods are permitted or required by current policy
- **THEN** those supported methods remain reachable with distinct understandable labels, and presentation neither adds an identifier-first step nor changes existing passkey sequencing or admission gates

### Requirement: Customer navigation cannot enter administration

Customer hosted pages SHALL NOT link or automatically navigate to administrator login, administrator landing pages or a service root that leads to administration. Brand marks SHALL be non-interactive by default; any brand destination SHALL be an explicitly trusted customer-facing product destination. This applies to related forms, consent, acknowledgments, errors and fallback pages, including mounted deployments.

#### Scenario: Reported brand-link regression
- **WHEN** a customer activates any brand or navigation control on Auth360 platform hosted login at the current configured hostname
- **THEN** no control opens the identity-service root or administrator path, directly or through a redirect
- **AND** the default brand mark has no link, button role or keyboard tab stop

#### Scenario: Related customer pages
- **WHEN** the customer follows available signup, verification/resend, activation, invitation, password/passkey recovery, other-method, consent or return-to-sign-in actions
- **THEN** each destination retains the intended customer directory and protected continuation where valid, with no route into administrator navigation
- **AND** terminal, expired-link and external-provider failure pages follow the same navigation rule

#### Scenario: Missing or invalid destination
- **WHEN** no approved customer brand destination exists or a destination is malformed, untrusted, an administrator route or a service landing page leading to administration
- **THEN** the brand renders as non-interactive text or artwork without guessing a root URL or taking a return URL from arbitrary query input

#### Scenario: Mounted customer flow
- **WHEN** a customer completes or retries a hosted flow through a deployment base path
- **THEN** customer actions preserve that mount and context and never fall back to the origin root or another deployment's entry

### Requirement: Policy-aware customer help and titles

Hosted customer pages SHALL provide meaningful task and product document titles and headings, using a neutral customer-facing fallback when trusted display context is absent. Login SHALL expose supported signup and recovery actions under current policy. Invalid links, unknown directories and service errors SHALL give safe actionable customer guidance without inventing product context, revealing account existence or offering administrator fallback.

#### Scenario: Available account actions
- **WHEN** email/password login permits open signup and password recovery
- **THEN** Create an account and Forgot password are visible and keyboard reachable, with customer-scoped destinations and a return to sign-in from signup/recovery

#### Scenario: Restricted methods and admission
- **WHEN** signup is closed or invitation-only, or password authentication is unavailable
- **THEN** links do not offer forbidden signup or password actions, and any supported recovery or alternate method remains reachable under existing policy

#### Scenario: Titles throughout the journey
- **WHEN** login, signup, verification, recovery, consent or an acknowledgment is rendered with trusted product context
- **THEN** its heading and browser title describe the current customer task and intended product, without an automatic Customer Identity developer-product suffix
- **AND** long or unusual display names render as escaped text without truncating essential actions or injecting markup

#### Scenario: Unavailable context
- **WHEN** trusted display metadata is missing, the directory does not exist or the API is unavailable
- **THEN** a neutral task title or safe unavailable/not-found page is rendered with a valid customer retry/restart action only when available
- **AND** no administrator navigation or another directory's branding is used as a fallback

### Requirement: Accessible native customer sign-in

Hosted customer presentation SHALL render meaningful initial HTML with labeled fields, associated help/errors, logical keyboard order, visible focus and usable narrow layouts. Native sensitive forms SHALL remain non-hydrated and functional without JavaScript except existing WebAuthn ceremonies. Existing secret, CSRF, no-store, redirect and browser-bound authorization protections SHALL remain enforced.

#### Scenario: Keyboard and validation
- **WHEN** a customer completes login or follows signup/recovery using only a keyboard and submits invalid input
- **THEN** all actions are reachable, focus is visible, errors identify associated fields or an accessible form notice, and credentials are not echoed into errors or hydrated state

#### Scenario: Mobile and zoom
- **WHEN** hosted pages render at a 320 CSS pixel viewport or with text enlarged to 200 percent
- **THEN** labels, primary action, available method options and account-help links remain readable and usable without horizontal page scrolling

#### Scenario: Native and enhanced paths
- **WHEN** JavaScript is disabled for password/signup/recovery or an existing passkey ceremony requires JavaScript
- **THEN** native paths still work and the passkey path gives truthful capability guidance, with no forbidden method fallback or exposure of server-held proofs

### Requirement: Distinct administrator entry

Administrators SHALL retain an explicitly labeled administrator entry intended for deployment administration, separate from hosted customer navigation. Entry presentation SHALL NOT grant authority; server-side administrator authentication and authorization SHALL remain required independently of customer or platform sessions.

#### Scenario: Intended administrator navigation
- **WHEN** an operator opens the documented administrator entry or identity-service administrator landing page directly
- **THEN** Administrator sign in clearly identifies its role and continues through the existing independent administrator flow

#### Scenario: Customer attempts administrator access directly
- **WHEN** a customer or platform user opens an administrator URL with only their customer/platform session, even with the same email as an administrator
- **THEN** the server requires independent administrator authentication and rejects unauthorized protected operations
