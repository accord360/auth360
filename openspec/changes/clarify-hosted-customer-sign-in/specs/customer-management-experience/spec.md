# Spec Delta

## MODIFIED Requirements

### Requirement: Guided hosted signup

Hosted signup SHALL use a product-specific create-account title derived from trusted directory context, plain-language field descriptions, an Email address label for email signup, a Create account submit action and a return-to-sign-in link. Any supported non-email inputs SHALL have matching user-facing labels and validation. Eligible external providers SHALL appear on both login and open signup using shared native POST controls.

#### Scenario: Open signup
- **WHEN** the directory permits signup and an eligible Google provider exists
- **THEN** signup displays the approved Google button alongside the native registration form
- **AND** external authentication retains CSRF protection and existing enrollment policy

#### Scenario: Restricted signup
- **WHEN** signup policy is closed or invitation-only
- **THEN** direct signup remains unavailable and does not display provider buttons

#### Scenario: Email signup wording
- **WHEN** signup accepts an email address
- **THEN** the field label is Email address, its help explains verification in ordinary language, and Create account and return-to-sign-in actions stay within the customer flow

#### Scenario: Supported alternate signup input
- **WHEN** signup actually supports an identifier other than email
- **THEN** its label, help and browser validation match the accepted input without enabling new identifier kinds or claiming email verification for a non-email identifier
