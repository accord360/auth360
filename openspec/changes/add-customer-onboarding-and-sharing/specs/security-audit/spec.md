## ADDED Requirements

### Requirement: Audit customer onboarding and access sharing
Successful signup activation, workspace creation, ownership assignment, invitation creation or expiry, grant activation or update, and grant revocation SHALL commit allowlisted audit evidence with the authoritative actor when available.

#### Scenario: Customer signup is verified
- **WHEN** verification atomically activates an Operator and customer workspace
- **THEN** Auth360 records the new safe Operator and workspace identifiers without recording the email verification secret, password, password verifier, or secret-bearing URL

#### Scenario: Owner shares a Realm or Client
- **WHEN** an owner creates, updates, or revokes a grant or pending invitation
- **THEN** Auth360 records the target, safe permission codes, state transition, owner actor, and safe recipient reference without recording communication secrets

#### Scenario: Pending invitation activates on signup
- **WHEN** a verified email causes a pending invitation to become an active grant
- **THEN** Auth360 records the grant activation and linked operator identifier without placing the raw email or verification material in unrestricted audit metadata

