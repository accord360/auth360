## MODIFIED Requirements

### Requirement: Make user-useful values consistently copyable
The console SHALL present a shared clipboard-icon control on displayed identifiers, issuers, URLs, commands, JSON or code blocks, and intentionally displayed one-time values. Credentials, session handles, stored verifiers, tokens, and prohibited values SHALL remain absent.

#### Scenario: User copies a JSON block
- **WHEN** the console renders a JSON or code block
- **THEN** a clipboard-icon control copies the exact displayed content and reports bounded success

#### Scenario: User copies a useful scalar value
- **WHEN** the console displays a transferable identifier, issuer, URL, command, or allowed one-time value
- **THEN** the same shared control copies the exact value with an accessible label

#### Scenario: A secret is not permitted in the browser
- **WHEN** a credential, session handle, stored verifier, token, or other non-displayable secret exists on the server
- **THEN** the console does not render or hydrate it and provides no copy control
