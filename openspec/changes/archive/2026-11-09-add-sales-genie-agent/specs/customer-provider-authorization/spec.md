## MODIFIED Requirements

### Requirement: Truthful provider scope and lifetime ceiling
The permissions of a delivered provider token SHALL be no broader than the application's allowed and customer-approved provider scope set. Auth360 SHALL NOT claim to narrow an opaque upstream token by editing local scope metadata. Provider-expanded permissions SHALL require matching allowance and new explicit consent or an enforceable upstream narrowing mechanism; otherwise delivery SHALL fail closed. Effective expiry SHALL be bounded by provider token lifetime and local authorization lifetime where the provider can enforce that bound; any residual provider lifetime SHALL be disclosed rather than represented as locally enforceable expiry. The Salesforce preset SHALL resolve omitted token-response expiry using active, client-bound introspection on the fixed configured My Domain for initial connection and refresh; unknown or invalid expiry SHALL NOT receive an invented lifetime.

#### Scenario: Partial provider approval
- **WHEN** a provider grants fewer scopes than requested
- **THEN** only actual granted permissions are recorded and unavailable application features receive a consent-required or insufficient-scope response

#### Scenario: Overbroad provider token
- **WHEN** the provider returns a token with permissions exceeding the approved application ceiling
- **THEN** Auth360 withholds it and requires a compatible provider grant or fresh consent rather than relabeling it as narrower

#### Scenario: Salesforce omits token expiry
- **WHEN** the Salesforce preset receives an access token without expires_in during connect or refresh
- **THEN** the adapter uses the configured My Domain introspection endpoint and registered client credentials to verify active status, matching client, actual scopes and a bounded future expiration before saving credentials
- **AND** response-supplied URLs never choose a credential destination, and unknown expiry, inactive tokens, changed scopes or failed introspection fail closed without automatic exchange replay
