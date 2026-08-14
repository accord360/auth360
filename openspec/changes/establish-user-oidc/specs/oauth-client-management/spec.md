## ADDED Requirements

### Requirement: Configure Clients for general-user OAuth and OIDC
The control plane SHALL manage explicit general-user protocol eligibility, allowed scopes, consent/trust posture, and supported logout metadata for each Realm Client without making every existing Client OIDC-enabled by default.

#### Scenario: Enable a public OIDC Client
- **WHEN** an authorized administrator enables general-user Authorization Code and OIDC for a compatible public Client with exact redirects and allowed scopes
- **THEN** the Client becomes eligible only after all required Realm protocol capabilities are ready

#### Scenario: Existing operator or machine Client is unchanged
- **WHEN** the new capability is deployed
- **THEN** existing console and Client Credentials registrations retain their prior protocol eligibility unless explicitly updated

### Requirement: Register standards-safe native redirects
The control plane SHALL support native application redirects only through an explicitly specified RFC 8252 policy and SHALL preserve exact web redirect matching.

#### Scenario: Native loopback redirect uses an ephemeral port
- **WHEN** a registered native Client uses an allowed loopback redirect differing only by the standards-permitted port
- **THEN** Auth360 applies only that documented exception and still matches scheme, host, and path according to policy

#### Scenario: Web Client attempts the native exception
- **WHEN** a web Client submits a redirect that is not an exact registered value
- **THEN** the redirect is rejected

