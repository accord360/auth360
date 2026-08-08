# Admin Console Developer Experience

## Purpose

Defines trustworthy developer tooling for discovering implemented Auth360 protocol capabilities, inspecting public verification data, and integrating clients without overstating server support.

## ADDED Requirements

### Requirement: Present only advertised protocol capabilities

The developer view SHALL derive issuer and supported OAuth/OIDC endpoints and features from the selected realm's trusted server metadata and capability contract rather than constructing placeholder endpoints.

#### Scenario: Inspect the current auth kernel

- **WHEN** an operator opens Developer metadata for a realm that advertises only issuer and JWKS URI
- **THEN** the console displays only those supported fields and identifies authorization, token, revocation, introspection, UserInfo, and OIDC discovery as unavailable

#### Scenario: Backend later advertises a protocol endpoint

- **WHEN** a supported endpoint appears in trusted realm metadata
- **THEN** the console renders it as copyable configuration without requiring a hard-coded frontend route change

### Requirement: Provide a public JWKS viewer

The console SHALL provide a readable table and safe raw JSON view of the realm's currently published public JWK Set and SHALL never expose or imply access to private signing material.

#### Scenario: Inspect verification keys during rotation

- **WHEN** active and still-valid retiring public keys are published
- **THEN** the JWKS viewer displays each `kid`, algorithm, use, curve or key type, and lifecycle context available from safe management metadata

#### Scenario: JWKS is empty

- **WHEN** a valid realm currently publishes an empty JWK Set
- **THEN** the console renders an operational empty state rather than treating the response as malformed or manufacturing a key

### Requirement: Generate capability-accurate client quickstarts

OAuth Client detail SHALL provide copyable issuer, client identifier, exact redirect URI, audience/resource, allowed scopes, and environment configuration plus Rust/Dioxus-oriented examples only for flows and endpoints the realm actually supports.

#### Scenario: Token endpoint is not implemented

- **WHEN** an operator opens Quickstart before Auth360 implements token issuance
- **THEN** the console limits guidance to current registration and discovery data and does not provide a nonfunctional authorization-code example

#### Scenario: One-time client secret is no longer available

- **WHEN** an operator opens Quickstart after leaving secret creation
- **THEN** examples use a placeholder or secret reference and never retrieve or reconstruct the stored secret

### Requirement: Provide safe copy and raw-data interactions

Developer-facing identifiers, URLs, snippets, and JSON SHALL have explicit copy controls, preserve exact values, and exclude secrets and unsupported claims.

#### Scenario: Copy an exact redirect URI

- **WHEN** an operator copies a redirect URI
- **THEN** the clipboard receives the exact registered value without normalization or surrounding presentation text

#### Scenario: Copy public JSON

- **WHEN** an operator copies metadata or JWKS JSON
- **THEN** the output contains exactly the safe public document currently returned by the server

### Requirement: Bound management and API exploration

Any management/API explorer SHALL expose only documented, permission-authorized operations, SHALL distinguish read from mutation, SHALL require normal destructive safeguards, and SHALL not retain credentials or secret payloads in history.

#### Scenario: Exercise a read-only endpoint

- **WHEN** an authorized operator invokes a supported read operation
- **THEN** the explorer shows the sanitized request, response status, safe response body, and request identifier

#### Scenario: Attempt an unsupported protocol operation

- **WHEN** an operator selects an endpoint or flow not advertised by the realm
- **THEN** the explorer refuses to invoke it and links to capability status rather than guessing parameters

#### Scenario: Prepare a sensitive mutation

- **WHEN** an operator prepares a key, credential, revocation, or destructive management request
- **THEN** the explorer delegates to the same confirmation and permission controls as the corresponding domain workflow

### Requirement: Keep developer diagnostics realm-bound

Developer metadata, JWKS, quickstarts, and explorer requests SHALL remain bound to the route realm and its configured issuer, regardless of browser Host or forwarded-header values.

#### Scenario: Host header differs from issuer

- **WHEN** the console is reached through a host that differs from the realm's configured issuer
- **THEN** displayed protocol URLs continue to derive from trusted realm metadata and not from the console request host

### Requirement: Report capability and request failures clearly

Developer tooling SHALL distinguish unavailable capabilities, invalid configuration, permission denial, and transient request failure while preserving safe correlation identifiers.

#### Scenario: Metadata request fails

- **WHEN** the metadata endpoint returns a structured or transport error
- **THEN** the console presents the failure and request context without falling back to invented endpoint values
