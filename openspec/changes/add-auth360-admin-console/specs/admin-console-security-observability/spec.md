# Admin Console Security and Observability

## Purpose

Defines safe signing-key and security-policy administration plus scalable, deterministic inspection of audit, authentication, and authorization evidence.

## ADDED Requirements

### Requirement: Inspect signing-key lifecycle without private material

The console SHALL display realm signing-key identifiers, `kid`, algorithm, lifecycle, activation and verification windows, created time, and public JWK metadata while never requesting or rendering private key, encrypted payload, nonce, wrapping material, or master-key data.

#### Scenario: List signing keys

- **WHEN** an operator with key-read permission opens the key collection and the backend supports listing
- **THEN** the console distinguishes staged, active, retiring, and retired keys and identifies the current verification overlap

#### Scenario: Inspect public key data

- **WHEN** an operator opens key details
- **THEN** only safe metadata and public JWK fields are available in human-readable and raw views

### Requirement: Safeguard signing-key rotation

Key generation, activation, and retirement SHALL use dedicated consequence-aware flows that explain effects on new signing, existing-token verification, JWKS publication, and the verification safety window.

#### Scenario: Activate a staged key

- **WHEN** an authorized operator confirms activation of a staged key
- **THEN** the confirmation identifies the prior active key's transition to retiring and the console reports the committed server result

#### Scenario: Attempt early retirement

- **WHEN** an operator attempts to retire a key before the backend safety window expires
- **THEN** the server rejects the transition and the console explains that existing tokens still require the public verification key

### Requirement: Show only supported security policy settings

Token, login, and client-security configuration views SHALL expose only settings modeled and mutable by the current backend, including explicit read-only treatment where mutation is unsupported.

#### Scenario: Inspect current realm token policy

- **WHEN** an operator opens security policy for the current kernel
- **THEN** the console shows supported realm fields such as configured access-token, Agent-token, and authorization-code TTLs, refresh rotation flag, OIDC flag, and DPoP policy without implying that unimplemented token flows are operational

#### Scenario: Setting is not supported

- **WHEN** the backend has no session TTL, refresh reuse, login policy, or client-security setting
- **THEN** the console omits or labels it unavailable and does not store a frontend-only value

### Requirement: Query audit evidence at operational scale

The audit log SHALL use permission-enforced, server-side bounded pagination, stable ordering, and filters supported by stored fields, and SHALL never load an unbounded event history into the browser.

#### Scenario: Filter current auth-kernel audit events

- **WHEN** an operator filters by realm, event type, object type, object identifier, outcome, request identifier, trace identifier, or time range supported by the current schema
- **THEN** the backend returns a bounded ordered page and the console preserves supported filters in the URL

#### Scenario: Filter field is not stored

- **WHEN** actor, subject, IP, Agent, Session, Delegation, or decision correlation is not present in the current audit schema
- **THEN** the console does not offer that filter until an additive backend contract and storage change exists

### Requirement: Explain audit events deterministically

Audit rows and details SHALL use event-type-specific deterministic renderers to provide a human-readable summary, structured fields, safe raw JSON, and related-object links without runtime generative interpretation.

#### Scenario: Inspect a client-secret event

- **WHEN** an operator opens a client-secret creation audit event
- **THEN** the console identifies the realm, client, credential, action, outcome, and correlation fields while excluding the secret and verifier

#### Scenario: Renderer does not recognize an event type

- **WHEN** a newer backend event type is returned
- **THEN** the console presents a neutral structured fallback and safe raw event instead of an invented explanation

### Requirement: Keep audit history immutable

The console SHALL provide no update or delete operation for committed audit events and SHALL treat server-returned audit data as historical evidence.

#### Scenario: Open audit detail

- **WHEN** an authorized operator opens an audit event
- **THEN** only inspection, copy-safe identifiers, correlation navigation, and explicitly supported export actions are available

### Requirement: Inspect authentication events when modeled

Authentication event views SHALL show time, principal, method or assurance data, outcome, client/session and safe network/device context only when a dedicated backend event contract stores those fields.

#### Scenario: Authentication event backend is absent

- **WHEN** Auth360 has not implemented user authentication or its event query API
- **THEN** the console marks Authentication Events unavailable and does not infer them from generic audit events

### Requirement: Inspect authorization decisions as explain records

When stored decisions exist, the console SHALL provide a bounded explorer showing time, subject, actor, Agent Instance, action, resource, result, Policy revision, Delegation, reason codes, and evaluation latency fields supplied by the backend.

#### Scenario: Open a stored decision

- **WHEN** an authorized operator opens a decision detail
- **THEN** the console renders immutable request inputs and available evaluation evidence with links to current and historical related objects

#### Scenario: Decision logging is disabled or absent

- **WHEN** the backend does not persist authorization decisions
- **THEN** no historical decision collection is shown and the console does not claim Authorization Explorer checks were persisted

### Requirement: Redact secrets throughout observability

Audit, authentication, decision, error, clipboard, telemetry, and raw-data views SHALL exclude passwords, hashes, authorization headers, bearer tokens, provider credentials, private keys, encrypted private-key payloads, and one-time secret values.

#### Scenario: Backend unexpectedly returns a forbidden secret field

- **WHEN** an observability payload contains a field classified as secret
- **THEN** the BFF rejects or redacts it according to the transport allowlist and the browser does not render or log the value
