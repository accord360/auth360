# OIDC Session Management Specification

## Purpose

Lets an OIDC relying party end a realm session it started, using RP-Initiated Logout, so a signed-out user is returned to a trusted location rather than left with a dangling session.

## Requirements

### Requirement: Terminate a realm session via end_session_endpoint
The protocol plane SHALL serve an `end_session_endpoint` at `/realms/{slug}/oidc/logout` that terminates the caller's realm session when presented a valid `id_token_hint` identifying that session, and SHALL advertise this endpoint in OpenID Provider discovery only once implemented.

#### Scenario: Logout with a valid id_token_hint
- **WHEN** a caller requests the end_session endpoint with an `id_token_hint` matching an active realm session
- **THEN** the system terminates that session and its refresh-token family

#### Scenario: Logout without a matching session
- **WHEN** a caller requests the end_session endpoint with an `id_token_hint` that does not match any active session
- **THEN** the system completes the request without error and without revealing whether a session existed

### Requirement: Validate post-logout redirection against registered redirect URIs
When a logout request includes a `post_logout_redirect_uri`, the system SHALL redirect the user agent there only if that URI exactly matches one of the requesting client's registered redirect URIs; otherwise it SHALL NOT redirect to an unregistered destination.

#### Scenario: Registered post-logout redirect
- **WHEN** a logout request includes a `post_logout_redirect_uri` that exactly matches a URI registered for the identified client
- **THEN** the system redirects the user agent to that URI after terminating the session

#### Scenario: Unregistered post-logout redirect
- **WHEN** a logout request includes a `post_logout_redirect_uri` that does not match any URI registered for the identified client
- **THEN** the system terminates the session but does not redirect to the requested URI
