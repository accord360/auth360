## Purpose

Defines the minimum complete OpenID Connect provider behavior needed for relying applications to authenticate Realm Users safely and verify identity claims.

## ADDED Requirements

### Requirement: Publish complete OpenID Provider metadata
An OIDC-enabled Realm SHALL publish discovery only when authorization, token, JWKS, ID Token, and UserInfo behavior is complete and consistently configured.

#### Scenario: OIDC Realm is ready
- **WHEN** every mandatory OIDC dependency is enabled for an active Realm
- **THEN** discovery advertises the exact issuer, endpoints, supported scopes, response types, subject types, claims, and signing algorithms

#### Scenario: Mandatory dependency is absent
- **WHEN** signing keys, User authentication, or another mandatory capability is unavailable
- **THEN** OpenID Provider discovery is not published

### Requirement: Issue verifiable ID Tokens
For grants containing `openid`, the token endpoint SHALL issue a signed ID Token bound to the issuer, Client audience, stable subject, authorization code, User Session, authentication time, and nonce when supplied.

#### Scenario: Nonce was supplied
- **WHEN** an authorization request includes a valid nonce
- **THEN** the resulting ID Token contains the exact nonce and cannot be substituted across requests

#### Scenario: OpenID scope was not granted
- **WHEN** a grant does not contain `openid`
- **THEN** no ID Token is issued

### Requirement: Minimize identity claims
ID Token and UserInfo claims SHALL include only standard claims authorized by granted scopes and Realm policy, and SHALL NOT expose password, credential, internal revision, or unrelated management metadata.

#### Scenario: Only openid scope is granted
- **WHEN** the Client receives an ID Token for only `openid`
- **THEN** it receives the stable subject and mandatory protocol claims without email or profile claims

#### Scenario: Email scope is granted
- **WHEN** `email` is granted
- **THEN** email and its truthful verification state are returned according to current User identifier evidence

### Requirement: Serve UserInfo for the token subject
The UserInfo endpoint SHALL accept a valid User access token with `openid`, verify issuer/audience/scope/current state, and return claims for exactly its subject.

#### Scenario: Valid UserInfo request
- **WHEN** a valid access token containing the required scope is presented
- **THEN** UserInfo returns the same subject and only scope-authorized claims

#### Scenario: Token belongs to another audience or is inactive
- **WHEN** the token is invalid, inactive, or inappropriate for UserInfo
- **THEN** the endpoint returns a standards-safe unauthorized response without identity data

