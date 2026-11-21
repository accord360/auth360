# Core crypto adapters Specification

## Purpose

Provide concrete reusable cryptographic adapters for bounded password verification
and secure session material generation through the core application's existing ports.

## Requirements

### Requirement: Supported password verification

The adapter SHALL verify exact password bytes against valid PHC hashes using its
configured Argon2id version 19 profile. Correct passwords SHALL match and incorrect
passwords SHALL return a mismatch. Unsupported or malformed stored hashes SHALL
produce a sanitized invalid-data failure rather than a mismatch or authentication.

#### Scenario: Matching and nonmatching passwords
- **WHEN** a valid supported hash is verified with the correct password and then a different password
- **THEN** the first verification matches and the second returns a mismatch without modifying stored credentials

#### Scenario: Exact password preservation
- **WHEN** a password contains spaces or multibyte UTF-8 characters
- **THEN** verification uses the original bytes without trimming or normalization

#### Scenario: Unsupported stored material
- **WHEN** a hash has missing, duplicate or unknown parameters, invalid salt/output encoding or lengths, an unsupported algorithm/version, or a cost tuple different from the configured profile
- **THEN** verification returns invalid data before expensive hash work starts

### Requirement: Bounded password work

Configuration SHALL validate memory, iteration, parallelism and concurrency limits
before work is admitted. The adapter SHALL bound admitted jobs across clones,
execute expensive work away from asynchronous executor workers, and fail closed
when capacity or runtime execution is unavailable. Cancellation SHALL NOT release
capacity before an already-running worker finishes.

#### Scenario: Invalid configuration
- **WHEN** configuration exceeds any supported cost or combined memory/concurrency bound, is zero where positivity is required, or overflows validation arithmetic
- **THEN** construction fails before allocating an expensive hash job

#### Scenario: Capacity exhausted across clones
- **WHEN** all shared job slots are occupied and another clone receives a verification request
- **THEN** it returns an unavailable outcome without admitting another expensive job or creating an unbounded waiting queue

#### Scenario: Caller cancels a running request
- **WHEN** the caller drops a verification future after blocking work starts
- **THEN** that work retains its slot until completion and subsequent requests cannot bypass the concurrency bound

#### Scenario: Worker or runtime failure
- **WHEN** required execution cannot start or a worker fails
- **THEN** verification returns an unavailable outcome and does not disclose secret data in its returned error

### Requirement: Real dummy verification

The adapter SHALL initialize a private dummy hash with its configured profile and
perform actual password verification for dummy calls through the same admission
and execution path as real verification. Dummy results SHALL never establish an
identity, regardless of whether the supplied password matches the dummy material.

#### Scenario: Unknown-account work
- **WHEN** the application requests dummy verification for an unknown account
- **THEN** bounded hash work executes and its successful completion returns no authenticated identity or session

#### Scenario: Initialization or dummy-work failure
- **WHEN** initialization lacks entropy/execution capacity or dummy verification cannot complete
- **THEN** no usable verifier is constructed or the operation returns an unavailable outcome, respectively, without a no-op fallback

### Requirement: Independent secure session material

The token factory SHALL generate a fresh UUIDv4 record identifier and a separate
256-bit bearer secret using system cryptographic randomness. The token SHALL
encode all secret bytes as unpadded URL-safe base64 and SHALL NOT be derived from
the record identifier, time, counters, identity or other predictable values.

#### Scenario: Successful generation
- **WHEN** random-byte generation succeeds
- **THEN** the result contains a valid UUIDv4 record ID and a 43-character bearer token decoding to 32 bytes drawn separately from the ID bytes

#### Scenario: Randomness failure
- **WHEN** random-byte generation fails, including after a partial fill
- **THEN** generation returns unavailable without returning partial material or using a predictable fallback

### Requirement: Secret-safe interchangeable adapters

Adapters SHALL satisfy the existing core password/token port contracts without
introducing infrastructure dependencies into the domain or application layers.
Passwords, hashes and bearer tokens SHALL NOT appear in adapter Debug output,
returned errors or deliberate logs. Public documentation SHALL explain supported
profiles, configuration bounds, cancellation semantics and integration limitations.

#### Scenario: Application wiring
- **WHEN** the real crypto adapters replace test crypto implementations in the password-authentication workflow
- **THEN** success, mismatch, unknown-account and dependency-failure behavior follows the accepted core application contract

#### Scenario: Debug or failure inspection
- **WHEN** secret-bearing adapter state/results are debug-formatted or failures are returned
- **THEN** no password, encoded hash, bearer secret or underlying error payload containing them is exposed

### Requirement: Separate connection credential purposes
Shared cryptographic adapters SHALL protect upstream connection credentials and connection transactions using distinct authenticated purposes while preserving existing context encodings. Shared mechanisms SHALL NOT confer authority to use credentials or merge customer and workforce identity state. Product deployments SHALL select independent custody material.

#### Scenario: Purpose substitution
- **WHEN** protected upstream refresh material is used as a local refresh verifier, access credential, connector secret or connection transaction
- **THEN** the incompatible context is rejected

#### Scenario: Existing protected records
- **WHEN** support for the new purposes is introduced
- **THEN** existing supported encrypted records and verifiers remain readable/verifiable under their original unchanged context encodings

#### Scenario: Separate product deployment
- **WHEN** another product reuses the shared adapters with its own custody and persistence
- **THEN** it gains no access to customer connections, grants or identity state

### Requirement: Explicit product and deployment custody namespace
New vault purpose contexts SHALL bind a trusted product namespace, immutable deployment identity, directory, owner, connection and credential generation. Existing purpose encodings SHALL remain unchanged. Namespace selection SHALL come from trusted composition rather than request fields, and products SHALL use independent custody material and persistence.

#### Scenario: Cross-product ciphertext substitution
- **WHEN** protected material is presented under another product or deployment namespace
- **THEN** authentication fails even if directory and owner identifiers coincide

#### Scenario: Compatibility fixtures
- **WHEN** new context versions are introduced
- **THEN** regression fixtures verify existing purpose discriminants and encoded contexts remain compatible
