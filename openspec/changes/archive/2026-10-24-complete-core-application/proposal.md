## Why

The new identity-core application crate contains only a clock port and session
input/error types. Customer and workforce backends need shared, testable password
authentication and session lifecycle operations without importing HTTP or SQL.

## What Changes

- Document every existing Rust element in the domain, application and adapters
  crates with rustdoc, including private fields and test helpers, without changing
  runtime behavior. Deliver this independently of the pending use cases.
- Implement the first complete application slice: password authentication,
  session validation, and self-service session revocation.
- Define scoped commands, safe secret wrappers, authenticated results, typed
  failures, and ports for password verification, session token generation,
  clocks, attempt limiting, and transactional storage.
- Require current identity eligibility, credential/security revisions, and
  atomic session/audit changes at storage boundaries.
- Provide deterministic tests with fake adapters and document concrete adapter
  obligations and usage. Preserve the user's existing domain/application work.
- Non-goals: customer registration, workforce provisioning, HTTP or database
  adapters, crypto implementations, UI, OAuth/OIDC, recovery, MFA, federation,
  deployment automation, and changing the running API. These remain later slices
  in the identity-core design, not unfinished parts of this first milestone.

## Capabilities

### New Capabilities

- `core-application-authentication`: reusable scoped password authentication and
  session lifecycle use cases with explicit security and transaction contracts.

### Modified Capabilities

None. Existing deployed API behavior is unchanged.

## Impact

Primary changes are under `packages/identity-core/identity-core-application`,
its tests and README, and the package indexes. Small additive domain types may
be needed for eligibility and revision values; existing identity scope and Jiff
session semantics remain intact. No database migrations, public HTTP contracts,
runtime configuration, deployment files or UI changes are included. This adds a
Rust library API; backend integration requires separate adapter verification.
