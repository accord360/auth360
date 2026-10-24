# Identity core domain

Framework-independent scoped identity references, credential lifecycle metadata,
and session creation/expiry/revocation rules. Jiff represents absolute timestamps;
application services supply time rather than the domain reading a system clock.

An identifier does not prove record existence or authentication. Domain objects
are local snapshots: revoking one does not persist it or update other copies.
Identity eligibility, security revisions and transactional authority are checked
through application contracts and their storage adapters.

Run `cargo test --locked -p identity-core-domain` from the repository root.
See the [core guide](../README.md) and [application guide](../identity-core-application/README.md)
for dependency boundaries, integration and verification.
