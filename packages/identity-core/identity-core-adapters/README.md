# Identity core adapters

Concrete implementations of ports defined by `identity-core-application`.
Backend composition roots select and inject these implementations. Domain and
application crates must not depend on this crate.

Currently implemented: `clock::SystemClock`, which implements the application's
`Clock` port using Jiff's system wall clock. It has no runtime configuration.
Application tests should inject a fixed clock rather than depend on real time.
Wall-clock readings are not monotonic and must not measure elapsed durations.

Password verification, secure token generation, rate limiting and persistence
adapters are not implemented. Their application ports are now defined in the
application crate. Implementations must satisfy its documented security and
transaction contracts; product-owned database schemas stay with their backend.

Run from the repository root:

```sh
cargo check -p identity-core-adapters
cargo test -p identity-core-adapters --doc
cargo clippy -p identity-core-adapters --all-targets -- -D warnings
```

See the [core design](../../../docs/design/identity-core.md) for planned ownership
and the [application crate](../identity-core-application/) for port definitions.
