# Identity core

Shared Rust libraries for the planned customer and workforce backends. Each
backend embeds the libraries and supplies its own persistence, policies and
configuration; there is no shared authentication server or identity database.

| Crate | Responsibility |
| --- | --- |
| [Domain](identity-core-domain/README.md) | Scoped identity, credential and session lifecycle values |
| [Application](identity-core-application/README.md) | Password login, session validation/revocation and outbound ports |
| [Adapters](identity-core-adapters/README.md) | Jiff system clock, bounded Argon2id verification and secure session material |

The repository root is the Cargo workspace. This grouping folder is not a crate
or a nested workspace. Dependencies point from adapters to application/domain,
never from domain or application to adapters. Capability-specific traits and
constructor injection implement the SOLID dependency boundaries.

The application workflows are implemented against ports. Production database and rate-limiting adapters, enrollment and backend integration
are still required. Existing API behavior, identity planes and UI remain unchanged.

See the [application guide](identity-core-application/README.md) for usage,
security contracts and checks, and the [design](../../docs/design/identity-core.md)
for the broader direction, including capabilities not yet implemented.
