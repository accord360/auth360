## Context

The accepted core application uses PasswordVerifier and SessionTokenFactory ports.
Only SystemClock is concrete today. Inputs already enforce byte limits and redact
Debug; DependencyError distinguishes invalid data from unavailable dependencies.
See [proposal](proposal.md) for scope. These adapters must be substitutable for
the test implementations without changing application/domain contracts.

## Goals / Non-Goals

**Goals:** implement real bounded password verification and independent secure
session material generation, with deterministic failure tests and documented wiring.

**Non-Goals:** persisted verifier design, password registration/upgrade APIs,
authentication orchestration changes, database/limiter adapters or runtime backend
integration. No existing API module is moved or imported. SSR, sensitive native
forms, transport DTOs and generated clients remain unchanged.

## Decisions

### Placement and SOLID boundaries

Add `password.rs`, `session_token.rs`, and a small private randomness helper under
`identity-core-adapters/src`. Password verification and token generation implement
separate application ports. Keep validation/configuration types near their adapter;
split password submodules if size warrants it, without adding new crates.

Reuse workspace `argon2`, `ring`, `base64`, `uuid`, `tokio`, and `thiserror` where
needed. The adapter also depends directly on core domain for SessionId construction.
Enable Tokio `sync` locally. Infrastructure dependencies never flow into domain
or application manifests. Concrete adapter constructors support extension without
changing use cases. Internal random/work-execution test seams must stay private
so deterministic RNGs cannot accidentally be selected by production callers.

Do not create an all-purpose crypto service or new public abstraction for every
library call. Separate responsibilities, small ports and contract tests supply
SOLID boundaries. Preserve existing SystemClock and its import path.

### Supported password profile

Use RustCrypto Argon2id version 19 with PHC-encoded hashes. Proposed constructor
configuration has explicit memory cost, iteration count, parallelism and maximum
in-flight jobs. Default profile: `m=19456` KiB, `t=2`, `p=1`, 32-byte output and
16-byte salt; default concurrency is two jobs. These are initial application
choices, not a claim of optimal tuning for every host.

Validate configuration before allocating work: memory 19456–65536 KiB, iterations
2–4, parallelism 1–4, positive concurrency, and checked multiplication limiting
`memory_kib * max_jobs` to 262144 KiB (256 MiB of Argon2 working memory per shared
verifier). Require Argon2's own parameter constraints too. Overhead is additional;
document that the memory bound is not a process RSS guarantee.

Each verifier accepts exactly its configured cost tuple, Argon2id version 19,
16-byte decoded salt and 32-byte decoded output. PHC preflight rejects missing,
duplicate, unknown or malformed parameters, unsupported algorithms/versions,
invalid encodings and mismatched dimensions before the expensive worker starts.
Do not use unrestricted PHC parameters merely because a library parser accepts them.

Matching exact profiles makes dummy work comparable and resource budgeting simple.
An unrestricted verifier or automatic acceptance of every historical profile is
rejected for this first release. Existing hashes with other parameters require
an explicit future compatibility/upgrade policy; no migration is implicit here.
The verified Argon2 mismatch maps to `Ok(false)`; invalid PHC/configured-profile
data maps to `DependencyError::InvalidData`. Other operational failures map to
`Unavailable`. Error and Debug output must not include passwords or hashes.

### Work execution, cancellation and dummy verification

Use Tokio blocking execution for Argon2 work. Check runtime availability without
panicking. A shared owned semaphore permit is acquired with a nonwaiting attempt
before scheduling work. Exhausted/closed admission returns `Unavailable`; there
is no unbounded adapter queue. Clones share configuration, dummy hash and admission
state. Independent verifier instances have independent budgets; composition roots
must reuse one instance/clone family for their intended resource boundary.

Move the permit into the blocking closure so it remains held until hashing ends,
even if the awaiting request is dropped. A started blocking task cannot reliably
be cancelled; do not advertise timeout cancellation as stopping CPU/memory work.
Tokio may queue admitted jobs internally, but this adapter bounds the number it
admits. Join failures return sanitized `Unavailable` outcomes.

Initialization is fallible and asynchronous. It validates configuration, obtains
fresh dummy password bytes and salt from system randomness, then creates one
dummy PHC hash on the same bounded blocking path using the configured profile.
Keep that hash private and redacted. `verify_dummy` verifies the submitted password
against this hash using the same admission and execution path as real verification;
both match and mismatch mean successful dummy work, never successful login.
Initialization failures produce no usable verifier. Dummy work mitigates obvious
account timing differences; it is not a claim of equal end-to-end response timing.

Blocking work requires owned bounded copies of borrowed inputs. Keep those copies
private and short-lived, never log/serialize them, and preserve password bytes
exactly. This change does not claim complete memory zeroization. Password hashing
for dummy initialization is private; no public enrollment/rehashing API is added.

### Session material generation

Implement the existing synchronous SessionTokenFactory using ring SystemRandom.
Fill a fresh 48-byte buffer through the fallible RNG API. Use 16 bytes for a UUIDv4
record ID, setting UUID version/variant bits, and a disjoint 32 bytes for the bearer
token. Encode all 32 token bytes as URL-safe base64 without padding: 43 ASCII
characters. Never derive a token from the UUID, timestamps, counters or user data.

An entropy error, including one after a partial fill in a test seam, returns
`Unavailable` and no SessionMaterial. Do not fall back to another predictable
source or call a UUID generator that hides RNG failure. Return the existing
SessionId and SessionToken wrappers; Debug remains redacted. Storage still must
enforce unique IDs/verifiers and persist only derived token verifiers. Random
generation does not guarantee mathematical collision impossibility.

### Tests and documentation

Password tests use fixed PHC fixtures and correct/wrong/whitespace-sensitive
passwords, including UTF-8 input. Verify unsupported/oversized-cost and malformed
hashes fail before the expensive work seam is invoked. Test configured bounds,
dummy-worker execution and error mapping. Use barriers/channels rather than
timing thresholds to test admission across clones, cancellation retaining its
permit until worker exit, runtime failure and worker failure.

Token tests inject deterministic bytes/failures through private seams to verify
UUID bits, disjoint byte use, full token encoding, partial-fill failure and
redaction. A production RNG smoke test checks shape and repeated generation;
sample uniqueness is not proof of entropy quality.

Run the real adapters through their application traits and at least one real
AuthenticatePassword workflow with fake storage/limiter only. Test correct/wrong
and unknown-account paths plus generation/verification failure propagation.
Document all Rust elements and constructor examples, profile compatibility,
resource/cancellation behavior and the remaining storage/limiter work.

## Risks / Trade-offs

- Exact profile acceptance can reject existing credentials → document it and
  require compatibility inventory before connecting to any existing backend.
- A hash worker continues after caller cancellation → hold its permit in the
  worker and test eventual release; operators size shared concurrency explicitly.
- An overloaded adapter returns an operational error → fail closed; backend rate
  limiting and HTTP response policy remain separate responsibilities.
- More verifier instances multiply the budget → share one clone family per
  intended resource boundary; no process-global mutable limiter is introduced.
- Secrets are copied into blocking workers → bounded private copies, redacted
  output and no zeroization guarantee; do not log worker panic payloads.

## Migration Plan

Add modules and dependencies to the adapter crate, then run scoped tests, Clippy,
Rustdoc, formatting and OpenSpec checks. No deployed component is switched over.
Rollback is removal of the new unused adapters; no stored data changes. Later
backend integration must separately verify persistence, limiter operation,
credential compatibility and transactional audit guarantees.

## References

- [RustCrypto Argon2 API](https://docs.rs/argon2/0.5.3/argon2/): PHC verification and algorithm support.
- [ring SecureRandom](https://docs.rs/ring/0.17.14/ring/rand/trait.SecureRandom.html): fallible random-byte generation.
- [Tokio spawn_blocking](https://docs.rs/tokio/latest/tokio/task/fn.spawn_blocking.html): blocking execution, bounded CPU work and cancellation limitations.
