# Verification — 2026-12-10

## Delivered behavior
- Native handoff success and unavailable pages link to the matched server’s administrator sign-in and recovery. URLs come from the authorized paginated deployment projection’s persisted ui_origin/ui_base_path, with canonical origin/path validation; form redirects and request hostnames are not used.
- Missing or invalid metadata leaves the password handoff intact and shows refresh/operator guidance instead of guessing a URL.
- Both languages explain saved-password continuation, required rotation, independent email proof, and offline operator assistance when delivery or inbox access is unavailable.
- Existing administrator challenge persistence already accepts active never-rotated administrators. Its atomic completion replaces the verifier, satisfies rotation, revokes sessions and consumes proofs. Product API behavior was preserved.
- Hosted recovery form and acknowledgment explain fallback and return to administrator login. Proofs stay in sealed browser-bound cookies and never in hydrated page state. No product session is issued by the platform.

## Passed checks
- `vp test run`: 31 files, 221 tests passed, including native handoff success/conflict, no-store, trusted addresses, invalid/missing metadata, admin recovery dispatch and sealed-proof completion.
- Both maintained app typechecks and production builds passed. Builds retain existing dependency directive/chunk-size warnings.
- `python3 scripts/web-browser-journey.py --verify-build-secrets`: production-built disposable mock APIs, English/Hindi, narrow/wide screens, two time zones, 136 route renders and zero hydration errors, plus JavaScript-disabled handoff, administrator sign-in and recovery submission. No database or mail transport involved.
- `cargo fmt --all --check` and `cargo clippy --locked --workspace --all-targets -- -D warnings` passed.
- `cargo test --locked -p customer-identity-adapters --lib`: 8 tests passed.
- `cargo test --locked -p customer-identity-adapters --test postgres --no-run`: all PostgreSQL test code including the new regression compiled.
- `vp run platform:contracts:check` and `vp run customer-contracts:coverage` passed; generated contracts unchanged.
- Strict validation of this OpenSpec change and `git diff --check` passed.

Loopback/browser checks and dependency-cache checks needed execution permission outside the default restricted environment; reruns passed. Initial failures were environment restrictions or corrected test expectations, not retained product failures.

## Remaining validation and operational limits
The ignored PostgreSQL regression `administrator_recovery_before_initial_rotation` was not executed: no explicitly disposable PostgreSQL fixture was supplied, and the visible containers belong to running installations. Do not infer real database or email-delivery acceptance from the browser mock checks. To finish, set CUSTOMER_TEST_DATABASE_URL to a CREATEDB role on an explicitly disposable fixture and run:

```sh
cargo test --locked -p customer-identity-adapters --test postgres administrator_recovery_before_initial_rotation -- --ignored --exact
```

No running deployment, real administrator account or bootstrap credential was changed. No external email was sent; no commit, push or deployment occurred. Awwwkshay’s existing administrator remains unchanged. Without configured delivery, a recoverable administrator email address, or access to that inbox, the intended administrator still needs the server operator’s verified offline recovery procedure.

## Authorized local deployment — 2026-12-10

At the user’s explicit request, rebuilt and recreated only Compose project
`auth360` service `platform-ui` using `--no-deps --no-build --wait`. The resulting
image is `sha256:03c96ddada08833aa8965e8a86065100e4bb72b0f837ace6f6a53cbd410407c4`.
Host-facing localhost:3000 liveness/readiness succeeded. In the existing signed-in
browser, Awwwkshay’s unavailable handoff now shows the saved-password sign-in and
Recover administrator access links, both targeting its persisted deployment mount:
`/customer-identity/f7a73e63-c96d-40d2-bdfa-723ad908581a/admin/{login,recovery}`.
Clicking recovery opened the intended deployment’s native administrator identifier
form; it was not submitted.

The managed UI already supplies the required administrator recovery form, so its
reviewed pin `sha256:eaa719551d3ebd0ef951e83db00d90f44c9df75cbd00fde1e30e6e970df2973b`
was retained. Consequently its existing recovery-page wording remains in use;
the additional new hosted-form copy in source awaits a separately reviewed managed
UI upgrade. The new recovery guidance is live on the platform handoff page.
No managed API/UI/database, worker, gateway or shared login container was recreated.
No credentials, image manifests, retained volumes or account state were changed,
and no recovery email was initiated. No disposable PostgreSQL fixture was readily
available, so the database regression remains compiled but unexecuted.

## 10 December: remaining database acceptance completed

`administrator_recovery_before_initial_rotation` passes against a new labelled, memory-backed PostgreSQL container (`auth360-openspec-fixture-20261210`), with a randomly named product fixture database. No running installation database or Awwwkshay credential was accessed or reset. The previously compiled but unrun test incorrectly assumed normal profile access before initial rotation and a rotation field in the profile projection. It now asserts the actual 403 boundary, checks the persisted rotation flag, and verifies successful proof completion, old password/session rejection, proof replay rejection and independent sign-in with the recovered password. Runtime authentication behavior was unchanged. Full log: `/private/tmp/auth360-openspec-resume-20261210/recovery-test.log`.
