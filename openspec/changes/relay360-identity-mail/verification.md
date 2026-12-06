# Verification — 6 December 2026

Worktree: `/private/tmp/auth360-relay360-email`.
Branch: `codex/feat/relay360-email-transport`, based on `3da270f` (`feature/premium`).
The primary checkout and its existing empty planning stub were preserved.
No new Rust dependency, public API contract or database migration was introduced.

## Rust checks

- `cargo fmt --all --check`: passed.
- `cargo clippy --locked --workspace --all-targets -- -D warnings`: passed,
  including a final rerun after the compatibility correction.
- `cargo test --locked --workspace`: passed, 480 tests, zero failures;
  67 explicitly opt-in tests were ignored by that command.
- Selected opt-in PostgreSQL tests: six passed against a dedicated disposable
  PostgreSQL container, not an existing service database. These exercised delivery
  leases/retries/purging, delivery runtime/readiness/shutdown, hosted provider
  delivery, organization invitations, administrator invitations/recovery, and
  the platform ownership/invitation outbox workflow.
- New regressions exercise every Customer Identity delivery purpose (10), stable
  logical keys and content, platform invitations, mandatory production HTTPS,
  secret-file/exclusive settings, malformed/oversized receipts, 200/400/401/403/
  409/429/503 responses, refusal to forward credentials through redirects, and
  retry after a damaged acceptance receipt.

The first loopback SMTP run was denied by environment socket permissions; it
passed when rerun with local test access. The opt-in database checks found a
compatibility issue with an independently configured hosted UI and disabled mail;
that guard was corrected and regression coverage plus the six database checks
passed on rerun. The standard Customer Identity suite was rerun after this fix: 29 passed,
58 explicitly opt-in cases ignored (six database checks were run separately).

## Integrated Docker delivery

The owning Relay360 chat ran its reproducible script with this worktree read-only:

```sh
python3 scripts/verify_auth360_sending.py \
  --fixture infra/sending/.local/check-qx9p8cze/fixture.json \
  --auth360-source /private/tmp/auth360-relay360-email \
  --auth360-binary /Users/akshaypc/Developer/auth360/target/debug/customer-identity-api
```

This command runs from `/Users/akshaypc/Developer/relay360`. Its final output was
checked in `/private/tmp/relay-auth360-mail-smoke.log` and the Relay360 chat's
execution record. It used a fresh Auth360 database/process and the actual Docker
Relay360 API, durable PostgreSQL and Mailpit, with no Relay360 web service in the
fixture. Real signup activation and recovery proofs were consumed successfully.
A deliberately dropped committed 202 response caused an identical body/key retry
with the original receipt and exactly one captured message. A transient API 503
left encrypted pending work, which delivered after recovery without SMTP bypass.
After stopping the isolated Auth360 process, service-key dispatch still worked
and an invalid key was denied. Token/key/password canaries were absent from the
identity and Relay360 logs. The owning chat also verified standalone restart
persistence and sender/key isolation. Existing user services were left running.

## Configuration and documentation

- `python3 infra/kubernetes/test_render.py`: 14 passed; default SMTP render stays
  byte-for-byte equivalent. Relay360 render routes static login, worker invitations
  and managed customers through file credentials, removes SMTP settings, and
  permits only the configured private `/32` TCP443 target for private sending.
- `python3 scripts/test-platform-compose.py`: passed, including Relay360 managed
  settings, key-file projection and refusal of HTTP without local opt-in.
- Root Compose profiles `apps`, `app_deps`, `full`, `web`, `full-web`, `standalone`,
  `standalone-web`, `test`: all validated offline.
- Root plus `infra/relay360/compose.local.yml`: validated using a temporary dummy
  key file; both active senders select Relay360, have no SMTP variables, and mount
  the key read-only. A separate disposable Compose permission check also
  initialized a dummy private host key and proved UID/GID 65532 can read its
  projected mode-0400 file. The first permission check used a host temporary path
  not shared with Colima; rerunning in the shared host directory passed. Only that check project was removed. No existing root
  services were started or changed by configuration validation.
- Changed Python files: syntax compilation, Ruff lint and Ruff format checks passed.
- OpenSpec strict validation passed. Documentation links and whitespace checked.

## Build verification

The native Customer Identity executable built successfully with `cargo build
--locked -p customer-identity-api-server --bin customer-identity-api` and was used
for the integrated test. Both production targets built successfully from the feature source:

```sh
docker build -f apps/customer-identity-api/Dockerfile -t auth360-relay-mail-check .
docker build -f apps/auth360-api/Dockerfile --target worker -t auth360-relay-worker-check .
```

The Customer Identity image was rebuilt after the disabled-mail compatibility
correction. These are local Linux/arm64 builds on this host; no Linux/amd64
release image was published or tested. With container networking disabled,
production startup rejected a plaintext Relay360 endpoint and accepted complete
HTTPS Relay360 settings up to the expected isolated database connection failure;
dummy credentials remained redacted. Customer image ID:
`sha256:dfecc52aee2583bbd9d513e6d005bb45ed8b56b855edbbc15c78641306265c0e`.
Worker image ID:
`sha256:93e3a9b996b9a83ca45f66ff28f6fc9e51966283c092d0adf8f7cb13adacb981`.
The temporary regression database container was removed after checks.
No image is pushed or deployed.

## Release boundary

No real SMTP credentials, DNS verification, production service target or real
recipient was supplied. External release still requires deployment target,
private endpoint DNS/IP/certificate and routing, durable Relay360 service,
verified sender/domain and authenticated TLS SMTP provider, provisioned scoped
service-key secret, controlled image rollout/rotation and an approved recipient.
No production deployment, push or real inbox test was attempted.

All active mail paths are inventoried in `docs/relay360-mail.md`. Independently
installed customer services require their own configuration/secret projection.
Legacy `auth360-api-old` has no live email implementation (disabled/dev-log sinks
only); it is excluded from this integration and would need separate transport
provisioning before being revived for live email. UI and public API behavior did
not change, so frontend/browser build suites and contract regeneration were not run.
