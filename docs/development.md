# Development

Use the pinned Rust toolchain, Node and Vite+ versions. Install with `vp install --frozen-lockfile`. The maintained platform runs from `apps/auth360-api` and `apps/auth360-ui`; Customer Identity is independent in `apps/customer-identity-api` and `apps/customer-identity-ui`.

Read [platform setup](../infra/platform/README.md), the [platform API](../apps/auth360-api/README.md), [platform UI](../apps/auth360-ui/README.md), and [Customer Identity UI](../apps/customer-identity-ui/README.md) for actual origins, schema isolation and keys. Root `dev:web`, `dev:api` and `build` commands target the platform. Product commands use the product package filters.

Run current UI tests with `vp test run`, typechecks with `vp run typecheck`, and builds with `vp run build` plus `vp run --filter @auth360/customer-identity-ui build`. After both builds, `python3 scripts/web-browser-journey.py --verify-build-secrets` checks production platform and hosted/admin routes in English/Hindi using disposable API fixtures. It does not validate live identity-provider integrations. Native authentication/consent boundaries have focused UI tests; database/runtime integration tests remain in each app's guide.

Contract checks are `vp run platform:contracts:check`, `vp run customer-contracts:coverage` and `uv run scripts/test-api-contracts.py`. Rust workspace checks use `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings` and `cargo test --locked --workspace`; database integration fixtures require their documented disposable databases.

The old Realm applications and executable journeys were retired. [Historical development guidance](history/legacy-apps/docs/development.md) is retained for understanding prior migrations, not current setup. Shared packages and examples remain; use each README to identify current compatibility.
