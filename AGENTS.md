# Auth360 project instructions

Work in maintained platform apps `apps/auth360-api` and `apps/auth360-ui`, or independent Customer Identity apps `apps/customer-identity-api` and `apps/customer-identity-ui`. Retired Realm app records are historical only. Preserve existing edits; never change a live deployment without authorization.

Platform domain/application/adapters live in `packages/auth360-platform`; generated platform contracts are in `packages/auth360-platform-api-client`. Customer Identity owns `packages/customer-identity`, including `customer-identity-api-client`. Keep the workspace name `@auth360/customer-identity-api-client`. Shared Rust mechanisms live in `packages/identity-core`; APIs own persistence and authorization. UIs call APIs through server-only boundaries and never query PostgreSQL.

Read the affected app/package README and `infra/platform/README.md`. Use `vp` for pinned Node tools and Python for repository automation. Root commands target the maintained platform. Run focused tests/types/builds and strict OpenSpec validation for changes. Preserve SSR, per-request locale, origin/CSRF guards, opaque cookies and native credential/link forms. Application text belongs in Auth360 localization with matching English/Hindi keys. Keep current UI imports while shared-component adoption awaits review.

Use `cargo fmt --all --check`, relevant `cargo check/test --locked`, `vp test run`, maintained app typechecks and production builds as appropriate. Current browser verification is `python3 scripts/web-browser-journey.py --verify-build-secrets` after building both maintained UIs. Current contract checks are `vp run platform:contracts:check` and `vp run customer-contracts:coverage`.

Root Compose owns managed resources. Do not remove retained volumes or start/reset services as a side effect of code validation. No commit, push or deployment unless explicitly requested.
