# Tasks

Implementation was explicitly authorized. Checkboxes below are reconciled against the saved implementation and the evidence in verification.md, not inferred from planning artifacts.

## 1. Trusted environment presentation slice

- [x] 1.1 Add the safe authorized provisioning-context API contract and BFF/SSR loader; verify Compose/Kubernetes, unavailable configuration and foreign/not-found workspace responses with focused HTTP tests and `vp run platform:contracts:check` after generation.
- [x] 1.2 Replace unconditional local/reset wording with trusted environment presentation in creation and persisted-backend presentation for existing servers; verify rendered public Kubernetes HTML contains no local/Compose commands and local developer HTML links applicable guidance.
- [x] 1.3 Update `apps/auth360-ui/README.md`, `apps/auth360-api/README.md`, `docs/platform-api.md` and linked local/public guides for the new presentation contract; verify documented paths/configuration match API inventory and existing deployment ownership.

## 2. Personal workspace and guided creation slice

- [x] 2.1 Refine Your workspaces and the empty workspace with automatic Personal workspace explanation, Customer Identity discovery and clear first action while Workforce remains coming soon; verify first-entry/returning-user/restricted-role rendered cases and absence of Workforce create links.
- [x] 2.2 Add understandable server/administrator explanations and editable review to the existing addressable two-field form; verify field validation, labels/help/errors, keyboard focus and role-change handling without adding infrastructure inputs or promising administrator email delivery.
- [x] 2.3 Preserve payload-bound request identity through interruption/remount and changed-payload resolution, and focus the accepted deployment using the returned ID; verify double submit, possible-commit timeout, reload/resume and explicit edited-new-intent cases cannot accidentally create duplicate servers.
- [x] 2.4 Update the getting-started guide and UI README for the revised creation/review journey and separate product administrator; verify instructions match the actual handoff and existing no-store/native behavior.

## 3. Status and allowance integration slice

- [x] 3.1 Render state-specific progress, safe failure/retry, stopped/retired retention and ready-next-steps for each server; verify a pending server does not obscure a ready console link, observations remain honest and unavailable/foreign pages contain no stale workspace data.
- [x] 3.2 Clarify initial credential window, separate product login/password rotation and directory/application setup without implying verified OAuth readiness; verify native handoff, consumed/expired recovery and restricted roles expose no stored secret in hydrated state.
- [x] 3.3 After the companion entitlement summary/component exists, embed it in workspace discovery and creation review and compose its block/upgrade reasons with status guidance; verify Free/Paid, account-limit, capacity-limit, missing-policy and collaborator cases without copying quota constants or billing behavior into this change.
- [x] 3.4 Update first-use/status documentation and cross-link the entitlement guide owned by the companion; verify no duplicated commercial policy or public operator-reset instruction remains.

## 4. Integrated acceptance

- [x] 4.1 Load the project validation skill and run `vp run --filter @auth360/platform-ui typecheck`, `vp run --filter @auth360/platform-ui build`, relevant UI tests with `vp test run`, `vp run platform:contracts:check` and `git diff --check`; record exact commands/results and any unavailable prerequisites.
- [x] 4.2 Verify the production-built signup/activation/sign-in → Your workspaces → Personal workspace → discovery → review → accepted status → native administrator handoff → product console journey in isolated fixtures, including mobile/keyboard, reduced motion, SSR, workspace switching and secret checks; mark any real Kubernetes or provider case unverified unless actually rehearsed with authorization.
- [x] 4.3 Run `openspec validate refine-platform-first-server-experience --strict` and review against the companion plus active k0s deltas; verify every acceptance scenario has evidence and no deployment or payment claim exceeds the checks run.

## Workflow follow-up

- After approved implementation and evidence, sync/archive with the matching workflow; drafting these tasks does not authorize implementation or live rollout.
