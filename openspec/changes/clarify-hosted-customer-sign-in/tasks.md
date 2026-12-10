# Tasks

Implementation was authorized in a subsequent apply request. Checkboxes record only completed implementation and verification; detailed results are recorded in verification.md.

## 1. Customer document and sign-in slice

- [x] 1.1 Inventory native document callers, actual identifier constraints and trusted display context; implement explicit audience/task composition with non-interactive customer branding and meaningful titles. Verify rendered customer ordinary/consent/error variants have no service-root/admin anchors, neutral missing-name fallback, escaped long names and distinct administrator titles.
- [x] 1.2 Refine customer login copy, email label/help/input behavior and primary-action hierarchy using existing controls; retain any supported non-email inputs and existing method sequencing. Verify focused render/HTTP tests for email and any actually supported alternate inputs, password-only/provider-only/passkey-policy variants, and unavailable or unknown directory responses.
- [x] 1.3 Add regression coverage following customer brand/navigation actions and redirects, including invalid/untrusted/customer-destination cases and mounted paths; verify none reach the service root/admin path and non-interactive marks have no tab stop. Keep the no-link default when a safe destination cannot be established.
- [x] 1.4 Update `apps/customer-identity-ui/README.md` hosted-entry guidance and relevant platform login documentation with customer versus documented administrator entry, title fallbacks and unchanged current-hostname setup; verify relative links and remove no needed administrator runbook instructions. No example configuration changes are expected; document any discovered need before broadening scope.

## 2. Related customer journey slice

- [x] 2.1 Apply the same customer context, titles, plain-language copy and navigation rules to signup, verification/resend, activation, invitations, password/passkey recovery, acknowledgments, consent and external-failure/proof pages. Verify each state through focused native response tests, including missing/expired proofs and unknown context with no cross-directory or administrator fallback.
- [x] 2.2 Preserve policy-aware signup, password recovery, saved-code recovery, alternate method and return-to-sign-in actions with bound continuations. Verify open/closed/invitation-only signup and password-disabled/passkey-required cases, including API rejection of forbidden direct submissions and unchanged existing OAuth/browser bindings.
- [x] 2.3 Add keyboard and responsive checks for these customer states using production-built pages; verify 320 CSS pixel layout, 200 percent text enlargement, logical order, visible focus, associated errors and all applicable light/dark accent themes. Exercise native forms with JavaScript disabled and existing passkey capability guidance without credential hydration.
- [x] 2.4 Update linked signup/recovery/passkey customer guidance and UI README for the resulting copy and valid links; verify instructions correspond to current policy and distinguish customer help from operator recovery, without duplicating authentication policy or promising unsupported recovery.

## 3. Integrated acceptance

- [x] 3.1 Load the validation skill and run `vp run --filter @auth360/customer-identity-ui typecheck`, `vp run --filter @auth360/customer-identity-ui build`, `vp test run --project customer-ui` and `git diff --check`; record commands/results and missing prerequisites. If shared primitives change, also typecheck/build the platform consumer and run its affected tests; no public contract check is claimed unless contract changes actually require and receive one.
- [x] 3.2 Extend/run `uv run scripts/customer-ui-smoke.py` with isolated fixture databases for the sign-in/signup/recovery/consent regression and explicit independent administrator login/direct-access rejection. Repeat affected cases with `CUSTOMER_UI_TEST_GATEWAY=1 uv run scripts/customer-ui-smoke.py` for mounted paths; verify no customer control/redirect opens administrator navigation and no customer/platform session grants administrator access. Record screenshots and secret/no-store/CSRF/continuation evidence; do not substitute fixture results for a live production claim.
- [x] 3.3 Verify the dedicated platform directory's sign-in and supported account-help flow returns through existing OIDC to `/workspaces`, without changing issuer/callback/domain configuration or duplicating first-server onboarding tests. Record which fixture or approved environment established each result and any unverified live cases.
- [x] 3.4 Run `openspec validate clarify-hosted-customer-sign-in --strict`; review scenario-to-evidence coverage and overlap with the first-server/entitlement plans. Verify no policy, identifier capability, infrastructure-ownership or domain-migration requirement was added accidentally.

## Workflow follow-up

- After approved implementation and recorded evidence, use the matching sync/archive workflow. Planning completion does not authorize implementation, deployment, commits or pushes.
