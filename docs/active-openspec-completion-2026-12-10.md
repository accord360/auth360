# Active OpenSpec completion — 10 December 2026

All locally actionable implementation and verification is complete: **10 of 12 active changes, 115 of 117 tasks**. Forty-seven previously unchecked tasks were reconciled against actual code and fresh evidence. Two operator/live acceptance tasks remain honestly unchecked; no archive/sync, push or production deployment was performed. The user subsequently authorized local commits and local UI upgrades.

## Per-change status

| Change | Tasks | Result |
| --- | --- | --- |
| [define-platform-server-entitlements](../openspec/changes/define-platform-server-entitlements/tasks.md) | 19/20 | Operator activation review required |
| [deploy-auth360-on-k0s](../openspec/changes/deploy-auth360-on-k0s/tasks.md) | 25/26 | Live backup acceptance required |
| [internationalize-auth360-ui](../openspec/changes/internationalize-auth360-ui/tasks.md) | 14/14 | Complete |
| [refine-platform-first-server-experience](../openspec/changes/refine-platform-first-server-experience/tasks.md) | 14/14 | Complete |
| [restore-administrator-handoff-access](../openspec/changes/restore-administrator-handoff-access/tasks.md) | 6/6 | Complete |
| [clarify-hosted-customer-sign-in](../openspec/changes/clarify-hosted-customer-sign-in/tasks.md) | 12/12 | Complete |
| [remove-retired-auth360-apps](../openspec/changes/remove-retired-auth360-apps/tasks.md) | 4/4 | Complete |
| [add-hindi-ui-localization](../openspec/changes/add-hindi-ui-localization/tasks.md) | 7/7 | Complete |
| [relocate-customer-identity-api-client](../openspec/changes/relocate-customer-identity-api-client/tasks.md) | 3/3 | Complete |
| [restrict-additional-workspaces](../openspec/changes/restrict-additional-workspaces/tasks.md) | 4/4 | Complete |
| [relay360-identity-mail](../openspec/changes/relay360-identity-mail/tasks.md) | 4/4 | Complete |

| [repair-audit-event-presentation](../openspec/changes/repair-audit-event-presentation/tasks.md) | 3/3 | Complete |

## Where the work resides

All deliverable edits are in the regular checkout `/Users/akshaypc/Developer/auth360`, branch `main`, starting HEAD `f0d22bd0e31b50f5c8870b857c1a11ddfb380cb6`. The original a3b7 checkout is clean at saved snapshot `3324964bd70bb2c4e451f6792ce772c0e26760f2`, based on that main HEAD. The saved checkout already includes its authored work plus later recovery, localization/control and repository cleanup edits. No destructive synchronization or final changes in another worktree were used. Existing unrelated edits were preserved.

Starting hashes, a binary diff and exact before-edit copies are at `/private/tmp/auth360-openspec-resume-20261210`. Test outputs and the inspected real signup/workspace screenshot are alongside them.

## Implementation completed or repaired

- Creation recovery uses a bounded conflict flag rather than translated text. Possible-commit requests keep the same payload/key across reload. A confirmed conflict offers an explicit review/new-request choice without cancelling an earlier server, sending a new request automatically or bypassing allowance. Hindi browser regression verifies a deliberate edited request receives a new key.
- Connected-service counts respect the selected locale. Out-of-range numeric instants render the bounded unavailable label instead of throwing in console projections; stored/API UTC, date-only values and durations are untouched.
- The unrun administrator recovery test was corrected to reflect forced-rotation profile denial and the actual profile projection, then executed successfully. No runtime credential/reset behavior was changed.
- Added transaction-failure rollback, retained over-limit stop/start/retire and read-only inventory database coverage, plus configured Paid/collaborator presentation coverage.
- Expanded production browser checks cover guided creation, stale allowance refresh, uncertain resumption, explicit Hindi conflict recovery, concurrent English/pseudo SSR, mobile/keyboard/reduced motion, native passkey timestamp CSP/secret boundaries and New York DST.
- Four strict-validation warnings in Kubernetes specs were corrected by redistributing existing clauses into concise requirements/scenarios, preserving their behavior.
- Preserved the separately saved Accord360 LanguageSwitcher adoption and retired legacy-app changes; this apply adds no new shared-component migration or example localization.

## Fresh verification

| Check | Result |
| --- | --- |
| `cargo test --locked --offline --workspace` | 162 passed; 71 environment-gated tests ignored by the default run |
| Explicit disposable PostgreSQL acceptance | 10 distinct relevant tests passed: entitlement (2), platform persistence (1), Kubernetes admission/upgrade (3), security admission (1), session lifecycle/HTTP (2), administrator recovery (1) |
| `cargo clippy --locked --offline --workspace --all-targets -- -D warnings` | Passed |
| `cargo fmt --all --check` | Passed |
| `vp test run --project platform-ui --project customer-ui` | 228 passed in 32 files |
| `vp run typecheck` | Both maintained UIs passed |
| Platform and Customer Identity production builds | Both passed |
| Focused UI formatting/lint and `git diff --check` | Passed |
| Platform and Customer Identity generated contract drift/coverage | Both passed |
| Production browser matrix | 144 EN/HI route renders at 320/1280px in Kolkata/Honolulu, four guided creation cases, four English/pseudo New York DST cases, concurrent locale SSR and no page/hydration errors |
| Real isolated identity journey | Signup, locally captured activation email, verification, sign-in, consent, platform callback and Personal workspace passed; administrator session stayed independent |
| Portable delivery and render/policy tests | 14 + 14 passed |
| Companion dedicated-backup-policy tests | 4 mocked tests passed, read-only checkout inspection |
| Strict OpenSpec validation | All 12 active changes passed |

Browser creation/provisioning/handoff/console checks use deterministic API fixtures; the real signup/callback fixture uses fresh isolated API databases and a local mail sink. They do not claim a real managed server, live provider or public cluster rollout. The tested signup screenshot was inspected. The memory-backed PostgreSQL fixture and task-owned API/UI preview processes were stopped; existing running installations were not reset or reconfigured.

## Exact remaining blockers

### define-platform-server-entitlements — task 5.1

An operator must review the actual installation inventory, sponsor mappings, ambiguous/over-limit exceptions and effective versioned policy, and approve the installation's worker/API/UI cutover. Optional Paid limits and upgrade destination must be genuine operator configuration; fixture values are not production choices. A previously reported missing policy row is expected to fail closed and was neither configured nor bypassed here. Pricing, billing and future Workforce enablement remain separate decisions, not invented implementation commitments.

### deploy-auth360-on-k0s — task 7.4

The companion checkout now lives at `/Users/akshaypc/Developer/accord360-infra`, not the former awwwkshay-infra path. Dedicated-bucket Terraform declarations already match in local dev/qa/main and cached remote refs (SHA-256 prefix `9b2d9b07de235f82`). That part is implemented. Current own-bucket HeadBucket, native Barman backup/isolated restore and foreign-bucket/object denial must still be verified for platform, login and both managed profiles, followed by verified secret delivery and immutable release references. Companion readiness/handoff docs explicitly retain these gates. This request authorizes neither those live production operations nor Git promotion/deployment. Existing-app restore evidence is insufficient for Auth360.

## Detailed evidence

- [Localization and browser time zones](../openspec/changes/internationalize-auth360-ui/verification.md)
- [First-server onboarding and creation recovery](../openspec/changes/refine-platform-first-server-experience/verification.md)
- [Entitlements and operator gate](../openspec/changes/define-platform-server-entitlements/verification.md)
- [Administrator handoff/recovery](../openspec/changes/restore-administrator-handoff-access/verification.md)
- [Kubernetes and backup acceptance](../openspec/changes/deploy-auth360-on-k0s/verification.md)


## Managed gateway language regression — 2026-12-10

Reproduced the reported failure on the authenticated managed `/customer-identity/f7a73e63-c96d-40d2-bdfa-723ad908581a/admin/account` page through localhost:3000: selecting Hindi reverted to English. Both the gateway and product mounted-request cookie boundary omitted `auth360_locale`; the gateway also discarded its response cookie. They now allow the exact display-preference cookie alongside appearance. Root Path/no-Domain response restrictions and platform/sibling credential isolation remain enforced.

Gateway regressions passed (2 tests), both maintained UI suites passed (225 tests in 31 files), and Customer Identity typecheck passed. Added mounted POST/redirect/follow-up Hindi rendering coverage and malformed preference/platform-cookie isolation assertions. Rebuilt the customer UI and gateway locally, pinned the reviewed UI image using the existing UI-upgrade helper, and verified all services healthy. Actual Chrome selection on the managed administrator login page translated to Hindi and persisted after reload; screenshot: `/private/tmp/auth360-local-restart-20261210/managed-language-hi.jpg`. English was restored afterward. The earlier session-expiry limitation was resolved in a subsequent authorized retest: a fresh temporary Chrome tab reached the signed-in managed `/admin/account` page using the existing session. Selecting Hindi changed the heading to `आपका खाता`, profile labels and actions translated, and Hindi remained selected after reload on the same account URL. Switching back to English restored `Your account` and English labels. No credentials were entered/reset, profile fields submitted or sessions replaced; the temporary tab was closed. Screenshot: `/private/tmp/auth360-local-restart-20261210/managed-account-hindi-reload.jpg`.


## Local restart verification

All 12 running Auth360 services are healthy; all three one-shot initializers completed with exit 0. All 12 checked local URLs return HTTP 200. Existing persistent mounts and protected configuration/secrets in five volumes are preserved. The four unrelated Relay360 container IDs/states are unchanged. Local images were rebuilt from this checkout; the managed API upgrade first passed a check against an isolated restored database copy. Temporary restore containers/network were removed. The subsequent language repair rebuilt only the customer UI and gateway, preserving API/database/mail pins. Final image, mount and endpoint verification passed again afterward.

Private pre-restart database/configuration backups, original image references, build/upgrade logs, final image IDs and `verification.json` are at `/private/tmp/auth360-local-restart-20261210`. Existing Mailpit services had no persistent inbox volumes; no claim is made that ephemeral captured mail survives recreation. No production deployment or entitlement activation occurred.

The broader `openspec validate --all --strict` check returned 59 passed and 21 failed items because 21 existing canonical specs contain requirements longer than 500 characters. All 11 active changes pass `openspec validate --changes --strict`; canonical spec formatting was left intact rather than expanding this work into historical cleanup. Gateway regressions (2), both UI suites (225) and final whitespace integrity passed after the mounted-language fix.

## Audit log repair and saved-work commit review

The additional audit repair is complete; see [its exact evidence](../openspec/changes/repair-audit-event-presentation/verification.md). The final selected active-change validation passes all 12 changes. The two operator gates above remain unchecked. The prior language fix is local commit `82be29c`. The subsequent all-saved-work commit includes maintained product/spec/docs, repository cleanup and the required verified shared UI vendor artifact. The local `.pnpm-store` cache is ignored; private backups, configuration, secrets, runtime logs, screenshots, generated build outputs and database volumes stay outside commits. Credential-pattern review found only documented disposable local test URLs and negative security fixtures, with no new private keys or service tokens. The vendor archive matches its documented SHA-256 and contains compiled UI, declarations, license/notices and package documentation. No further shared-component adoption was introduced.
