## Context

See [proposal](proposal.md). Existing `passkey_policy.rs` owns directory/client policy preview/apply, uses `directory.write` or `clients.write`, serializes security transactions, audits commits and rejects passkey lockout. `DirectorySettings` currently covers signup and organization/agent controls, not password allowance. Public `AuthenticationOptions` projects allowed/required passkeys and eligible providers. Native hosted pages already consume those options. Console workflow `settings` currently exposes passkey preview/apply, and navigation is operation/permission-derived.

## Goals / Non-Goals

**Goals:** one discoverable directory policy page, truthful persisted/effective method state and API-enforced password control, preserving the existing policy owner.

**Non-Goals:** changing shared verifier mechanisms, platform authentication policy, credentials, RP configuration, provisioning integration or future authentication products.

## Decisions

1. Add `/admin/identity-directories/:id/authentication-methods` as a host-owned console view, including mount-aware routing and safe policy data. Extend existing directory/settings read projection if necessary for authorized policy status; do not perform a write-like preview with fabricated values merely to read state. Gate read/edit by existing respective permissions. Preserve API authority and request-scoped context. Shared presentation remains transport-free. Use shadcn Field, TanStack Form/Zod for interactive non-secret controls, and existing native preview/apply confirmation for the policy mutation. Move directory passkey actions out of generic settings, retaining application-specific policy actions. Provide a link from settings/provider pages. An anchor into generic settings was rejected because it does not provide the accepted dedicated page.

2. Add a forward-only directory `passwords_allowed` boolean default true, in the next schema migration after current schema 38, with matching schema inventory. Extend existing policy DTOs with optional `allow_passwords` for directory proposals (omission preserves current state; reject it for application proposals) and current password state in preview/read outputs. Keep operation identifiers/routes compatible. No new method-policy table, permissions or parallel policy engine. Password-only UI state without backend enforcement was rejected as misleading.

3. Extend the same serialized safety calculation to evaluate the complete proposed method set. A customer alternative must actually be usable under current directory, account and admitted application requirements; mere stored credentials or a configured provider are insufficient. Block disabling the last viable route even on empty directories. Keep existing passkey requirements/readiness/application blockers. Re-evaluate at apply time; retain revision/audit semantics and conservative directory session invalidation. Update last-method removal/provider-unlink safety to count only currently permitted methods. Do not automatically enable Require passkeys when disabling passwords: eligible external authentication remains independent.

4. Add effective password availability to public authentication options, considering the stricter passkey requirement. Use it consistently for native signup/login copy, forms and recovery links, including OAuth interaction entry. Enforce the allowance at authoritative password authentication/registration/invitation paths and their transactional completion checks. Guard password setup/recovery against creating forbidden sign-in authority; credential recovery never overrides policy. Audit online session/code/refresh/introspection/UserInfo eligibility so disabled password evidence cannot continue online. Existing passwords remain stored for later re-enablement; administrator passwords and external/passkey evidence are unaffected. Preserve CSRF, no-store, secret isolation and non-hydration.

## Risks / Trade-offs

- Wider security boundary than a navigation-only fix → explicitly test direct API calls, in-flight policy changes, existing evidence and last-method races using disposable fixtures.
- A configured external provider does not guarantee every account can sign in → require an existing usable owned link for active customers; keep current provider eligibility checks.
- Existing test suite does not prove mounted gateway continuity → include gateway cookie regression and a mounted production browser case in fixture validation.
- Users may confuse allowance with a requirement → separate labels, explanatory copy and preview of affected users/session invalidation.
- Policy changes affect existing customer access → deployment preserves current flags and default-enabled passwords; do not toggle live policy for demonstration.

## Migration Plan

Validate the feature against randomly named fixture databases, never the current customer database. Build reviewed API/UI images and update the original main managed deployment's image pins through the maintained route/manifest mechanism, preserving its worker-managed configuration and stable RP/keys. Apply only the additive migration on normal startup. Do not reset, copy or inspect customer credentials, create extra stacks/ports, alter platform-auth, or change administrator/customer policy during deployment. Verify the original mounted administrator route and health without bypassing permissions. Real-account edits and hardware checks remain user-driven.

After schema advancement retain compatible forward-fix images; do not roll back to schema-38-only binaries or drop new data. Record exact checks, runtime image identities and any unexecuted authenticated browser step. No commits, pushes or archive until requested and accepted.


## Accepted live review refinement — November 14

The user reported a Disabled-to-Allowed preview mismatch and confusion from an
editable Client id in a directory review. Consolidate directory entry on the
special page: a bare directory preview GET redirects to that editor rather than
opening a second generic form initialized from saved state. Native POST review
shows a Current/Proposed table for password allowance, passkey allowance and
passkey requirement, highlights changed rows, and separates impact/blockers.
All apply fields, including scope and revision, are hidden from editing; directory
scope has no client selector. Application proposals retain their own client-bound
flow. Back to edit preserves validated boolean draft choices, while using a fresh
current directory revision. API authorization and safety are rechecked on apply.

Use the existing dashboard shell for native review/confirmation without hydrating
it. Keep directory context static and omit interactive appearance/switch controls
on these native documents. Show authentication navigation before the longer
workspace group for discoverability. The regression must exercise Allowed →
Disabled through preview, Back to edit and apply, inspect hidden proposal values,
and verify the saved API state and removal of hosted passkey options through the
actual mounted gateway. Capture the comparison for visual review. A reported
mismatch is not itself proof of its root cause; distinguish reproduction from
confirmed regression evidence.


## Actionable blockers and saved-state clarity

Extend the existing policy preview response with same-directory blocking app IDs
and display names, total count and client-read authorization. Keep the existing
transactional block unchanged. Return at most 100 ordered names with a truthful
count and inventory link for larger sets; omit names for directory delegates who
lack clients.read. Exclude retired/foreign/non-requiring applications. Links are
constructed by the BFF using the reviewed directory plus validated UUIDs, never
arbitrary upstream URLs. Display named links beside the prominent unavailable
Apply action, not only a generic paragraph lower on the page.

Extend the current methods GET with an optional same-directory client selector,
authorized as clients.read rather than directory.read, and return that client's
requirement/revision with directory availability. The ordinary directory methods
loader must never use a client query to retarget its saved policy view. Load this
safe read for interactive application detail pages and show a dedicated Application
authentication section with a requirement control. Its native preview/apply remains
bound to the client in the route query and hidden body; reject disagreement and
use clients.write authority. Return to the same application after apply. Do not
expose editing on failed reads or to read-only callers.

Saved method cards read only persisted API state. Form/query values are drafts,
clearly labeled Unsaved changes when they differ; Back to edit preserves drafts
without presenting them as stored status. Preview GET/POST does not mutate policy
or revision. Regressions read API state before editing, after preview and after
Back to edit and compare unchanged revisions/cards. Only a successful Apply may
commit. Live customer/directory and Sales Genie policy remain untouched by tests.
