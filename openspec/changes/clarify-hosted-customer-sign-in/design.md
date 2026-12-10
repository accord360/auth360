# Design

## Context

See proposal.md for motivation and placement. `openspec context --json` resolved the nearest repository root to `/Users/akshaypc/Developer/auth360`; `openspec store list --json` returned no registered stores. The configured schema is `spec-driven`.

Evidence inspected on 9 December 2026:

| Evidence | Consequence |
| --- | --- |
| User's live report at `login.auth360cloud.com` | Brand → service root → Administrator sign in is an observed customer distraction. This planning work does not independently claim a fresh live browser check. |
| `apps/customer-identity-ui/src/features/hosted/document.tsx` | Native document has an unconditional Customer Identity title suffix and a root brand anchor in both ordinary and consent layouts; navigation and administration variants share the renderer. Fix audience context at composition rather than removing one login anchor. |
| `src/server/hosted.server.tsx` | Customer and administrator routes share handling. Login already uses authentication-options `name`; customer description exposes identity-directory terminology. Signup alone overrides identifier copy to Email address. Native forms default identifier inputs to email and generic Continue. |
| `src/server/passkeys.server.tsx` | Existing passkey login uses the same native document, an Email address field and directory-centric description. Extend presentation consistently without changing ceremonies. |
| `src/routes/index.tsx` | Service root intentionally serves deployment administration and advertises Administrator sign in. Keep it distinct and stop customer pages linking there. |
| `packages/customer-identity/customer-identity-application/src/presentation.rs` | Safe authentication options supply directory name and allowed methods, not arbitrary product-home destinations or identifier-kind metadata. Do not infer accepted inputs from display names. |
| Accepted hosted, shell, management-experience and passkey specs | Preserve native secret handling, policy-aware signup/providers, accessible themes, independent authority and existing passkey identifier-first ceremonies. This proposal adds no sequencing requirement. |
| Active first-server and entitlement proposals | First-server expressly excludes authentication redesign; neither owns this shared hosted navigation fix. Their files remain unchanged. |

## Goals / Non-Goals

**Goals:** make audience and destination explicit in server-rendered composition, keeping one clear next step and all currently eligible customer alternatives. Use the brevity of the user's Google reference with Auth360 typography, colors and controls.

**Non-Goals:** changing platform OIDC configuration, role policy, domain ownership, the service landing's operational purpose, core identifier support, credential mechanisms or authenticated console layouts. No database or domain behavior changes.

## Decisions

### 1. Explicit audience and safe display context in the UI server

Replace implicit shared branding with an explicit customer/administrator/system-navigation context supplied by the owning handler. Customer documents receive a safe task title and trusted product display name from existing directory authentication context; Auth360's configured directory name currently supplies the platform product name. Avoid suffixing customer document titles with the developer product name Customer Identity. Administrator documents retain explicit administrator/product identity. Server continuations use neutral customer language when no display name is available.

Use escaped text for names, wrap long names and fall back to task wording such as “Sign in to your account,” “Create your account” or “Recover your account.” Missing display names do not imply missing authorization context. Missing/unknown directories or unavailable API state must render safe errors; never silently select another directory. Do not add repeated metadata calls that make proof/terminal pages fail merely to obtain a brand name. Carry only safe display context through existing server-owned journey state where available; never trust query-provided names.

Alternative: change the generic document's global root link and title for all callers. Rejected because administrator screens and neutral continuations have different audiences and titles, and a global change can silently regress them.

### 2. Non-interactive brand by default, no new destination configuration

Render a compact Auth360/product mark as text or artwork on customer login and related pages. Remove root anchors from ordinary and consent customer variants; make no hostname migration or new environment variable a prerequisite. This is the concrete default implementation: there is no product-home link to configure.

If an existing trusted customer product destination is supplied by a host composition, it must be explicitly classified as customer-facing and validated server-side for that context. Reject unsafe schemes, administrator paths, a root that leads to administration, foreign mounts and redirect chains entering administration. Generic same-origin validation alone is insufficient because the reported unsafe root is same-origin. If that guarantee cannot be established, render no link. Never reuse an OAuth redirect or arbitrary return query as a brand home. Authentication completion still follows the API's existing registered redirect, independently of brand navigation.

Alternative: point the brand to the identity-service root or a guessed platform domain. Rejected because the former is the defect and the latter couples the fix to unsettled domains. No public API/destination registry is needed for the non-interactive default.

### 3. Task copy and policy-aware action hierarchy

Customer login: “Sign in to <product>,” Email address where applicable, Password and a primary Sign in or Continue matching the actual step. Use brief help only where useful; omit identity-directory explanations. Keep the existing single password form and method alternatives. Signup retains Create account, verification/resend explains checking email where true, recovery explains the supported recovery step, and expired links offer a valid customer restart only if context allows it. No need for an extra identifier-first screen.

Continue existing `Field` label/help/error composition and provider controls. Show Create an account only for open signup. Show password and saved-code/passkey recovery under current method policy, alongside other permitted sign-in methods. Other methods remain distinct accessible secondary actions; provider-only or passkey-required configurations must not suggest unavailable password entry. Apply this to customer login/signup, verification/activation/resend, invitation acceptance, recovery start/complete and acknowledgments, existing passkey entry/recovery/proof pages, consent and errors/external callback notices. Preserve protected directory/browser continuation and mounted URLs on each transition.

Identifier presentation follows actual accepted operation inputs, never branding. Implementation inspection confirmed that existing password and passkey lookup accepts normalized non-email identifiers, with no directory identifier-kind metadata. Following the user's implementation clarification, use Email address or username and text input for sign-in, preserving API validation. Signup and emailed recovery retain Email address and email validation. No new email-only mode, configuration or identifier support is introduced. Technical JSON field names remain `identifier`.

Alternative: rename the generated operation label globally. Rejected because it also serves administrator/API/resource forms and does not solve input behavior or page audience.

### 4. Preserve runtime and security boundaries

The UI server owns display projection, route context and native response composition. Existing API/domain code owns admission, identity/identifier acceptance, proofs, administrator roles and OAuth bindings; persistence stays in the API. No database migration or generated public contract change is expected. The platform BFF continues its existing OIDC flow without gaining product administrator authority.

Use shared Field/Button/theme primitives and current SSR/native forms. No credential hydration or client router conversion. Keep current CSP, no-store/referrer restrictions, CSRF, opaque cookies, proof cleanup and minimal WebAuthn controller. Meaningful first HTML, logical focus, associated errors, 320 CSS pixel layout and 200 percent text enlargement are acceptance criteria. Test applicable light/dark and four accent palettes. Keep documented `/admin/login` entry with clear Administrator sign in copy; hiding it from customer navigation complements the existing independent server authorization.

Alternative: separate administrator and customer deployments/domains now. Rejected as unnecessary for presentation and owned by separate infrastructure decisions.

## Risks / Trade-offs

- Shared native document callers can retain overlooked root links → enumerate all customer variants and test errors/acknowledgments/consent as well as login.
- A trusted same-origin URL may still open administration → default to no link and test destination behavior, mount scope and redirects, not merely href strings.
- Reduced branding on metadata/proof errors → neutral task fallback preserves clarity and avoids fetching unsafe or stale directory context.
- Email copy can reject supported alternate inputs → verify actual operation constraints and conditional cases before changing type/validation; do not add identifier support under a wording change.
- Action simplification could hide a required method → test password-only, provider-only, optional/required passkeys and closed/invitation signup against existing API policy.

## Migration Plan

After review and a separate apply request, implement explicit document audience/context with safe defaults, customer copy/fields and all related states, then regression tests and documentation. No migration, environment change or domain move is expected. Build and test self-hosted and deployment-mounted variants and the platform's dedicated directory using isolated fixtures. Deploying is a separate operational action. UI rollback is possible without data changes, but must not be treated as acceptance of restored administrator links. Update the customer UI README and relevant hosted/platform login guides, linking shared procedures; retain existing administrator runbook entry.

## Open Questions

- Final concise English button wording and spacing can be reviewed visually within these requirements; neither affects policy or the selected architecture.
