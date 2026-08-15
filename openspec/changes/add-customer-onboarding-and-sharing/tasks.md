## 1. Change Alignment and Prerequisites

- [x] 1.1 Review and approve this proposal, design, delta specs, and task list before application code changes begin.
- [x] 1.2 Reconcile the landing-page and console-entry requirements with the active `add-auth360-admin-console` change through the OpenSpec update workflow, preserving its unrelated completed work.
- [x] 1.3 Load the full-stack, database-schema, and validation project skills and trace the existing Operator login, Realm creation, Client, Resource, context, and audit slices before editing them.

## 2. Ownership and Signup Schema

- [x] 2.1 Add a forward-only migration for customer workspaces, owner memberships, verified Operator email identifiers, pending signup verification, direct management grants and permission rows, and pending email invitations.
- [x] 2.2 Add immutable Realm workspace ownership and authenticated creator attribution for new Realm, Client, Resource Server, and Scope writes with same-boundary foreign keys, uniqueness, expiry, and active-row indexes.
- [x] 2.3 Seed a reserved legacy platform workspace, backfill every existing Realm without fabricating creator identity, and make new ownership constraints mandatory after the backfill.
- [x] 2.4 Add PostgreSQL tests for concurrent normalized-email claims, verification token single use, workspace isolation, exact grant uniqueness, pending-invitation activation, expiry/revocation, and legacy backfill.

## 3. Shared Contracts and Configuration

- [x] 3.1 Add redacting signup, resend, and verification contracts plus safe workspace, membership, ownership, grant, invitation, and explicit management-target summaries to `auth360-shared`.
- [x] 3.2 Preserve existing permission codes and legacy login-name contracts while adding verified-email login support and serialization/version-skew tests.
- [x] 3.3 Add disabled-by-default signup configuration for public verification origin, bounded verification/invitation lifetimes, abuse limits, and communication mode.
- [x] 3.4 Implement an API-private communication port with a development/test link-log adapter, safe non-secret tracing, a test sink, and production readiness rejection for log-only delivery.

## 4. Customer Signup and Verification Domain

- [x] 4.1 Implement bounded email normalization, display/workspace validation, password hashing, rate limiting, uniform public responses, and atomic pending-signup replacement/resend behavior.
- [x] 4.2 Add public start, resend, and verify signup routes with request limits, no-store/security headers, verifier-only secret handling, and safe error mapping.
- [x] 4.3 Implement verification activation as one transaction creating the Operator, verified email, credential, workspace, owner membership, matching pending grants, authorization revision, and audit evidence.
- [x] 4.4 Extend operator authentication to resolve active verified email or existing login name with non-enumerating failure, unchanged credential/session protections, and strict Operator/Realm-User separation.
- [x] 4.5 Add focused API tests for valid signup, invalid input, duplicates and races, resend rotation, expiry/replay, unverified denial, email login, legacy login, secret exclusion, rate limits, and production fail-closed configuration.

## 5. Ownership-Aware Authorization and Sharing

- [x] 5.1 Introduce explicit platform, workspace, Realm, and Client authorization targets and central transaction-safe resolution for Platform Administrator, workspace owner, Realm grant, and exact Client grant authority.
- [x] 5.2 Extend operator context to return only owned/shared targets and effective permissions, distinguish ownership from grants, and invalidate stale context after membership or grant changes.
- [x] 5.3 Implement Realm and Client grant list/create/update/revoke APIs with canonical exact permissions, manage-requires-read validation, target-specific permission allowlists, idempotency, and audit.
- [x] 5.4 Implement immediate grants and notifications for existing verified emails plus expiring pending invitations, resend, update, revoke, and exact-email activation for unknown recipients without an acceptance token.
- [x] 5.5 Add authorization tests for owner authority, global Platform Administrator compatibility, foreign-workspace non-disclosure, Realm inheritance, exact Client isolation, permission-pair validation, stale revision denial, and immediate revocation.

## 6. Apply Ownership Across Management Resources

- [x] 6.1 Update Realm creation to require verified workspace ownership, persist workspace and creator, and filter Realm collection/detail/update behavior by ownership or covering grants.
- [x] 6.2 Update Client collections and every Client, redirect, credential, lifecycle, and allowed-scope operation to enforce owner, Realm-grant, or exact Client-grant permissions and record truthful creators.
- [x] 6.3 Update Resource Server, Scope, and Client-to-Scope operations to enforce workspace ownership or Realm Resource grants while denying Resource detail to Client-only grantees.
- [x] 6.4 Apply the same workspace predicates to User, Session, key, audit, capability, and other existing Realm-owned management surfaces so no alternate endpoint bypasses ownership.
- [x] 6.5 Add two-workspace HTTP/SQLx tests covering list/get/mutation isolation, delegated creation, owner visibility, shared-only navigation, foreign identifiers, and transactional audit failure.

## 7. Dioxus Landing, Onboarding, and Sharing UI

- [x] 7.1 Add accessible landing `Log in` and `Sign up` actions without protected data loading; point login to the existing operator BFF and signup to a new public route.
- [x] 7.2 Add public `/signup` and `/signup/verify` pages plus typed BFF functions with ephemeral password/token state, uniform submitted states, resend handling, and safe redirect into normal operator login.
- [x] 7.3 Add protected `/onboarding` first-Realm guidance that reuses configured issuer derivation and Realm validation and routes owners with no Realm to the wizard.
- [x] 7.4 Update console context, navigation, lists, empty states, and detail ownership labels so customers see only owned/shared targets and Client shares expose only safe parent context.
- [x] 7.5 Add Realm and Client access panels for exact email invitations, permission selection, status, resend/update, and immediate revocation with non-optimistic refresh.
- [x] 7.6 Add component/BFF tests for SSR/hydration secret exclusion, landing independence, signup states, first-Realm routing, owned/shared visibility, permission validation, and server/WASM feature separation.
- [x] 7.7 Align the API and BFF local-return allowlists with the specified `/console` and `/onboarding` entry paths and add redirect-boundary regression tests.
- [x] 7.8 Add accessible Dioxus `Eye`/`EyeOff` visibility controls to every password field, including the non-hydrated operator login document, with rendering and secret-boundary tests.
- [ ] 7.9 Re-render the operator credential document with a password-cleared, non-enumerating error after authentication denial instead of returning an empty browser `401`, and add BFF response tests.

## 8. Documentation, End-to-End, and Validation

- [x] 8.1 Document customer workspace ownership, Operator-versus-Realm-User boundaries, signup readiness, development link logging, future communication adapter expectations, sharing semantics, and deployment/rollback steps.
- [x] 8.2 Update API/UI example environment values and Compose configuration while keeping signup disabled by default and rejecting development communication mode in production.
- [ ] 8.3 Run browser E2E for signup, captured development verification, email login, first-Realm creation, Client/Resource creation, existing and unknown-email sharing, recipient visibility, delegated creation, and revocation.
- [x] 8.4 Run adversarial checks for cross-workspace IDs, email/invitation misbinding, enumeration, verification replay, stale grants, token/log/SSR leakage, and attempted platform-authority escalation.
- [x] 8.5 Run formatting, locked strict Clippy, shared/API/UI tests, PostgreSQL-backed tests, Dioxus server and wasm32 checks, Compose/container checks, and secret scans required by project validation guidance.
- [x] 8.6 Run `openspec validate add-customer-onboarding-and-sharing --strict`, reconcile any implementation discoveries through the OpenSpec update workflow, and report every skipped environment-dependent check honestly.
