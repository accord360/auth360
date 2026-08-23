## Why

The management console exposes the underlying authorization model in a fragmented, code-oriented way: administrators must know permission codes and resource identifiers, and Tenant selection is duplicated across the page.  It also lacks several safe administration lifecycle actions, has inconsistent visible copy, and currently remounts data views often enough to produce repeated requests and Dioxus element-reclamation errors.

## What Changes

- Replace duplicated Tenant selection controls with one persistent sidebar Tenant dropdown that switches the server-backed Tenant context and refreshes authorized navigation; reserve the top bar for a semantic breadcrumb that indicates page location through linked ancestors and a current-page item.
- Turn Resource Set administration into a guided flow that explains the relationship between Resource Sets, management Roles, permissions, and User/Group assignments; replace raw permission-code and resource-ID entry with a searchable permission picker, removable selected-permission chips, and coverage previews.
- Provide complete safe console lifecycle controls for custom management Roles, Tenant Groups, managed Realms, Realm Groups, and Realm application Roles.  Management and Realm Users retain their identity-safe lifecycle model (create, read, update, disable/recover or revoke mapping) rather than gaining irreversible physical-delete controls.
- Let authorized administrators invite a management User to the active Tenant from the Management User directory, without conflating a Tenant membership with a global management identity.
- Make the application's English copy consistent, centrally maintained, and title-cased for visible labels such as “Resource Sets”; clarify management permissions versus OAuth scopes and apply shared card, panel, and action-row alignment across every UI surface.
- Build repeated UI patterns from shared Dioxus components and semantic theme tokens so layouts, controls, typography, colors, spacing, and states can be changed consistently without per-screen rewrites.
- Reduce administration form friction by deriving editable URL-safe slugs from names and, for Realm creation, a provisional issuer URL from the active deployment origin and slug.
- Stabilize console resource lifetimes so normal navigation does not issue repeated background reads or emit Dioxus element-reclamation errors.

## Capabilities

### New Capabilities

- `management-console-usability`: Guided, understandable management-console navigation, authorization composition, consistent English copy, and stable asynchronous UI state.
- `application-visual-consistency`: Shared application-wide English copy and responsive visual composition for cards, panels, controls, and actions.

### Modified Capabilities

- `resource-set-authorization`: Allow authorized custom management-Role updates and expose a descriptive permission catalog for safe role composition and scoped assignment.
- `tenant-management`: Allow authorized removal of a Tenant Group while preserving the separate, revocable Tenant mapping lifecycle of global management Users.
- `realm-management`: Expose managed-Realm configuration and lifecycle updates through the console without making immutable ownership transferable or adding physical Realm deletion.
- `realm-group-directory`: Allow authorized removal of an empty Realm Group without weakening Realm ownership or cross-Realm isolation.
- `realm-application-authorization`: Allow authorized updates to custom Realm application Roles while retaining immutable scoped application permissions and safe role-mapping behavior.

## Impact

- Affects the Dioxus application shell, shared components and styles, management and Realm feature modules, browser/SSR resource state, form ergonomics, and UI copy.
- Adds typed BFF and API update/delete operations where existing behavior lacks them; management and Realm authorization remains enforced only in the API.  No new third-party dependency, configuration key, or deployment step is planned.
- No database migration is expected: current role revisions and mapping constraints support optimistic updates and safe deletion checks.  The API contract additions require focused API, BFF, SSR, and WebAssembly validation; existing callers remain compatible.
- Theme customization is CSS-token based and does not add runtime configuration, a new dependency, or a deployment change.
- Rollout must preserve management-versus-Realm identity separation, reject stale revisions and referenced destructive operations, and avoid disclosing resources outside the active Tenant or Realm.
