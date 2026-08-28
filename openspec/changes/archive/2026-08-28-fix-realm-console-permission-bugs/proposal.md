## Why

Manual testing of the realm OAuth onboarding flow (managed mode, Claude-in-Chrome browser session against a live dev stack) found that the tenant Owner — the most privileged management role on a Tenant — cannot edit an OAuth Client's configuration, remove its callback URIs, or grant/revoke its resource scopes from the console. The root cause is a permission-code mismatch: the Dioxus UI checks the caller's granted permissions against the string `"realm:manage"`, but the backend only ever issues the canonical code `realm:write` (`"realm:manage"` is a legacy alias the backend accepts on read but never emits). Because the check is plain string equality, it is always false, for every caller, regardless of role. The existing unit tests mock the same wrong string, so they pass while asserting behavior the real backend can never produce — the regression was invisible to CI. Two smaller usability defects surfaced during the same session: the Tenant Overview sidebar does not show a just-created Realm until a full page reload, and the console's Tailwind-based spacing is visibly inconsistent across surfaces, a known-partial migration (see the `adopt Tailwind CSS, light/dark theme toggle, and component reuse (partial)` commit).

## What Changes

- Fix the OAuth Client management permission check in `apps/auth360-ui/src/features/realm/overview.rs` to test the canonical code the backend actually issues instead of the legacy alias, restoring client-config editing, callback-URI removal, and scope grant/revoke for callers who hold that permission.
- Correct the same file's unit-test mocks so they assert against the canonical code, closing the gap that let this regression ship with green tests.
- Audit whether the Realm security/signing-key actions gated by `can_manage_security` should key off the same realm-write permission or a narrower one (the existing test data pairs it with `keys:rotate`), and align the check accordingly.
- Fix the Tenant Overview → Realm-creation flow so the sidebar Realm selector reflects a newly created Realm immediately, without requiring a manual page reload.
- Audit and correct inconsistent spacing across the console's Tailwind-based surfaces (cards, panels, form grids, action rows) so vertical rhythm and padding follow one consistent scale, consistent with the app's shared visual theme.

## Capabilities

### Modified Capabilities

- `oauth-client-management`: the console must correctly gate OAuth Client edit, callback-URI removal, and scope grant/revoke actions on the caller's actual granted permission — currently these are hidden from every caller, including a fully authorized Tenant Owner, due to a permission-code mismatch.
- `management-console-usability`: the "Keep navigation resource state stable" requirement must also cover a newly created Realm appearing in the sidebar Realm selector without a manual reload.
- `application-visual-consistency`: the "Align repeated application compositions consistently" and "Apply a shared visual theme consistently" requirements must hold for spacing specifically — cards, panels, form grids, and action rows use one consistent spacing scale across console surfaces.

## Impact

- `apps/auth360-ui/src/features/realm/overview.rs`: permission checks (`can_manage`, `can_manage_security`) and their unit-test mocks.
- `apps/auth360-ui/src/features/identity_console.rs`: no code change expected, but its `can()` helper is the mechanism the fix relies on (plain string match against canonical codes).
- Tenant Overview / Realm-creation client-side state (sidebar Realm list refresh) — likely a signal or resource that isn't invalidated after the create-Realm mutation.
- Shared Tailwind styling used by cards, panels, form grids, and action rows across `apps/auth360-ui/src` feature surfaces — no backend, API, or database changes.
