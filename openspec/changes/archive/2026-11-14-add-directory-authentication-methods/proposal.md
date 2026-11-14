## Why

Administrators look under Identity providers for passkeys and cannot discover how to control customer authentication. Passkey policy currently lives behind Directory settings actions, while passwords have no independent directory enablement policy.

## What Changes

- Add **Authentication methods** to the selected directory's Authentication navigation and a dedicated page for Passwords and Passkeys.
- Reuse the existing passkey policy preview/apply operations and scoped permissions. Keep **Allow passkeys** and **Require passkeys** separate.
- Extend that existing directory method policy with an independent password allowance, enabled by default for compatibility. Preview and apply every method-policy change with current revisions, audit and lockout checks.
- Present a directory-bound native review in the admin shell with Current/Proposed columns, highlighted changes, separate impact/blockers and Apply changes / Back to edit actions. Do not ask for Client id on a directory proposal; preserve Disabled selections through review and apply.
- Reflect effective methods on hosted signup/login and enforce them at the API; hiding a form alone is insufficient.
- Explain that external sign-in providers are configured on the existing Identity providers page, with a contextual link. Show no future method placeholders.
- Preserve customer credentials, current passkeys, administrator authentication and directory isolation. No platform-auth adoption, shared accounts, customer provisioning integration, general MFA or RP/origin change.

## Capabilities

### New Capabilities

- `customer-authentication-methods`: Directory method policy, discoverable administration, hosted projection and safe changes.

### Modified Capabilities

None. The new capability supplements existing administration, hosted authentication and the in-flight shared-core passkey requirements without replacing them.

## Impact

- UI: customer-identity-console presentation/workflows and customer-identity-ui navigation, BFF and hosted documents.
- API/persistence: extend current passkey policy owner and directory policy data; add a forward-only password-allowance migration, default true. No credential rewrite or new policy subsystem.
- Contracts: additive policy input/output and public authentication-options fields; regenerate OpenAPI/TypeScript/UI catalog. No new dependency or environment variable.
- Deployment: compatible API/UI pair on the current main mounted deployment, preserving keys, data, credentials and original localhost:3000 URLs. No extra stack, reset, commit or push. Schema advancement requires compatible forward-fix images after deployment.


## Approved usability corrections

Blocked preview must prominently identify the actual same-directory applications
requiring passkeys, offer authorized links directly to application authentication
settings, and show a disabled Apply action with a clear reason. Application pages
must expose their saved requirement and an editable, scoped safety preview under
existing permissions. No requirement or directory policy changes automatically.
Saved status and draft selections must be explicitly distinguished: show Unsaved
changes when appropriate, and keep preview/navigation non-mutating.
