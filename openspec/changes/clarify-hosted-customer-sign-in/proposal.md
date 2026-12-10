# Proposal

## Why

The reported public Auth360 platform sign-in links its “Customer Identity” label to the identity-service root, where “Administrator sign in” sends customers into an unrelated role. Customers need a brief, recognizable sign-in page and clear signup/recovery paths without directory, developer or administrator terminology.

## What Changes

- Give hosted customer pages a concise product-specific heading, plain-language instructions and one visually primary next action, retaining Auth360's visual language.
- Remove customer navigation into the identity-service administrator landing/sign-in path, including brand links and fallback/error pages. Default customer branding to non-interactive presentation.
- Use Email address for email inputs; keep labels, help, input type and validation truthful for any actually supported non-email identifier configuration.
- Keep signup, password/passkey recovery and other permitted sign-in methods accessible under existing directory policy, with consistent titles and customer context across related native pages.
- Preserve a distinct administrator entry and server-enforced role separation. Work on the current hostname without depending on a future domain migration.

Non-goals: changing authentication mechanisms or identifier-first sequencing, adding passkeys, changing signup/admission/recovery policy, copying Google's visual identity, redesigning account/administrator consoles, provisioning, entitlements, billing, infrastructure ownership or domain migration. Planning only.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `customer-ui-hosted-authentication`: customer presentation, navigation destinations, titles/fallbacks, accessibility and explicit administrator entry separation.
- `customer-management-experience`: refine Guided hosted signup to preserve its current email behavior while making wording truthful for any supported alternate identifier inputs.

## Impact

Primary implementation boundary is `apps/customer-identity-ui`: native document composition, hosted handlers, existing passkey page presentation, landing entry and browser regressions. Reuse `packages/identity-core-ui` Field/buttons/themes; keep API authorization and all credentials in their current boundaries. The platform consumes this hosted service through its existing OIDC entry; no platform callback, issuer or workspace change is proposed. No new database, public API, environment variable, deployment or dependency change is planned. Customer destinations are optional server-owned presentation context, defaulting to a non-interactive mark; no arbitrary query return URL is introduced. Any missing identifier metadata must be resolved against actual accepted API inputs before implementation, not guessed or used to add a new identifier mode.

Placement: `refine-platform-first-server-experience` explicitly excludes authentication redesign and owns the post-sign-in workspace/server journey. This separate change owns the shared hosted customer pages, including the dedicated platform authentication deployment; it neither rewrites that proposal nor duplicates its onboarding or the allowances in `define-platform-server-entitlements`. Existing signup/provider/passkey and secret-boundary specs remain authoritative; only presentation is refined. The separate Accord360 Infra ownership plan and future umbrella/sign-in hostname are independent. Review shared-renderer regressions for self-hosted and mounted deployments before rollout; no deployment is authorized here.
