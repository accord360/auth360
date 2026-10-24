# Identity console UI

Reusable presentation primitives for identity management: responsive shell, accessible
Radix dialogs, panels, status badges, shadcn Field/controls and semantic themes.
This package has no API transport, session handling or database dependencies.

Consumers import components from `@auth360/identity-console-ui`, provide their own
navigation and `brandHref`, and include `theme.css` and `styles.css` through their
Tailwind build. Scan this package's source for utility classes. Themes use
`data-theme` (light/dark) and `data-palette` (emerald/indigo/amber/slate) on `html`.
No browser-global theme or authentication state is owned here.

The current consumer is [Customer Identity UI](../../apps/customer-identity-ui/README.md).
Boundary, alternate-host SSR and behavior checks run with `vp test run --project customer-ui`.
Production browser tests exercise focus restoration, mobile navigation and themes.

Reusable SecretInput renders an uncontrolled, initially masked field and an accessible eye button. Native hosts can include secretVisibilityScript under an exact CSP hash. That fixed script only changes input visibility and button state; it never reads field values or handles credential submission. Without JavaScript the eye button is hidden and the input still submits natively. CopyValue is for explicitly supplied public metadata or intentionally displayed values; it must not be used to retrieve stored credentials.

`ConsoleShell` accepts an `audience` label (default: Management console) so the same
responsive shell can identify a customer self-service workspace without implying admin access.

`ProviderSignInButton` renders native submit controls with official Google artwork for
`kind=google`, and configured labels for other provider kinds. Hosts supply the two
local `/providers/google-signin-{light,dark}.png` assets (see customer UI public assets).
