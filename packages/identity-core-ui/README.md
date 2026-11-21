# Identity core UI

Reusable presentation primitives for identity management: responsive shell, accessible
Radix dialogs, panels, status badges, shadcn Field/controls and semantic themes.
This package has no API transport, session handling or database dependencies.

Consumers import components from `@auth360/identity-core-ui`, provide their own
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

## Component ownership and shadcn

This is the shared shadcn presentation library for Customer Identity, Auth360 and
future Workforce Identity apps. Both existing apps use the same canonical primitives.
Product-specific screens and operation schemas remain in customer-identity-console
or the owning app; app routes, cookies, API calls and authorization never belong here.

- `src/components/`: Button, Field, Input, Textarea, Label, Select, Checkbox,
  Dialog, AlertDialog, Sheet, DropdownMenu, Table, Tabs, Breadcrumb, Pagination,
  Sidebar, ScrollArea, Separator, Skeleton, Badge, Tooltip and Toaster.
- Shared compositions: CopyValue, SecretInput, form fields, SelectionForm,
  DetailActionDialog, FormFailure, ConsoleBreadcrumb and native AppearanceControls.
- `src/index.tsx`: console shell, panels, status badges, action dialog and provider
  sign-in control used by customer screens.
- `src/lib/`: class composition and pure theme modes/palettes/preference parsing.
- `src/hooks/`: responsive viewport hook.
- `src/theme.css`: shared semantic tokens, light/dark modes and all four palettes.
  `src/styles.css` provides the console presentation. Hosts own persistence and
  apply validated appearance before paint.

Import primitives directly, for example:

```tsx
import { Button } from "@auth360/identity-core-ui/components/button";
import { Field, FieldLabel } from "@auth360/identity-core-ui/components/field";
import { palettes } from "@auth360/identity-core-ui/lib/theme";
```

The library and both apps have compatible `components.json` files. From an app
workspace, use `vp dlx shadcn@latest add <component>`; shared controls resolve to
this package through the `ui` and `utils` aliases. Review generated changes:
preserve native credential forms, semantic tokens and existing accessibility
customizations. Do not overwrite existing components blindly. See the
[shadcn monorepo guide](https://ui.shadcn.com/docs/monorepo).

Validate both consumers with `vp run typecheck`, `vp test run`, and their production
builds. A successful customer-only build does not validate Auth360's imports.

`SidebarAccount` supplies the shared avatar/name and adjacent native sign-out
link. Hosts resolve the signed-in display name and own all session handling.
`ConsoleShell.headerActions` hosts the shared `AppearanceControls` popover in
both customer and administrator headers. Radix handles keyboard dismissal,
focus return and open state; preference changes remain native POST forms.
Desktop navigation and main content scroll above footers sharing one height.

The shared console shell uses shadcn Resizable (`react-resizable-panels`) for
desktop navigation: drag the divider or focus it and use arrow keys. Width is
bounded to 220–360px with a 240px default. Mobile keeps the navigation drawer.
