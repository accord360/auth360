# Customer identity console

Reusable administration presentation for customer identity deployments. Explicit
workflow definitions assign each supported operation to a collection, detail,
row or native action. The console supplies tables, scoped page search, directory
overview, application configuration and lifecycle confirmation.

`ManagementConsole` receives a safe `Page`, operation descriptors, `submit` and
`refresh` callbacks, and optional host route namespaces (`admin`, `customer`,
`native`). Page links and directory context are supplied by the host. Sensitive
forms are normal links into host-owned native handlers; secrets must never be
included in a Page or mutation result. The host authenticates and validates CSRF,
while the API authorizes every operation. Reusing presentation grants no access.

The package imports only pure models, React/Form/Zod, icons and
`@auth360/identity-core-ui`. It cannot import app server modules, runtime
configuration, generated API transports or database clients. The independent app
is the current host; managed Auth360 provisioning and SSO are separate future work.

Run `vp test run --project customer-ui` for workflow inventory, alternate-host SSR
and import-boundary checks. See the [app guide](../../apps/customer-identity-ui/README.md)
for full production browser verification and Docker deployment.

Form controls consume API-generated scalar and array-item enums. Fixed choices
use labeled selects/multi-selects; IDs and custom names remain text inputs.
The `./form` export is shared by administrator and customer screens so labels,
validation and save behavior remain consistent. Transport and credentials remain
owned by the host. The app separately validates submitted values on the server.

The directory overview includes a manual authentication testing guide. It adapts
customer onboarding to the current signup policy, links to permitted management
screens and supplies a customer login URL for a separate browser session.
The guide distinguishes customer authentication, organization membership and
application authorization; its expected outcomes are instructions, not measured
test results. Deployment navigation is separated from directory navigation.

Provider setup includes upstream prerequisites, a host-supplied public callback,
secret-presence metadata and explicit enable/test steps. The host returns only
the created provider ID after registration, then owns native secret submission.
Setup screens should explain prerequisites, where inputs come from, the next
action and how to verify the result; presence of configuration must never be
presented as a successful connection test.

Optional host-supplied appearance state drives the native light/dark toggle and
accent selector. Theme persistence, CSRF validation and safe return navigation
remain host responsibilities.

`CustomerWorkspace` provides directory-scoped self-service profile, organizations,
linked identities and security/session views. The host supplies safe data, operations,
submission and refresh callbacks. `presentation.tsx` contains shared record tables and
action dialogs used by both customer and administrator screens. Customer workflow maps
explicitly own mutations; the API remains authoritative for organization roles and policy.

Connected apps configuration uses host-owned native forms for the write-only Google
client secret. Existing names and enabled state are prefilled from safe metadata;
stored secrets are never returned. The connector detail explains the exact callback
and Google Cloud prerequisites. Customer Connections views are owner-scoped and
separate from sign-in links and agent consent.

Regenerate operation metadata with `uv run scripts/customer-ui-catalog.py` after
customer API contract generation. The operation inventory is maintained in
`coverage.generated.md`; generation never modifies archived OpenSpec artifacts.

Customer Agent access presents owner-filtered approvals, limits and safe execution outcomes. The host supplies current API data; revocation and execution authorization remain in the backend. Native agent consent composes shared Field controls without hydrating session or provider credentials.

Creation actions use addressable full console pages (`?action=…`) with Back and Cancel links. Native sensitive forms remain server pages; destructive confirmations remain dialogs.


Authentication methods is a dedicated directory page with a direct sidebar entry.
It presents supported local methods, separate allowance/requirement controls and
links permitted external-provider configuration. The host supplies current policy,
operator readiness and actions; read-only users receive no editing form. A
TanStack Form/Zod form submits non-secret choices to the host’s native safety
preview; the API remains responsible for current revisions and lockout prevention.
Directory settings no longer duplicates the passkey controls.

Directory overview lifecycle actions distinguish Disabled (Enable available to writers)
from terminal Retired (no enable/disable/retire controls). The server dispatcher and
API still resolve current authority and revision; this restores existing behavior.

Audit log tables use the API occurred_at_seconds instant, formatted in the viewer browser time zone, and show actor, target and localized attribution plane. Missing actors retain the standard unavailable marker; filtering and cursor pagination are unchanged.
