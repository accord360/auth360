## Why

Sales Genie currently forces a new Auth360 customer sign-in for every provider Connect, even when the existing directory session already satisfies the API's recent-authentication requirement. Customers experience unnecessary login prompts and can lose their place between app sign-in, provider consent and the answer to their original question.

## What Changes

- Reuse an eligible, sufficiently recent directory customer session for on-demand service connection; retain explicit forced-login behavior when requested and API-enforced freshness when required.
- Handle missing, expired or insufficiently recent customer authentication through a bounded continuation before provider consent binds to a customer/session. An already bound interaction is never reassigned to a new session.
- Show the approving Auth360 customer and separately selected provider account, with clear account-switch consequences. Google and Salesforce retain their own account selection and permission screens.
- Preserve the originating app request through provider and application approval, return to the registered Sales Genie callback and resume the unchanged original task once, including existing request-bound Gmail sharing disclosure.
- Reuse valid saved connections and application authorizations and broker refresh in Auth360. Require renewed provider approval only when current authority, actual permissions or renewal state calls for it.
- Present agent delegation in a compact two-column desktop consent page, stacked on mobile, distinct from ordinary application sign-in. Keep agent identity, approving customer, provider account email, readable permissions, requested duration, saved-connection retention and approval actions visible; expand raw protocol details only on demand.
- Let the application developer configure the authorization duration on the registered application's provider binding through authorized management APIs. Freeze that duration and registration revision with the interaction; browsers cannot choose or override it. Customers accept or deny that duration. Derive the summary and Allow button from the same verified duration, rejecting tampering and unsupported lifetimes without silently shortening or extending the promise.
- Explicitly explain that Auth360 retains the ability to renew the saved provider connection beyond an agent approval, until disconnect or provider termination; the agent needs current approval for new access, and already delivered access follows provider expiry/revocation.
- **BREAKING**: New consent interactions use registered developer-owned duration; customer-submitted duration changes no longer configure approval lifetime. Existing approved deadlines remain unchanged.
- Record attributable consent/configuration/credential-delivery/revocation outcomes in the correct identity plane and expose safe, filterable history to the owning customer and authorized audit viewers, without secrets or cross-customer disclosure.
- Fit the existing consent design at normal desktop zoom with persistent decision controls on smaller screens; expose the last successful connection/reconnection time on owned connection accounts without treating refresh or token delivery as reconnection.
- Add coverage for recent/stale sessions, identity changes, cancellation, expiry, callback replay, provider failures and both managed and standalone hosted routes.

Non-goals: merging administrator/customer identities, configuring Google sign-in automatically, treating provider connection as application sign-in, silently granting provider or model-sharing access, broadening scopes, retrying uncertain writes, adding Salesforce business tools to Sales Genie, or redesigning the overall console.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `customer-provider-authorization`: conditional customer reauthentication, preserved provider/application authorization boundaries and reuse of current connection authority.
- `customer-ui-hosted-authentication`: protected pre-binding authentication continuation, clear agent-specific consent and custody disclosures, developer-requested duration, provider return destinations and same-task completion in the application.

## Impact

- Customer Identity API policy and hosted interaction projection in `packages/customer-identity`; native SSR/BFF handling in `apps/customer-identity-ui`; Sales Genie authorization and graph/callback lifecycle in `apps/examples/sales-genie`.
- Preserve the five-minute API freshness policy. Add registered provider-binding duration configuration and frozen interaction projection with authoritative agent identity, duration and custody metadata. Regenerate the independent Customer API client and update authorized application/agent setup. Add a forward migration for provider-binding duration, defaulting existing registrations to their current one-hour default; preserve all credentials/grants. The server retains a non-browser-controlled 24-hour absolute maximum. No new provider permissions are requested.
- Current grant expiry is capped by the customer session as well as requested duration. A ten-hour request must not be advertised as ten hours if current policy/session supports less; reject it with safe guidance rather than lengthening a customer session or silently changing the requested duration.
- Request the permissions for one owned provider account together in one provider consent journey, including supported email identity claims without a separate email-only prompt. Replace the current sequential reconnect queue; retain separate explicit agent approval.
- Preserve server-only refresh custody, truthful exact grants, generation fences, registered redirects and customer/administrator plane isolation. No credential reset or live reconnection is part of planning.
- Coordinate with the completed but unarchived `add-sales-genie-agent` change. Its unconditional fresh-login scenario and setup text describe the behavior being superseded; reconcile that wording when applying/syncing this change, without discarding its existing security and resume requirements.
- Roll out compatible API/hosted UI support before the Sales Genie client stops forcing login; old clients explicitly asking for fresh login remain supported. In-flight interactions retain their original bindings or stop safely.

The companion `clarify-connected-app-configurations` change owns provider-first setup and administrator relationship navigation.
