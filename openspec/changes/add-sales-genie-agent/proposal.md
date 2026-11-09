## Why

The current customer-agent-demo is a deterministic Node application tied to Auth360's action executor. A Python LangGraph/LangChain example using Gemini should demonstrate Auth360 as the login and provider-authorization broker while the agent application implements Google Calendar and Gmail tools itself.

## What Changes

- Clarify the current directory customer on Auth360 hosted consent, provide safe account switching and explicit owned provider reconnect controls, preserving administrator/customer isolation and bound-interaction identity.

- Replace/rename the example as `apps/examples/sales-genie`, with a Python backend and customer-facing browser chat named Sales Genie.
- Use LangGraph orchestration, LangChain tools and Google Gemini for conversation, tool selection, email drafting and summarization.
- Consume Auth360-hosted customer login, action-driven Connect Gmail/Calendar, provider consent and backend access-token brokerage. Do not define Auth360 connector actions or local action scopes.
- Implement Calendar availability, read-only primary/subscribed-holiday event lookup and Gmail search/read/summarize, draft and send tools in the example backend using Google APIs and Google's scopes.
- Pause missing-authorization requests at trusted Connect buttons, then resume the same current request after verified callback. Require explicit review/confirmation for Gmail mutations; uncertain sends are never automatically replayed.
- Update example setup, locked Python dependencies, local configuration, container profile and reproducible tests. Remove the superseded Node runtime only after behavior and references migrate.
- **BREAKING**: the old Node demo entrypoint/container command is replaced; the user-facing default port and callback remain stable where practical.
- Non-goals: adding provider business actions to Auth360, Salesforce/CRM tools, Calendar event writes, attachments, model-selected arbitrary HTTP tools, production distributed agent hosting, automatic emails or a new identity/grant database in the example.

- Add the responsive public landing page with Auth360 Login/Sign up and a Sales Genie-only chat interface with automatic query-driven Connect and inline email-sharing approval.
- Provide a root uv workspace, shared environment and lockfile, with root Ruff/ty development tools and editor-resolvable Sales Genie dependencies.
- Recover failed graph requests without hiding the composer or replaying provider writes; support bounded sequential Gmail read proposals for summaries.

- Restore the existing Salesforce OAuth preset: resolve omitted token expiry through its fixed My Domain introspection endpoint for connect and refresh; retain truthful expiry, actual scopes and customer-owned encrypted custody. This does not add Salesforce tools to Sales Genie.

- Present one provider account once per service even when it has multiple permission grants, with distinct per-grant controls and truthful account counts.

- Show provider-returned account emails and one Reconnect action per account, with bounded exact-grant continuation and isolated identity-only email confirmation for older Google records.

## Capabilities

### New Capabilities

- `sales-genie-agent`: independent Python/Gemini browser agent with Auth360-brokered Google permissions and application-owned tools.

### Modified Capabilities

- `customer-ui-hosted-authentication`: show the approving directory customer and safe account switching on ordinary and provider consent. Broker authority remains in the prerequisite change.

## Impact

Depends on `broker-provider-authorization` being implemented and its broker contracts accepted before end-to-end implementation/acceptance. Affects the example directory, optional customer demo Compose overlay, example/app indexes, tests and setup documentation. Adds Python LangGraph/LangChain/Gemini, web, OAuth/JWT and Google API dependencies with a lockfile. No product persistence migration, grant authority, connector action code or provider token refresh custody is introduced in Sales Genie. Gemini model access is a separate server credential from Google OAuth client credentials stored in Auth360. Live rehearsal requires operator-provided Gemini access and a dedicated Google test account, separately recorded from deterministic tests.
