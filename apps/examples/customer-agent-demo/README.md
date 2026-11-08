# Customer agent demo

> **Incompatible with the provider authorization broker.** This legacy Node example calls the
> retired action executor and cannot obtain authority from migrated action grants. Stop it before
> upgrading Auth360 to the broker contract. Do not adapt it by exporting credentials to browser or
> model code. The separately planned Python Sales Genie example will implement provider tools in
> its trusted backend. See the [broker migration guide](../../../docs/customer-provider-authorization.md).


An independent relying-party application demonstrating one bounded primary
Calendar availability action. It has its own customer session, native forms,
server-held OAuth credentials and deterministic execution. No model is used.

## Setup

1. Enable agent delegation in directory settings. In **Connected apps**, configure
   Google Calendar with your Google client ID and secret. Register the exact
   callback shown by the console and add your test account in Google Cloud.
   Google credentials belong in the admin UI, not this demo's environment.
2. Register a confidential application with authorization code, S256 PKCE and
   client-secret-basic. Disable machine credentials. Allow `openid`, `profile`,
   `email` and register exactly `http://localhost:3022/callback`. This example
   uses bearer tokens; leave DPoP off for this client.
3. Create a resource with audience exactly
   `http://localhost:3002/directories/DIRECTORY_UUID/agent-actions` and a scope
   such as `calendar:availability`. Allow it on the application, assign your
   customer to the application, and grant the scope through a role.
4. Register an agent selecting that application, connector and scope.
5. Copy `.env.example` to an ignored local configuration and set the IDs/issuer.
   Store the application's one-time secret in a local file with mode `0600`.
   `DEMO_CLIENT_SECRET_FILE` points to it. This is not the Google secret. Keep
   the API's independent vault key in its existing deployment configuration.

## Run

Export your local demo variables, then from the repository root:

```sh
node apps/examples/customer-agent-demo/server.mjs
```

For Docker, supply both customer and demo environment files:

```sh
docker compose --env-file apps/customer-identity-api/.env --env-file /absolute/path/demo.env \
  -f infra/customer/compose.yml -f infra/customer/demo.compose.yml \
  --profile customer --profile customer-ui --profile customer-demo up -d --build
```

Open http://localhost:3022. Sign in to the agent with your customer account, choose
a future window (at most 24 hours, within seven days), and Connect Calendar.
Connect your Google account, approve the separate local agent consent, and return
to the same conversation. Only busy intervals are displayed.

Consent defaults to one hour and permits at most 24 hours and 20 calls. The demo
resumes the approved action once, then retains local delegated tokens only in its
server-side customer session. Later explicit availability requests reuse that
authority; every request still passes the API's current permission and budget
checks. Optional local refresh rotates server-side. Expired, rejected or uncertain
refresh authority is discarded and requires consent again. Sign-out revokes it. Review/revoke approvals in customer **Agent access**; **Connections**
separately disconnects Google. A request already sent to Google may finish.

## Verification and limits

```sh
node --test apps/examples/customer-agent-demo/server.test.mjs
```

This is a single-process demo: bounded, in-memory sessions and pending actions
expire; restart invalidates them. Callback state is consumed once and bound to
session, issuer, subject, conversation, action and PKCE. Account mismatch never
resumes an action. Errors omit upstream output. Unknown outcomes are never retried
automatically. Results appear on the immediate return page and are not logged.

Use a dedicated Google test account for a live rehearsal. Verify connect, local
denial, explicit consent, availability and revocation separately. Fake-provider
refresh tests do not prove real Google renewal. For live renewal, retain the
demo session, execute again after the provider cache expires, and inspect safe
refresh audit evidence. Local OAuth refresh and Google credential renewal are
separate operations. Never put tokens in browser
storage or model prompts.

Before downgrading, disable agent delegation and stop the demo. Retain vault keys
while bounded upstream revocation work drains (maximum 24 hours). Never roll back
applied migrations or reuse ciphertext in another product/deployment.
