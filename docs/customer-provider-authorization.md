# Provider authorization broker

This implemented source contract is specified by
[Customer provider authorization](../openspec/specs/customer-provider-authorization/spec.md).
It does not mean a running installation has been upgraded. Use the generated Customer Identity
OpenAPI for endpoint details and the upgrade procedure below for deployment compatibility.

Auth360 handles customer identity, provider consent, exact upstream permissions,
encrypted refresh custody and revocation. The consuming application implements
Gmail, Calendar or other business tools. A connector does not create a local
resource server or action scope. Existing first-party API authorization remains
separate.

## Connector and application configuration

Provider scopes are case-sensitive strings defined by the provider. Maintained
presets offer documented defaults; custom OAuth services configure their own
scope catalog and authorization/token/account-identity endpoints. No universal
scope discovery mechanism is assumed. Scope metadata advertised by a provider
can inform configuration but never grants an application permission by itself.

For example, a Gmail connector configuration can request:

```json
{
  "name": "Gmail",
  "kind": "google_gmail",
  "client_id": "PROVIDER_CLIENT_ID",
  "client_secret": "WRITE_ONLY_PROVIDER_CLIENT_SECRET",
  "scopes": ["openid", "https://www.googleapis.com/auth/gmail.readonly"],
  "enabled": true
}
```

The secret belongs in the native administrator form and is never returned by a
read. The resulting safe connector view exposes `scopes`, callback, revision and
secret-existence metadata; it contains no executable action, action scope ID or
generated resource ID. Google scopes follow
[Google's catalog](https://developers.google.com/workspace/gmail/api/auth/scopes).

Guided agent registration accepts `providers`, each with a `connector_id` and
an allowed subset of those exact scopes. It creates a confidential application,
not a customer grant. For an existing eligible application, register the actor
using its `client_id` and the same provider allowance structure. Application
assignment and an explicit customer's consent are still required.

## Login and hosted provider consent

Ordinary Auth360 login requests use local protocol scopes such as
`openid profile email`. Provider permissions are supplied separately through
`provider_scope` and a registered `connector_id`. The authorization request uses
the directory issuer's `/provider-authorizations` resource audience, the exact
registered callback and S256 PKCE. An example request therefore distinguishes:

```text
scope=openid profile email
provider_scope=openid https://www.googleapis.com/auth/gmail.readonly
connector_id=CONFIGURED_CONNECTOR_UUID
resource=DIRECTORY_ISSUER/provider-authorizations
```

These are query parameter values and must be correctly URL-encoded by the
application's OAuth library. Auth360-hosted native forms perform customer login,
provider connection and application consent. The exact callback receives a
one-use code; the confidential backend exchanges it with its client credential
and original PKCE verifier. Only a consented broker exchange returns
`provider_authorization_id` in addition to standard local OAuth tokens. A Google
identity-provider login alone never grants Gmail access.

## Confidential backend credential delivery

The backend calls:

```http
POST /v1/identity-directories/DIRECTORY_UUID/provider-authorizations/AUTHORIZATION_UUID/access-token
Authorization: Basic BASE64_FORM_ENCODED_CLIENT_ID_AND_SECRET
Content-Type: application/json

{"subject_token":"AUTH360_CUSTOMER_SUBJECT_BROKER_ACCESS_TOKEN"}
```

For a proof-bound local token, supply the corresponding DPoP proof bound to the
exact broker endpoint, HTTP method and subject token. Client credentials alone,
an ID token, an administrator session, a guessed grant ID or a user token issued
to another client is insufficient. Successful delivery is a no-store response
intended only for the authenticated backend:

```json
{
  "access_token": "PROVIDER_ACCESS_TOKEN",
  "token_type": "Bearer",
  "scope": "openid https://www.googleapis.com/auth/gmail.readonly",
  "expires_in": 3300,
  "authorization_expires_in": 1800
}
```

The first lifetime describes the upstream credential; the second describes
remaining local permission to request credentials. They must not be confused.
Do not send either local or provider credentials to browser storage, model
messages, graph checkpoints, request logs or traces. Provider refresh tokens and
the provider client secret remain in Auth360's independent vault.

Actual provider grants are checked against both application allowance and
customer approval. Editing the returned scope text cannot narrow an opaque
provider token. Broader or missing permissions require an appropriate provider
authorization and explicit consent; no local scope alias substitutes for them.

## Safe errors and revocation

Errors return fixed codes, never provider responses or token material:

| Status | Meaning |
| --- | --- |
| 400 | Malformed request or unsupported configuration |
| 401 | Client authentication or local subject token is invalid |
| 403 | Current customer/provider authorization is denied |
| 404 | The requested authorization does not belong to this context |
| 409 | Reconnect, changed authorization or provider-scope consent is required |
| 429 | Refresh is busy, rate limited, or should be retried later |
| 503 | Required signing, custody, persistence or provider dependency is unavailable |

Local revocation prevents later credential delivery after its committed admission
boundary. It cannot retract bearer tokens already delivered or universally cancel
provider calls already sent. Provider revocation, remaining lifetime and any
cross-application effects of a shared upstream grant must be reported honestly.

Existing action grants are retained as history and do not authorize this new
delivery surface. Migration requires explicit new provider-scope consent. The
old Node example is superseded by the Python
[Sales Genie example](../apps/examples/sales-genie/README.md).

## Upgrade from action execution

1. Stop runtimes that depend on the old action executor. Back up the customer database,
   independent vault custody keys and signing/session configuration. Prove the backup can be
   restored in an isolated stack before changing a deployment.
2. Deploy compatible Customer Identity API and UI artifacts together. The forward migration
   adds scope allowances and immutable app/customer grants; it revokes legacy action authority
   and retires only proven exclusively generated resources. Users, connection ciphertext,
   unrelated first-party resources and audit history remain. Do not roll back the schema.
3. Configure each connector's exact provider catalog and confidential application allowances.
   Register exact callbacks with PKCE and preserve client assignments. Existing broad provider
   credentials may need a new scoped connection. Never relabel a broad token as narrower.
4. Obtain fresh, explicit customer consent to backend credential delivery. An old action grant,
   sign-in or connection is insufficient. Keep provider refresh credentials in Auth360 and
   expose access credentials only to the authenticated backend, outside browser/model context.
5. Check ordinary first-party login, owned Connections, hosted consent, backend retrieval,
   disconnect and revocation with appropriate test accounts. Review provider token lifetimes.
   Apply live image-pin changes through the deployment's separate release procedure.

Restore a previous backup only into an isolated recovery environment first. Retain custody keys
with backup material; losing them makes retained ciphertext unrecoverable. Rollback to an old
executor binary against the migrated schema is unsupported. No live upgrade is performed by
this source change.

Backend-deliverable access custody uses a separate application/authorization-bound envelope.
Auth360 authenticates existing connection ciphertext under its original namespace before
resealing; it never reinterprets legacy ciphertext as consent. Revocation clears this delivery
ciphertext and bounded cleanup purges expired copies. Refresh credentials remain connection-owned.


Google connector scope catalogs can be maintained through authorized, audited,
revision-checked connector updates. Such updates invalidate earlier connector-bound
approvals; application allowances and new customer consent remain necessary. A
saved connection's permission set is renewed only with exact matching scopes.
Additional permissions use a separate connection flow, which may select the same
provider account. Hosted consent distinguishes that flow from account renewal.

## Salesforce token expiry

Salesforce's [web-server token response](https://help.salesforce.com/s/articleView?id=sf.remoteaccess_oauth_web_server_flow.htm&language=en_US&type=5)
omits `expires_in`. The Salesforce preset uses its fixed My Domain
[`/services/oauth2/introspect` endpoint](https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_oidc_token_introspection_endpoint.htm&language=en_US&type=5)
with the registered client to obtain verified expiry and scopes, for both initial
connection and refresh. An inactive token, missing or invalid expiry, client
mismatch, changed scopes or unavailable introspection blocks persistence/use.
No assumed session timeout or response-supplied instance URL is used.

A callback failure emits only a fixed exchange stage and sanitized dependency
category in API logs; provider response bodies and credential values remain
excluded. Customer-facing failures refer to the service, independently of provider.

## Account display and reconnect

Connection metadata includes a nullable provider-returned email for human-readable
account identification. Opaque provider subjects remain the identity key. Schema version 35 adds the optional display column without rewriting existing
custody or authorization records. Deploy its compatible API before the UI; older
API binaries do not accept version 35, so an image-pin backup is not a schema
rollback. Rehearse migration and restart on a restored copy before live rollout. Older accounts show a fallback until the provider confirms
the email; the Auth360 customer email is never inferred as the provider email.

A customer account Reconnect action renews active permission grants sequentially
using their original scope sets, rather than merging opaque tokens. Google can
first run a separate `openid email` identity-only confirmation for the matching
existing subject and generation. Its credentials are discarded; only the display
email is retained. It neither broadens business tokens nor authorizes an app.
Cancellation, session/account changes, stale generations or expiry stop the flow.
Explicitly disconnected grants are excluded. Individual application consent is
still required after ordinary grant reconnect invalidates old approvals.
