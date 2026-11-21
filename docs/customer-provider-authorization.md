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

Account reconnect recognizes Salesforce's documented `profile`/`id` identity-scope
synonym only for the fixed Salesforce My Domain endpoint preset. Other providers
and custom endpoints still require literal scope equality. Missing or extra
permissions reject the reconnect. Custody retains the actual returned scopes;
this comparison never rewrites a token's authority or relaxes agent delivery checks.
See [Salesforce OAuth scopes](https://developer.salesforce.com/docs/atlas.en-us.mobile_sdk.meta/pages/oauth_scope_parameter_values.htm).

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
an allowed subset of those exact scopes and `authorization_duration_seconds`. It creates a confidential application,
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

## Session reuse, registered duration and saved connections

Connect reuses an eligible Customer Identity session authenticated within the API's
five-minute window. Missing or older sessions authenticate before the interaction
binds. Explicit `prompt=login` remains supported. A stale already-bound attempt is
consumed and returns the registered app a fixed `login_required` outcome; Sales
Genie permits one fresh attempt within the original pending task lifetime, with
fresh state/PKCE and the same expected customer. An administrator session is never
a customer session. Provider consent and application approval remain separate.

The developer configures the approval period on the registered provider binding,
not in a public OAuth URL or customer consent field.

In the console, open the agent's **Connected services** and choose **Edit service
approval**. The existing scopes and revision are prefilled; the API validates the
new duration and records the configuration change in administrator Access history.

For example, update a binding through its authorized management endpoint with the
current revision:

```json
{
  "connector_id": "CONFIGURED_CONNECTOR_UUID",
  "scopes": ["openid", "https://www.googleapis.com/auth/gmail.readonly"],
  "authorization_duration_seconds": 600,
  "expected_revision": 1
}
```

The API ceiling is 24 hours. The full requested duration must fit remaining
customer-session authority; otherwise approval fails without a grant and the
application developer must choose a supported shorter period. Ten hours is only
issuable under a session policy that can support it. Guided setup defaults to ten
minutes. Existing bindings migrate to their original one-hour configured default;
review them before rollout when sessions themselves last only one hour.
Changing a binding invalidates stale pending consent and current brokerage using
its previous revision. Existing issued token deadlines are not increased.

The native consent summary and button use the same frozen registered period,
such as **Allow for 10 minutes**. Customers accept or decline; they cannot edit it.
Consent visibly explains that Auth360 saves the ability to renew the provider
connection beyond that approval until disconnect or provider termination. Expiry
stops new credential delivery under the expired application approval, not the saved
connection itself. A later explicit app approval can reuse a renewable connection.
Already delivered provider access follows upstream expiry/revocation and may outlive
local approval; Auth360 does not promise to cancel every dispatched request.

Customers inspect their own **Access history** from Agent access or consent.
Authorized directory audit readers can query the separate administrator history.
Server-side application/service/outcome filters and chronological pagination retain
ownership checks. Audit records include the actor, configured duration, actual
approval deadline, permissions and generation references where applicable, never
credentials, callback proofs or mailbox contents. Deadlines are not fabricated
observations of provider calls or automatic expiry jobs.

Connections shows **Last connected** from the latest recorded successful interactive
connection/reconnection, independently of refresh and metadata updates. The two
recorded activity counters distinguish confirmed provider tokens obtained during
connection/refresh from successful credential deliveries to applications. Repeated
deliveries can reuse one token. Counts cover audit evidence for the same owned
provider account within its connector, including its separate permission records;
they are not a provider's lifetime issuance total or downstream API usage.
Unavailable historical connection times are shown explicitly.

Access history remains inside the customer or administrator dashboard. Filter
changes apply immediately and clear pagination; active chips and a count show the
current selection, with individual removal and Reset filters. The no-JavaScript
fallback submits the same native GET form. Choices use a bounded owner-scoped
unfiltered metadata page; arbitrary selected selectors remain API-validated.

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


Connector scope catalogs can be maintained through authorized, audited,
revision-checked connector updates. Such updates invalidate earlier connector-bound
approvals; application allowances and new customer consent remain necessary. A
saved connection's individual permission identity remains immutable. Account-level
reconnect requests the validated union once and creates or renews a canonical
combined connection, atomically superseding old permission records. Individual
application consent remains exact to the actual token permissions.

The configuration form offers public scope suggestions from fixed Google API
Discovery and Salesforce OIDC URLs, plus manual entry. Fetches contain no
credentials, reject redirects and enforce timeout/body bounds. Unavailable
metadata leaves manual entry usable; generic OAuth URLs are not fetched.
Suggestions never select newly discovered permissions automatically. The API's
separate scope catalog is authoritative for authorization requests, including
Salesforce/custom OAuth; immutable routing JSON retains its original snapshot.
An update omitting scopes preserves the saved catalog. Endpoint/client identity
changes remain prohibited, and configured scopes do not replace agent allowances
or customer consent.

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

A customer account Reconnect action now requests the owned account's combined
permission set in one provider authorization transaction. If active profiles exist,
older disconnected profiles do not contribute permissions to the request. An entirely
disconnected account needs a new explicit provider approval. The API freezes account,
registration and permission-record generations, validates the complete returned
scope set and subject, and commits one canonical credential while revoking affected
agent approvals and superseding old records atomically. No narrow credential is
relabeled as broad or broad credential presented as narrow. Denial, wrong account,
partial scopes, stale membership or replay do not partially replace custody.
Supported email identity claims can be included in that configured scope set;
missing historical email no longer launches an additional email-only consent.
Older explicitly requested identity-only API confirmation remains compatible.

Connected apps groups configurations under fixed Salesforce, Gmail and Google
Calendar identities with locally bundled artwork. Multiple credential configurations
remain independent. Application and agent details show their existing relationship,
service allowances and approval duration; provider configuration details show the
agents/applications using that exact configuration. These are permission-checked
read-only projections, not customer grants. A saved Salesforce account without an
agent binding is correctly shown as not associated. Configuration names are editable independently of provider identity. Each configuration
shows its existing immutable ID as a copyable key; renaming does not change credentials,
account connections or application bindings.

Provider administration uses searchable lists. Configuration pages use directory-
and kind-scoped API search by public configuration label/key, bounded page sizes
and UUID keyset continuation. Provider counts describe the complete non-retired
catalog. Search never covers stored secrets or another directory. Existing native
setup consumers retain bounded no-query behavior rather than silently accepting
an incomplete catalog.

### Persisted Connected apps

Connected app entities are stored in `customer_connected_apps`, separately from
OAuth credential configurations in `customer_connector_registrations`. A directory
can own one built-in app record with multiple configurations. Configurations retain
their old IDs and callbacks, and carry a same-directory, same-kind parent foreign
key. Parent records are returned in authorized catalog metadata; artwork/protocol
selection remains code-backed. Search can select a parent by its immutable key.

Migration 37 backfills historical/retired configurations without changing their
custody, permissions, revision or timestamps. Customer accounts and agent approvals
remain attached to their existing configuration keys. No system-account capability
is introduced; customer-delegated authorization remains required.
