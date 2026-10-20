# Auth360 Hello Resource Server

A minimal Rust/Axum OAuth resource server that verifies Auth360 ES256 access
tokens against the Realm JWKS, then returns `Hello, {name}` from
`GET /hello/:name`.

It checks the JWT signature, `alg`, signing-key id, issuer, audience, and expiry
before using any claim. Set `AUTH360_REQUIRED_SCOPE` to additionally require one
scope (for example, `hello:read`). It has no dependency on an Auth360 crate or
database.

## Configure and run

### Finsnap machine-to-machine example

In the **Finsnap** Realm, register a Resource Server named **Basic Example API**
with audience `https://hello-api.local` and scope `hello:read`. Register a
**Machine-to-Machine** Client named **Basic Example**, allow that scope on the
Client, and create a credential. This flow authenticates the application itself;
it does not sign in a Realm User or return an ID token.

Copy `.env.example` to `.env` in this directory, restrict the file to your user
(`chmod 600 apps/examples/basic-example/.env` from the repository root), and
fill in `AUTH360_CLIENT_ID` and `AUTH360_CLIENT_SECRET`. The file is ignored by
Git. Keep the Finsnap issuer exactly as advertised by your local server.

From the repository root, run the protected API in one terminal:

```sh
python3 scripts/basic-example.py --serve
```

In another terminal, request a real Auth360 access token and call the API:

```sh
python3 scripts/basic-example.py --name Finsnap
```

Successful output confirms token validation and ends with `Hello, Finsnap`.
The runner keeps tokens in memory, does not print credentials, refuses HTTP
outside loopback, and does not follow redirects carrying credentials or tokens.
Revoke the Client credential in Auth360 when the local integration is no longer
needed. The commands below remain available for manual interactive flows.

Copy [`.env.example`](.env.example) to a local, uncommitted environment file and
export its values. `AUTH360_ISSUER` must exactly match the Realm's access-token
issuer; `AUTH360_JWKS_URL` is optional and otherwise derives as
`$AUTH360_ISSUER/jwks.json`. `AUTH360_AUDIENCE` is the Resource Server
audience — an opaque identifier string, never dereferenced as a URL, but the
console's Create Resource Server form requires an HTTPS-shaped value for
every audience it creates, so use one here too even though nothing resolves
it. `AUTH360_REQUIRED_SCOPE` is optional.

```sh
AUTH360_ISSUER=http://localhost:3001/realms/demo \
AUTH360_JWKS_URL=http://localhost:3001/realms/demo/jwks.json \
AUTH360_AUDIENCE=https://hello-api.local \
AUTH360_REQUIRED_SCOPE=hello:read \
cargo run -p auth360-hello-resource-server
```

The fastest way to get a token is the admin console itself: open a Client on
its **Realm Clients** page (`/tenants/:tenant_id/realms/:realm_id/clients` in
managed mode, `/realm/:realm_id/clients` in standalone) and copy its "Run
this flow" snippet. It is generated from that Client's real ID, callback,
scope, and this Realm's real endpoints — every value is shell-quoted and
percent-encoded, and codes, verifiers, secrets, and tokens are always shell
variable names, never literal values in the rendered page. For an interactive
Client it walks through generating an S256 PKCE verifier/challenge,
constructing the authorization URL, exchanging the code you paste back in,
and exporting `$ACCESS_TOKEN` from the token response; for a
Machine-to-Machine Client it does the equivalent for `client_credentials`.
The same panel includes a matching Bearer call against this example's
`/hello/:name` route, using this example's own environment variable names.

Manually, an authorization-code exchange for a Client allowed to request
`hello:read` and a resource server with audience `hello-api` looks like:

```sh
curl --fail --silent --show-error \
  --data-urlencode grant_type=authorization_code \
  --data-urlencode "client_id=$CLIENT_ID" \
  --data-urlencode "code=$AUTHORIZATION_CODE" \
  --data-urlencode "code_verifier=$PKCE_VERIFIER" \
  --data-urlencode "redirect_uri=$REDIRECT_URI" \
  "$AUTH360_ISSUER/oauth/token" | jq -r .access_token
```

A public Client (Native or SPA) has no secret, so `client_id` in the body is
how the token endpoint identifies it; a confidential Client (Regular Web)
additionally authenticates with `--user "$CLIENT_ID:$CLIENT_SECRET"`.
`$PKCE_VERIFIER` is the same value used to derive the `code_challenge` on the
authorization request that produced `$AUTHORIZATION_CODE` — see the console
snippet above for the exact commands to generate and use it. For a
Machine-to-Machine Client, create a one-time credential on the **Realm
Clients** page and keep it in an environment variable. Do not paste the
returned access token into the console or commit the secret:

```sh
curl --fail --silent --show-error \
  --user "$CLIENT_ID:$CLIENT_SECRET" \
  --data-urlencode grant_type=client_credentials \
  --data-urlencode "scope=$AUTH360_REQUIRED_SCOPE" \
  "$AUTH360_ISSUER/oauth/token" | jq -r .access_token
```

Store the returned `access_token` only in your shell session, then call the
single protected route:

```sh
curl -i http://127.0.0.1:4010/hello/Ada \
  -H "Authorization: Bearer $ACCESS_TOKEN"
```

The example fetches JWKS on each request to keep the code transparent. Production
resource servers should cache by key-set revision and use HTTPS for both issuer
and JWKS URLs.

### Requesting the `openid` scope and calling UserInfo

`openid` needs no separate Client registration — every Client may request it. Add
it alongside `hello:read` in the authorization request's `scope` parameter to get
an `id_token` back from the token endpoint too, then call this Realm's UserInfo
endpoint with the same access token to fetch the authenticated subject's claims:

```sh
curl -i "$AUTH360_ISSUER/oidc/userinfo" \
  -H "Authorization: Bearer $ACCESS_TOKEN"
```

UserInfo returns `sub` unconditionally, and `name`/`email`/`email_verified` only
when the corresponding `profile`/`email` scope was also requested and granted.

## Local Auth360 integration

The API mounts OAuth after the identity-plane cutover migration records passing
parity evidence. Discovery and the authorization/token endpoints additionally
require an active signing key and a compatible active Client for the Realm. Once
those Realm prerequisites are configured, this example can validate an access
token issued by the running Auth360 API.

For a disposable local smoke test, the API package includes a development-only
fixture utility (`cargo run -p auth360-api --bin seed_hello_oauth`, same
environment as the API). It writes a clearly named `hello-e2e` Realm and a
one-time authorization code directly to the local development database,
printing the `client_id`, `authorization_code`, `code_verifier`, and
`redirect_uri` it used; it deliberately does **not** expose a token-minting
HTTP endpoint and must never run against shared or production data. Its
Client is public (no secret), so exchange the printed values exactly as
shown in "Configure and run" above, including `client_id` in the body:

```sh
curl --fail --silent --show-error \
  --data-urlencode grant_type=authorization_code \
  --data-urlencode "client_id=$CLIENT_ID" \
  --data-urlencode "code=$AUTHORIZATION_CODE" \
  --data-urlencode "code_verifier=$CODE_VERIFIER" \
  --data-urlencode "redirect_uri=$REDIRECT_URI" \
  "http://localhost:3001/realms/hello-e2e/oauth/token" | jq -r .access_token
```

Configure this server with `AUTH360_ISSUER=http://localhost:3001/realms/hello-e2e`,
`AUTH360_AUDIENCE=hello-api`, and `AUTH360_REQUIRED_SCOPE=hello:read`. Unlike
the console-created example above, the fixture inserts its resource server's
audience directly into the database, bypassing the HTTPS-URL validation the
console's Create Resource Server form enforces — `hello-api` only works
because nothing here dereferences it, but it would be rejected if you tried
to create it through the console.

The seeded code's approved scopes are `hello:read openid`, so the token response
also includes an `id_token`, and the same access token works against
`http://localhost:3001/realms/hello-e2e/oidc/userinfo`.
