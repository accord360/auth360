# Auth360 Hello Resource Server

A minimal Rust/Axum OAuth resource server that verifies Auth360 ES256 access
tokens against the Realm JWKS, then returns `Hello, {name}` from
`GET /hello/:name`.

It checks the JWT signature, `alg`, signing-key id, issuer, audience, and expiry
before using any claim. Set `AUTH360_REQUIRED_SCOPE` to additionally require one
scope (for example, `hello:read`). It has no dependency on an Auth360 crate or
database.

## Configure and run

Copy [`.env.example`](.env.example) to a local, uncommitted environment file and
export its values. `AUTH360_ISSUER` must exactly match the Realm's access-token
issuer; `AUTH360_JWKS_URL` is optional and otherwise derives as
`$AUTH360_ISSUER/jwks.json`. `AUTH360_AUDIENCE` is the Resource Server audience,
and `AUTH360_REQUIRED_SCOPE` is optional.

```sh
AUTH360_ISSUER=http://localhost:3001/realms/demo \
AUTH360_JWKS_URL=http://localhost:3001/realms/demo/jwks.json \
AUTH360_AUDIENCE=hello-api \
AUTH360_REQUIRED_SCOPE=hello:read \
cargo run -p auth360-hello-resource-server
```

After completing an Auth360 authorization-code exchange for a Client allowed to
request `hello:read` and a resource server with audience `hello-api`, exchange
the code at the token endpoint advertised in that Realm's OAuth metadata:

```sh
curl --fail --silent --show-error \
  --user "$CLIENT_ID:$CLIENT_SECRET" \
  --data-urlencode grant_type=authorization_code \
  --data-urlencode "code=$AUTHORIZATION_CODE" \
  --data-urlencode "redirect_uri=$REDIRECT_URI" \
  "$AUTH360_TOKEN_ENDPOINT"
```

For a Machine-to-Machine Client, create a one-time credential in the Realm
quick-start and keep it in an environment variable. Do not paste the returned
access token into the console or commit the secret:

```sh
curl --fail --silent --show-error \
  --user "$CLIENT_ID:$CLIENT_SECRET" \
  --data-urlencode grant_type=client_credentials \
  --data-urlencode "scope=$AUTH360_REQUIRED_SCOPE" \
  "$AUTH360_ISSUER/oauth/token"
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
fixture utility. It writes a clearly named `hello-e2e` Realm and a one-time
authorization code directly to the local development database; it deliberately
does **not** expose a token-minting HTTP endpoint and must never run against
shared or production data. Run it with the same development environment as the
API, then exchange the printed code at
`http://localhost:3001/realms/hello-e2e/oauth/token`. Configure this server
with `AUTH360_ISSUER=http://localhost:3001/realms/hello-e2e`,
`AUTH360_AUDIENCE=hello-api`, and `AUTH360_REQUIRED_SCOPE=hello:read`.

The seeded code's approved scopes are `hello:read openid`, so the token response
also includes an `id_token`, and the same access token works against
`http://localhost:3001/realms/hello-e2e/oidc/userinfo`.
