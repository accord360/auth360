> Historical Realm references below describe retired applications. For maintained setup, use the root README and current app guides; paths to retired apps are records, not runnable instructions.

# Auth360 Hello Resource Server

Independent Rust/Axum OAuth resource server (`auth360-hello-resource-server`).
It verifies Auth360 ES256 access tokens using the Realm's JWKS and serves
`GET /hello/{name}` on `127.0.0.1:4010`. It has no dependency on the API crate
or database.

The server checks signature, algorithm, signing-key ID, issuer, audience and
expiry before trusting claims. `AUTH360_REQUIRED_SCOPE` optionally requires a
scope; the Python machine-token runner requires it to be configured.

## Configure Finsnap

Commands below run from the repository root. Start the
[API](../../auth360-api-old/README.md) and [web console](../../auth360-web-old/README.md),
then configure the **Finsnap** Realm:

1. Ensure the Realm is active and has a usable signing key.
2. Create a Resource Server named **Basic Example API**, with audience
   `https://hello-api.local`, Resource Server slug `hello`, and a local scope named `read` (OAuth name `hello:read`).
3. Create a **Machine-to-Machine** Client named **Basic Example**, allow that
   scope, and create a credential. The credential is shown only once.
4. Copy the example environment file and enter the Client ID, credential and
   exact Realm issuer advertised by Auth360:

```sh
cp apps/examples/basic-example/.env.example apps/examples/basic-example/.env
chmod 600 apps/examples/basic-example/.env
```

The local file is ignored by Git. Do not commit it or print its credential.
The audience is an opaque token identifier, not a URL the example fetches;
use the HTTPS-shaped value above because the console validates that format.

## Run the machine-to-machine flow

Start the resource server in one terminal:

```sh
python3 scripts/basic-example.py --serve
```

In another terminal, mint an access token and call the protected endpoint:

```sh
python3 scripts/basic-example.py --name Finsnap
```

The runner reads the example's `.env` as data, with process environment values
taking precedence. It authenticates the Client at the Realm token endpoint and
calls `/hello/Finsnap`. Successful output confirms validation and ends with
`Hello, Finsnap`. Tokens remain in memory; credentials and tokens are not printed.
The server process receives no Client credential from the runner.

Machine-to-machine authenticates the application itself. It does not sign in a
Realm User or return an ID token. Revoke the credential in Auth360 when the local
integration is no longer needed.

## Configuration

| Variable | Used for |
| --- | --- |
| `AUTH360_ISSUER` | Exact Realm issuer, matching the token's `iss` |
| `AUTH360_JWKS_URL` | Optional override; otherwise `<issuer>/jwks.json` |
| `AUTH360_AUDIENCE` | Resource-server audience expected in the token |
| `AUTH360_REQUIRED_SCOPE` | Scope required by the server; required by the Python runner |
| `HELLO_SERVER_ADDR` | Server bind address; default `127.0.0.1:4010` |
| `AUTH360_CLIENT_ID`, `AUTH360_CLIENT_SECRET` | Python token runner only |
| `HELLO_BASE_URL` | Runner's resource-server URL; default `http://127.0.0.1:4010` |

Use `--env-file <path>` with the runner to select another local configuration.
The runner accepts HTTPS endpoints or HTTP on loopback and refuses redirects
carrying credentials/tokens. The example fetches JWKS on each request for
clarity; a production resource server should use an appropriate JWKS cache and
HTTPS transport.

## Interactive applications

Open an OAuth Client's detail page from **OAuth Clients** in the console. The
**Run This Flow** panel generates a Python walkthrough from the Client's real
endpoints, selected allowed scope and exact callback URI. Configure the resource
server with the matching public issuer/audience/scope values first.

For an interactive Client, paste the generated command into an interactive
terminal. The callback prompt reads privately from the terminal. A callback
connection error is expected when no application is listening there; copy the
complete returned address into the same waiting walkthrough. The walkthrough
generates an S256 PKCE verifier/challenge, prints an authorization URL for you to
visit, validates the returned callback location and state, exchanges its code,
and calls the protected greeting endpoint. Set `CLIENT_SECRET` in the local
process environment for a confidential Client; public Clients have no secret.
Tokens, credentials, codes and verifiers remain in memory rather than being
exported or printed. Follow readiness guidance shown by the console for Client
configurations the example cannot run.

OIDC additionally requires the Realm's OIDC configuration to be enabled. An
interactive authorization requesting `openid` receives an ID token when issuance
is ready; the Realm's `/oidc/userinfo` endpoint accepts the access token. UserInfo
always returns `sub` and includes optional profile/email fields only when the
corresponding scopes were granted. See [protocol coverage](../../../docs/standards.md).

## Verify and development fixtures

```sh
cargo test --locked -p auth360-hello-resource-server
```

These JWT verification tests do not require PostgreSQL. Real token minting and
resource-server integration are also exercised by
`scripts/realm-oauth-onboarding-journey.py`; see the
[development guide](../../../docs/development.md#end-to-end-journeys-and-security-checks).

The API's `seed_hello_oauth` binary is an optional disposable-development
fixture. It requires an already migrated local database and exported API
configuration, writes a `hello-e2e` Realm and one-time authorization-code fixture,
and prints development exchange inputs. It is separate from the Finsnap setup
above and must not run against shared or production data. Its seeded audience
is the opaque `hello-api`, rather than the console-created `https://hello-api.local`.
Read its [source](../../auth360-api-old/src/bin/seed_hello_oauth.rs) before use.

The verifier requires access-token claim `authz_model: "resource_scopes_v1"`,
including when optional scope enforcement is disabled. It never treats Role or
permission claims as API authority. Existing deployments must follow the
[scope entitlement cutover](../../../docs/migrations/scope-entitlements.md)
before accepting the new token model.

## Realm Users signing in through OIDC

For interactive User tokens, configure an upstream provider and an interactive
Client with `hello:read` access as described in the
[federation integration guide](../../../docs/federated-authentication.md#try-the-integration).
Choose external sign-in in the Auth360 hosted flow. This resource server still
validates Auth360 issuer, audience, signature and scope; it receives no upstream
provider tokens. The guide includes a runnable external-only consent/refresh/
UserInfo fixture. The machine-token runner above continues to use Client Credentials.
