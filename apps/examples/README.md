# Auth360 integration examples

The [basic example](basic-example/README.md) is an independent Rust/Axum resource
server. Its Python runner obtains an Auth360 machine-to-machine access token
and calls a protected greeting endpoint. Interactive applications can use the
console's Python authorization-code + S256 PKCE walkthrough instead.

Examples consume public OAuth/JWKS endpoints and verify token claims; they do
not import API implementation code or query Auth360's database. Keep local
credentials in ignored environment files. Follow each example's README for
Realm, Client, audience and scope setup.

See the [application index](../README.md) and
[protocol coverage](../../docs/standards.md) for the surrounding system.

The [Sales Genie example](sales-genie/README.md) uses Python, uv, LangGraph and Gemini for customer chat, Calendar availability and reviewed Gmail drafts/sends. Auth360 handles customer login and provider authorization; the example owns Google API tools. Its optional Docker profile can use an independent Customer Identity deployment.
