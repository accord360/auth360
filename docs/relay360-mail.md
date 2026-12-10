> Historical Realm references below describe retired applications. For maintained setup, use the root README and current app guides; paths to retired apps are records, not runnable instructions.

# Relay360 email transport

Auth360 can send all active product email through the standalone Relay360
transactional API. Auth360 still creates, stores, expires and validates account
links. Relay360 independently authenticates a tenant-scoped service key, durably
queues messages and dispatches them. Its API/dispatcher must have no Auth360 or
dashboard callback. Neither dashboard is required for sending.

## Mail-path inventory

| Producer | Messages | Relay360 selection |
| --- | --- | --- |
| Customer Identity encrypted outbox | Activation, verification, password recovery, user invitations, passkey signup/recovery, organization invitations, administrator invitation/recovery and informational passkey notices | `CUSTOMER_MAIL_TRANSPORT=relay360` |
| Platform authentication dependency | All Customer Identity messages for the dedicated platform directory | Same Customer Identity settings on `platform-auth-api` / `auth360-login-api` |
| Platform encrypted notification outbox | Workspace membership invitations | `AUTH360_PLATFORM_MAIL_TRANSPORT=relay360` on the trusted worker |
| Managed customer deployments | Every Customer Identity outbox purpose | Local worker projects the selected Relay360 settings/key; Kubernetes worker uses its explicit `relay360` configuration |
| Legacy `auth360-api-old` | Signup/access/recovery communications through its shared port | Has only disabled/development-log sinks, no SMTP or live email implementation. Not started by this integration. Reviving it for live email needs separate transport provisioning; never enable its link-logging sink in this integration. |
| UI/BFF, example resource server, Sales Genie, platform API | No independent identity email sender | Hosted identity flows use the corresponding configured Customer Identity deployment. Platform console notifications are stored UI records, not emails. |

The new Relay360 configurations contain no SMTP settings. Existing SMTP installs
and their explicit loopback capture mode remain supported. Test-only in-memory
capture and SMTP fixtures are unchanged. There is no automatic transport fallback.

## Customer Identity configuration

Retain the distinct session, challenge and delivery-encryption keys. Supply:

```dotenv
CUSTOMER_MAIL_TRANSPORT=relay360
CUSTOMER_RELAY360_ENDPOINT=https://relay.internal.example
CUSTOMER_RELAY360_SENDER_ID=identity-email
CUSTOMER_RELAY360_SERVICE_KEY_FILE=/run/secrets/relay360_service_key
CUSTOMER_AUTH_UI_ORIGIN=https://login.example.test
# CUSTOMER_AUTH_UI_BASE_PATH=/customer-identity/<deployment-uuid>
```

Remove every `CUSTOMER_SMTP_*` variable. The service key supports either the direct
variable or its exclusive `_FILE` source; conflicting, unreadable, empty or
oversized sources fail startup. Keys are never browser configuration or build
arguments. Mount files read-only and readable only by the relevant service user.
The endpoint is a base origin (no path, credentials, query or fragment). Production
requires validated HTTPS. Only explicit `CUSTOMER_ENVIRONMENT=local` permits a
private Docker HTTP API, and the hosted UI must still use HTTPS or loopback HTTP.

The sender ID must be provisioned in the tenant bound to the service key. Relay360
owns the actual verified From address, sender domain and provider credentials.
Never pass a tenant ID from a browser or substitute a dashboard session/key.

## Platform invitation worker

```dotenv
AUTH360_PLATFORM_MAIL_TRANSPORT=relay360
AUTH360_PLATFORM_RELAY360_ENDPOINT=https://relay.internal.example
AUTH360_PLATFORM_RELAY360_SENDER_ID=identity-email
AUTH360_PLATFORM_RELAY360_SERVICE_KEY_FILE=/run/secrets/relay360_service_key
```

Remove `AUTH360_PLATFORM_SMTP_*`. The local Compose worker may explicitly set
`AUTH360_PLATFORM_RELAY360_LOCAL=true` for private Docker HTTP. Kubernetes workers
always require HTTPS even if that flag is supplied. Existing SMTP configuration
continues to work when Relay360 is not selected.

## Local Docker integration

The Relay360 repository owns `infra/sending/compose.yml`, its local override,
initializer and integrated acceptance script. Start its isolated sending-only
stack with capture SMTP according to its README. Do not repoint the running
Relay360 dashboard or existing identity databases for a test.

For an opt-in Auth360 root stack, use
[`infra/relay360/compose.local.yml`](../infra/relay360/compose.local.yml) after
reviewing the rendered configuration:

```sh
export AUTH360_RELAY360_SERVICE_KEY_FILE=/absolute/private/service-key
export AUTH360_RELAY360_ENDPOINT=http://host.docker.internal:8109
export AUTH360_RELAY360_SENDER_ID=identity-email
docker compose -f docker-compose.yml -f infra/relay360/compose.local.yml --profile apps config --quiet
# Explicit operator action when ready to change that local stack:
docker compose -f docker-compose.yml -f infra/relay360/compose.local.yml --profile apps up -d --build
```

The override first copies the private host key into a dedicated volume owned by
UID/GID 65532 with directory mode 0700 and key mode 0400. The API and worker
mount that volume read-only at `/run/relay360`; the original key remains private
and is not printed or passed as an environment value. On Colima, the source
file must be in a configured shared host directory, such as `/Users`; temporary
files under `/var/folders` are not shared with the Docker VM.

These commands change the selected root stack and are not part of the isolated
acceptance run. Preserve its volumes. Rebuild the customer API and worker from
this branch; previously pinned managed image IDs must be deliberately updated
through the existing provisioning workflow before those instances can use the
new adapter. Reconcile managed resources with the Relay360-selected worker to
apply the new transport. The worker copies the service key into its protected
managed material using the existing owner-only atomic file procedure. A changed
key conflicts with existing material rather than silently rotating credentials.
For existing Kubernetes deployments, managed material Secrets are immutable: use
an explicit reviewed secret/image rollout that preserves existing identity keys.
The provisioner will fail rather than overwrite incompatible material. A new
configuration does not retroactively change an old running deployment.

Managed local APIs receive the same endpoint/sender and only a secret-file path;
their existing capture sidecars remain available but receive no email.

For independently deployed customer services, use the same Customer Identity
settings in their existing env file and mount the secret at that file path. They
are separate installs and must each be configured explicitly.

## Production configuration without live credentials

Use [`config.relay360.example.json`](../infra/kubernetes/config.relay360.example.json)
as the alternative to the existing SMTP example. Its `relay360` object has only
`endpoint`, `sender_id` and `egress_cidr`; remove `smtp` entirely. Provision an
`auth360-relay360` Kubernetes Secret with key `service-key` using the approved
secret-management process. Rendering never emits its value. Worker and login API
mount it read-only; managed customer manifests project only the selected mail key.

The endpoint must be HTTPS on port 443. Set `egress_cidr` to the actual private
API IPv4 `/32`; arrange DNS/routing so that endpoint resolves to that address and
its certificate validates. The static and managed network policies allow this
exact address/port, alongside their existing non-mail dependencies. No blanket
private-network allowance is introduced. Validate offline:

```sh
python3 infra/kubernetes/render.py --config /private/relay-config.json --release /private/release.json --output /private/relay-resources.json
python3 infra/kubernetes/render.py --config /private/relay-config.json --release /private/release.json --preflight
```

Example placeholders intentionally fail production preflight. Rendering an
example is evidence of configuration shape, not a deployed or deliverable service.
Relay360 production must use durable storage, an operator-verified sender and
mandatory authenticated TLS SMTP. Local capture is only a development sink; the
Auth360 API transport is the same in both environments.

## Delivery, retries and operations

Auth360 posts complete deterministic text content to `/v1/messages` with
`Authorization: Bearer <service-key>` and a stable `Idempotency-Key`:
`auth360-delivery-<logical job UUID>` for Customer Identity and
`auth360-platform-<outbox UUID>` for workspace invitations. Different leases or
attempt numbers do not create new keys. No hidden HTTP retries, redirects or
proxy forwarding are enabled. The shared client imposes connect/request/total
bounds below either outbox lease and caps receipt bodies at 4096 bytes.

Only HTTP 202 with JSON `{ "message_id": "...", "status": "queued" }` is a
successful durable handoff. It does **not** prove SMTP dispatch or inbox delivery.
Malformed/oversized receipts, redirects, validation errors, bad keys, conflicts,
throttling, unavailable service, disconnects and timeouts remain failed attempts
under the existing bounded queue/backoff/expiry rules. Permanent errors require
operator correction; they never fall back to SMTP or become successful handoffs.
The Customer Identity readiness worker probes an authenticated read-only API
endpoint without sending mail; SMTP installations retain their connection probe.

If the API commits but the reply is lost, retry the same key and payload to obtain
the original receipt. Keep sender, UI base path and rendering stable while jobs
are pending: changing content with the same key produces a conflict. Drain or
reconcile ambiguous handoffs before switching transports or changing configuration;
blindly switching to SMTP can duplicate already accepted mail. SMTP itself is
at-least-once. Passkey security notices contain only a non-authorizing login link.
No credentials, links, tokens, recipients or upstream response bodies are logged
by the adapters. Production tracing must retain the existing redaction policy.

## External release inputs

No push, production rollout or real inbox send is performed by this change.
A production release needs the deployment target, private API DNS/address/TLS and
network route, approved persistent Relay360 deployment, tenant/sender/service key,
verified sender domain and authenticated TLS SMTP provider, secret delivery and
rotation plan, updated Auth360 image digests, and an approved real test recipient.
See [the verification record](../openspec/changes/relay360-identity-mail/verification.md)
for checks actually executed and local acceptance evidence.
