# Local Auth360 platform infrastructure

The root Compose file owns the platform authentication dependency. It runs the
existing Customer Identity API/UI with a dedicated `platform_auth` schema in the
shared `auth360` PostgreSQL database,
persistent per-purpose secrets, local mail capture, and one-shot initialization
and API bootstrap containers. The platform API/UI and trusted managed-server worker run under the `apps`
profile; dependency-only startup does not start the platform UI.

Copy the root `.env.example` settings into local configuration, preserving
`COMPOSE_PROFILES=*`. This default makes plain `docker compose down -v` include
all root profiles. An explicit `--profile app_deps` selects only dependencies.
Never remove this default while relying on plain `down -v` as the full reset.

```sh
docker compose --profile app_deps up -d --build
```

The authentication API is `http://localhost:3102`, its independent console is
`http://localhost:3112`, and development mail capture is
`http://localhost:3180`. Ports bind only to loopback. Mail capture shares the
API's network namespace so the product's loopback-only SMTP fixture policy is
preserved. It must start when the API starts: waiting for API readiness here
would deadlock SMTP readiness.

The dedicated authentication UI enables `CUSTOMER_UI_PLATFORM_AUTHENTICATION`
only for presentation: its bootstrap default name uses the selected English/Hindi
catalog. Renamed directories retain their configured names; the setting does not
affect authentication or authorization.

The bootstrap uses public product admin APIs to rotate the bootstrap operator,
create the platform directory, open verified signup, activate signing custody,
and register the confidential code/PKCE client with the exact platform callback
`http://localhost:3000/auth/callback`. Directory admission requires verified
members and grants no customer API scopes. Reruns preserve configured credentials.
Secret files never enter source control or service logs. Each file is readable
only by its consuming runtime UID; the UI cannot read API keys or operator
passwords. The operator-only password and OIDC configuration are currently
root-readable inside the dedicated secret volume.

If bootstrap reports an ambiguous secret issuance, inspect/recover that existing
client through the Customer Identity operator path; do not erase the marker or
silently rotate an initialized client. A partial secret initialization similarly
fails closed. The product's standalone operator recovery binary remains in the
API image and does not depend on the platform being online.

`docker compose down -v` is destructive: it removes all root-project containers,
networks and declared named data/secret volumes selected through the default
profile setting. It does not remove source files, images, external secrets, or
separately deployed Compose projects. Managed servers are registered before Docker effects in the automatically loaded
`docker-compose.override.yml`. Retired database volumes remain declared so the
same reset includes them. Fresh dependency initialization reconciles the stale
override only after proving its old installation has no remaining resources.
Run `uv run scripts/test-platform-reset.py` for the isolated reset rehearsal
after building the local images; it never resets the checkout’s live project.

After an intentional full reset, start dependencies before selecting managed
services so initialization can reconcile the old generated override:

```sh
docker compose --profile app_deps up -d platform-auth-bootstrap platform-auth-ui
docker compose --profile full up -d
```

Do not include `--profile managed` in the first startup after volume teardown.
Compose reads the old override before initialization runs and can recreate old
customer services whose secret-volume subdirectories no longer exist. This
produces `cannot access path ... managed-material ... no such file or directory`
and blocks reset reconciliation because those newly created resources now exist.
If this happened during an intentional disposable reset, repeat the explicit
`docker compose down -v` and then use the ordered startup above. If data must be
preserved, restore the matching database, secret/configuration volumes and
inventory instead; creating empty secret directories cannot recover credentials.

## Shared PostgreSQL

`platform-postgres` hosts one database, `auth360`, with two schemas and login roles:
`platform` for the control plane, and `platform_auth` for its Customer Identity.
Both roles are non-superusers and can connect only with their own credentials;
each role's database-local search path selects only its own schema. Neither can
use the sibling schema, create schemas, or create objects in `public`. Each
schema owns its installation marker and `_sqlx_migrations` history. Applications
honor the connection's configured search path; standalone deployments continue
to use their existing default schema. Never configure a multi-schema search path
or grant the application roles access to one another's schemas.

The new cluster uses `platform-postgres-data` and an operator-only
`platform-postgres-secrets` volume. Existing `platform-data` and
`platform-auth-data` volumes remain declared for recovery and explicit reset;
this change does not copy or delete their contents. Existing platform material
pointing at the old database fails with a migration-required message. For an
existing installation, migrate both databases into their corresponding schemas
with a reviewed backup/restore procedure before switching configuration, or use
the documented destructive full reset if that data is disposable. Do not merely
change the old database URL and expect existing data to appear.

Run `uv run scripts/test-platform-shared-postgres.py` to test the initializer,
both real migrators, schema permissions and restart in a disposable container.
Managed customer servers retain their independent database containers.

## Platform runtime

```sh
docker compose --profile apps up -d --build
```

Open `http://localhost:3000`. Sign up and verify through the dedicated Customer
Identity directory, using local mail capture for the verification link. The first
verified OIDC sign-in atomically creates a personal workspace. Team workspaces
support Owner, Admin, Developer, Business Analyst and Viewer. Admins can manage
non-owner membership; only Owners can change ownership or retire servers.

Managed servers allocate API ports 32000–32999 and UI ports 33000–33999, with
local mail capture 1000 above each UI port. Each has its own database, keys and
product administrator. Initial passwords can be revealed once within 15 minutes
of first readiness by Owner/Admin/Developer, and must be changed in the product
console. Start/stop preserve issuer, endpoints and storage; retirement removes
runtime and retains storage. No lifecycle operation targets platform authentication.

### Managed Connected apps vault

New managed Customer Identity deployments automatically receive an independent
32-byte vault key. The trusted worker persists it in encrypted deployment
configuration before publishing `/run/customer/vault-key` with private API-owned
permissions. Generated Compose configuration supplies only the file path and
`CUSTOMER_VAULT_BACKEND=local_dev`. Retries, stop/start and worker restarts reuse
that key. Google credentials still belong in the product's **Connected apps**
form. The platform authentication dependency does not receive this configuration.

Existing deployments require an explicit operator upgrade. Build the updated
worker, back up customer databases, the `managed-material` and `platform-config`
volumes and generated Compose inventory, then stop regular workers. Retain the
platform encryption key with the protected configuration in your private backup;
a database dump alone cannot recover encrypted connector credentials.

```sh
docker compose --profile apps build platform-worker
docker compose --profile apps stop platform-worker
docker compose --profile apps run --rm --no-deps platform-worker \
  upgrade-vault <deployment-uuid>
docker compose --profile apps up -d --no-deps --no-build platform-worker
```

The command upgrades one existing non-retired deployment. It checks installation
and resource ownership, pending jobs, concurrent workers, image pins and whether
the pinned customer API contains the vault configuration contract. It does not
repin images; an incompatible image requires a separately reviewed image upgrade.
Stopped deployments remain stopped. For a running deployment, API/mail/UI
recreation causes a short interruption; its database is left running. Verify
health and open the authenticated Connected apps page before resuming workers.

Recovery snapshots are stored privately under
`/platform-config/vault-upgrade/<deployment-uuid>/`: the original encrypted
configuration and non-secret runtime/Compose inventory. If interrupted, keep the
new key and rerun the same command. Missing key files are recovered from the
committed encrypted map; conflicting or manually configured custody fails closed
and requires operator recovery. Never restore an old key over one already used
for provider credentials. Retirement retains custody with the customer data.
Use the existing isolated restore rehearsal for database backups, and retain and
verify the corresponding key/configuration backup before restoring service.

The disposable vault rehearsal requires a pre-change worker image ID to create
legacy material. It never changes the checkout's live stack:

```sh
AUTH360_LEGACY_WORKER_IMAGE=sha256:<pre-change-worker-image-id> \
  uv run scripts/test-platform-vault.py
```

The API validates sessions online and fails closed when the issuer is unavailable.
Local logout revokes immediately; a bounded background job retries upstream
revocation and purges encrypted cleanup material after at most 24 hours. Expired
login transactions and one-time handoffs are purged. Workspace invitations use
encrypted durable delivery to the local SMTP capture and explicit recipient acceptance.

The worker pins local image IDs on first startup in persistent
`/platform-config/image-manifest.json`; rebuilding a tag does not silently change
existing pins. Keep the pin file with backups. Runtime upgrades require an operator
review of the stored image inventory and migration compatibility; do not delete
initialized data or regenerate keys to resolve an upgrade failure.

For Terraform, run these same initialization/bootstrap images as ordered one-shot
containers with persistent secret volumes, followed by healthy database and issuer
services. Application containers consume runtime files; no host Python bootstrap
is required. The local Docker worker is a trusted host administrator and is not a
remote multi-host scheduler.

## Encryption-key rotation

The platform encryption input accepts one to three distinct URL-safe unpadded
base64 32-byte keys, separated by commas. The first key encrypts new records;
all keys can decrypt existing records. Keep the session verifier key independent.
Changing that verifier key invalidates sessions and pending invitations; it is
not an encryption rotation mechanism.

Back up the database and its matching secret/config volumes together. Stop
`platform-api`, `platform-ui` and `platform-worker`, then atomically install
`new-key,previous-key` in the existing encryption-key file with its original
owner and permissions. Do not print the file or put its contents in shell
arguments, logs or Git. Run the offline command with the normal API secret mounts:

```sh
docker compose --profile apps run --rm --no-deps \
  -e AUTH360_PLATFORM_ROTATION_CONFIRM=writers-stopped \
  --entrypoint rewrap-platform-secrets platform-api
```

The command verifies installation ownership and locks all envelope tables in one
transaction. It rewraps login transactions, upstream sessions, deployment
configuration, unconsumed handoffs and pending invitation delivery. A decryption
failure rolls back every update. After success, remove the previous key from the
runtime file and repeat the command with only the new key to verify complete
coverage, then restart the three services. Preserve old keys only with the
corresponding offline backups. Never discard keys needed to restore those backups.

## Recovery and backups

Stop writers before a consistent backup or restore. Capture both schemas of the
shared PostgreSQL database and each managed customer's independent database,
plus the matching secret volumes, installation markers, image manifest and root
Compose override. A database dump alone cannot restore signing/encryption custody.
Record container/volume ownership labels and image IDs in the backup inventory.
Store archives outside the repository with restrictive permissions and encryption.

For migration from the former two-database layout, `scripts/platform-schema-copy.py`
requires explicit source and target container names, `--writers-stopped`, an empty
initialized target and a private backup directory. It dumps the sources without
modifying them, restores under the restricted schema roles and compares table
counts. Run `--help` for the exact arguments. Retain the source volumes until the
restored API, login and workspace data have been verified. A restore rehearsal
must use isolated container names, ports and volumes; never restore over the source.

For a failed managed deployment, inspect its safe stage/error and the worker's
health, verify pinned images and available ports, then use Retry. Retry preserves
the installation identity and initialized credentials. If setup was interrupted, the handoff page links to that server’s administrator
sign-in and verified recovery using persisted `ui_origin` and `ui_base_path`.
A saved initial password still requires rotation. A lost password can be replaced
through product administrator email recovery, including before initial rotation,
when delivery is configured and the intended administrator controls the inbox.
Otherwise the server’s operator must verify the intended administrator and use the
[offline recovery procedure](../../apps/customer-identity-api/README.md#offline-administrator-recovery).
Platform membership cannot reset product credentials; the platform never regenerates
the initial password. Retirement preserves the customer's database
volume and declarations. The zero-replica retained service keeps that volume and
its networks in Compose's resource inventory for the explicit full reset.

## Shared appearance

Platform and Customer Identity use the shared `auth360_appearance` browser cookie
from identity-core-ui. Mode and palette apply to server-rendered console and hosted
login/consent pages before hydration. Changing either UI updates the next page
loaded in the other. Existing platform/customer preference cookies remain fallback
inputs. Workforce's future UI must use the same contract; its current catalog card
already follows the platform theme. This public presentation preference grants no
authentication or authorization.

The local topology uses one hostname across ports, so the host-only preference
works without a Domain cookie. Use the same hostname consistently (`localhost`
and `127.0.0.1` are different cookie hosts). Independent domains/devices do not
share cookies and require a separate future preference synchronization mechanism.
Existing pinned customer UI images require an explicit image upgrade to adopt a
new shared UI implementation; rebuilding a tag alone does not alter running pins.

### Reviewed UI-only image upgrade

Build and review the new Customer Identity UI, record its exact `sha256:` image ID,
and stop regular workers. Run the operator helper in a one-shot worker container:

```sh
docker compose --profile apps stop platform-worker
docker compose --profile apps run --rm --no-deps --entrypoint python3 \
  platform-worker /workspace/infra/platform/upgrade_ui.py sha256:REVIEWED_IMAGE_ID
docker compose --profile apps start platform-worker
```

The helper refuses running regular workers or mismatched installation/image
inventories, backs up both manifests, updates only the UI pin and reconciles active
managed service templates (including their networks) with targeted Compose up. It preserves database/API pins, credentials, issuers and
volumes. Targeted Compose up waits for managed services to be running and healthy
(up to 90 seconds) before the helper returns, preventing the observer from treating
a container still starting during an upgrade as runtime drift. Restart regular
workers only after the helper succeeds; check worker health afterward. Before another upgrade, retain the
`.before-ui-upgrade` backups offline. Interrupted upgrades fail closed; reconcile
both manifests together and use targeted Compose up with the reviewed pin.
API/database upgrades also need migration compatibility and restored-copy checks;
this UI-only helper deliberately does not perform them.

## Offline recovery rehearsal

The [Customer Identity offline recovery contract](../../apps/customer-identity-api/README.md#offline-administrator-recovery)
uses `customer-recover-owner`, its own database/authentication configuration and
explicit operator recovery inputs. It requires no platform session or HTTP service.
For a managed test deployment, rehearse against an isolated restored copy:

```sh
python3 scripts/test-platform-customer-restore.py --source-container <managed-fixture-db-container> --recover-owner
```

Start only the source fixture database for this check and stop it afterward. The
script validates ownership labels, mounts product material read-only, restores to
a new network-isolated database, runs recovery against that copy, checks required
credential rotation and verifies the source fingerprint is unchanged. The copy and
its volume are removed in cleanup. It never resets the live administrator password.

## Colima localhost port conflicts

Ready means compatible, healthy containers, completed administrator bootstrap and
API/UI endpoints reachable from the worker. It is not a guarantee that your Mac's
browser reaches those endpoints. Colima can route worker probes to the container
while a native macOS process occupies the same published localhost port.

If a Ready server's console fails to open or shows another application, inspect
that specific port with `lsof -nP -iTCP:<port> -sTCP:LISTEN` and stop the conflicting
application. Do not delete the server's data. Retry the browser URL once the port
is free. The platform remains container-only, without a host probe or host agent.
This limitation was reproduced on Colima; Docker Desktop and Linux host forwarding
have not been rehearsed in this change.

## Same-host managed product routing

Root Compose publishes the independent `platform-gateway` at `http://localhost:3000`.
The public landing remains `/`; platform workspaces use `/workspaces`; managed
product UIs use `/customer-identity/<deployment-id>`. The platform's dedicated
authentication UI stays separate at `http://localhost:3112` (administrator login:
`http://localhost:3112/admin/login`) with an empty base path. It is not exposed
through the gateway. Workforce is catalog-only.
The gateway remains available independently of platform API/UI/worker processes,
uses an installation-owned routing inventory, and strips platform credentials from
product requests. Unknown and retired products return a safe unavailable response.
The product cookie allowlist includes mounted `customer_passkey_*` enrollment and
recovery flows in both request and response directions. Product response cookies
must retain their deployment path and cannot set a Domain attribute.

Customer UI `CUSTOMER_UI_BASE_PATH` and API `CUSTOMER_AUTH_UI_BASE_PATH` accept an
empty standalone prefix or `/customer-identity/<canonical UUID>` (also the reserved
`platform-auth` mount). `CUSTOMER_UI_PUBLIC_ORIGIN` and `CUSTOMER_AUTH_UI_ORIGIN`
remain origins without paths. Cookies are named, scoped and cryptographically bound
to the deployment mount; only `auth360_appearance` is shared. Existing root/port
cookies are ignored, so administrators sign in again after migration. All UI code
on this shared browser origin must remain operator-controlled; path scoping is not
a browser security boundary for arbitrary tenant JavaScript.

The pinned UI image contains a fixed non-secret public-path template. Startup
materializes it into ephemeral output, leaving immutable image files unchanged.
This covers the Start router, server-function transport, JavaScript imports and
styles without building an image per deployment. Native credential pages remain
non-hydrated. Standalone startup materializes an empty prefix.

Existing API issuer URLs, API ports and data remain unchanged. Loopback UI ports
remain diagnostic endpoints for container readiness; browser links use the gateway.
External provider registrations must be updated to the new prefixed hosted callback
shown by the product before using those integrations. Existing in-flight login
transactions may need to be restarted. Colima's host-forwarding limitation now also
applies to the single public gateway listener; no host-side probe is introduced.

For an existing installation, build reviewed API/UI/gateway/worker images, stop
regular workers, then run `docker compose run --rm --no-deps --entrypoint python3
platform-worker /workspace/infra/platform/upgrade_routes.py`. This retains unique
backups of the Compose inventory and image pins, preserves data and credentials,
and recreates only already-running managed API/mail/UI services. Stopped test
servers stay stopped. Start the gateway and updated normal services with targeted
Compose commands. Never use `down -v` for this migration: that command is the
destructive full reset, including routing inventory and retained product data.

A failed Docker port bind can leave an owned container with incomplete network attachments. Explicit Retry, Start and subsequent worker attempts recreate the owned runtime containers after ownership/image checks; named data and secret volumes remain attached and are never purged.

Worker fault rehearsal: `python3 scripts/test-platform-worker-recovery.py` uses a disposable root Compose installation and removes it in finally. It seeds trusted job intent directly; authorization/idempotency are covered separately by PostgreSQL/API tests. Run it without concurrent container rebuilds so the unrelated-container identity assertion remains meaningful.

## Customer passkeys in the local managed template

Generated Customer Identity API services configure RP ID `localhost` and the
exact gateway browser origin `http://localhost:3000`. The UI's per-deployment
mount path remains separate from the WebAuthn origin. Directory passkeys remain
disabled until a Customer Identity administrator previews and enables their
policy. Product passkeys never grant platform or product-administrator authority.
The independent standalone template passes the API's optional RP settings from
its existing environment file. See [Customer passkey setup](../../docs/customer-passkeys.md)
for HTTPS deployment settings, persistent proof-key custody and recovery.
This source change does not rewrite a running deployment's environment or data;
use the normal reviewed API/UI release procedure. Once configured, preserve the
pinned RP/origin and proof-key identity on every restart.

## Public Kubernetes delivery

The optional [k0s/Argo delivery context](../kubernetes/README.md) supplies a separate Kubernetes worker, public identity/SMTP and Sales Genie. It does not migrate or rewrite this local installation. Compose bootstrap remains the default image target; the `kubernetes` bootstrap target uses retained named Secrets instead of shared configuration volumes. Public activation requires separate approval and supplied credentials/capacity.

## Relay360 mail integration

The opt-in [mail guide](../../docs/relay360-mail.md) routes platform login, workspace invitations and managed Customer Identity mail through the independent sending API. Existing SMTP fixtures remain available. Rebuild the selected API/worker images before enabling the override.

Account allowance is separate from Compose capacity and retained storage. Review the
[server entitlement cutover](../../docs/platform-server-entitlements.md) before
enabling new admission on an upgraded installation. A retired server still counts;
allowance recovery never runs a root reset or purges storage.
