# Future shared sign-in hostname dependencies

Read-only investigation on 9 December 2026. This note is separate from the approved UI change: no hostname, persisted identity or production configuration was changed. Accord360 Infra owns the ownership split and a later cutover to `https://auth.accord360cloud.com`.

## Browser host and issuer are independent

- UI `CUSTOMER_UI_PUBLIC_ORIGIN` and API `CUSTOMER_AUTH_UI_ORIGIN` must agree on the hosted browser origin. `CUSTOMER_UI_BASE_PATH` and `CUSTOMER_AUTH_UI_BASE_PATH` must also agree where mounted; origin settings contain no path.
- API `CUSTOMER_PUBLIC_ORIGIN` is the independent issuer/API origin. Current Kubernetes configuration uses `https://login-api.auth360cloud.com`; directory issuers append `/directories/<directory-id>`. Moving the browser UI alone does not require moving the issuer.
- Platform `AUTH360_PLATFORM_OIDC` or `_FILE` holds `issuer`, `client_id`, `client_secret` and exact `redirect_uri`. Authorization starts at the canonical issuer's `/oauth/authorize`; back-channel HTTP uses `AUTH360_ISSUER_INTERNAL_ORIGIN` plus the issuer path. Token and online-session issuer validation remains exact.
- `AUTH360_PLATFORM_UI_ORIGIN` remains the Auth360 dashboard origin; its registered callback is `<dashboard origin>/auth/callback`, not the shared sign-in origin. Relay360 needs its own relying-party client and callback. Changing only the login browser host does not change Auth360's callback.
- Platform principals use the validated `(issuer, subject)` pair, not email. An issuer migration needs an explicit identity-preservation design to avoid creating unrelated principals/workspaces.

Evidence: `apps/customer-identity-ui/src/server/config/config.server.ts`, `packages/auth360-platform/auth360-platform-adapters/src/config.rs`, `authentication.rs`, `enrollment.rs`, and `infra/platform/bootstrap/configure.py`.

## Existing startup pins block a configuration-only rename

1. `packages/customer-identity/customer-identity-adapters/src/ovh_config.rs` persists API `public_origin`, hosted `ui_origin` and remote custody identity in `customer_remote_runtime_identity`. On the OVH backend, changing even the hosted origin alone fails the exact startup identity comparison.
2. `passkey_config.rs` pins RP ID, sorted allowed origins and challenge-key binding in `customer_passkey_rp`. Missing or changed values fail startup. `infra/kubernetes/render.py` currently derives `CUSTOMER_PASSKEY_RP_ID` directly from `hosts.identity_ui` and `CUSTOMER_PASSKEY_ALLOWED_ORIGINS` from that browser origin. Editing `identity_ui` therefore also changes pinned passkey settings.
3. Credentials enrolled for `login.auth360cloud.com` cannot become credentials for the different RP domain `auth.accord360cloud.com` by renaming configuration. The current product offers no automatic domain/origin migration endpoint. A reviewed compatible product migration and recovery/re-enrollment procedure must precede cutover; do not bypass pins or reset accounts/keys.

`docs/customer-passkeys.md` documents these RP/origin and custody constraints. Preserve `CUSTOMER_CHALLENGE_KEY`, which also protects long-lived saved-code verifiers.

## Other operational dependencies

- Future deployment changes update `hosts.identity_ui`, UI/API origin settings, TLS/DNS and identity UI ingress together while preserving the separately chosen issuer host. No UI-code hostname constant needs changing for this approved presentation work.
- Register new exact external-provider hosted callbacks: `https://auth.accord360cloud.com[/mount]/v1/identity-directories/<directory-id>/auth/external/<provider-id>/callback`. The provider settings screen supplies the actual configured callback; do not reuse the platform's `/auth/callback` for these upstream providers.
- Existing browser cookies do not migrate between unrelated hosts. Restart in-flight sign-in/provider journeys and require fresh sign-in rather than transferring cookies.
- Bootstrap checks existing directory issuer and persisted platform OIDC/callback configuration; it does not silently rewrite drifted identities. Preserve custody, data and principal identity through a separately reviewed procedure.

Evidence: `infra/kubernetes/render.py`, `apps/customer-identity-ui/src/server/console.server.ts`, `external.server.ts`, `security/`, and `infra/platform/bootstrap/configure.py`.
