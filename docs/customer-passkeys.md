# Customer Identity passkeys

Customer Identity supports password-free signup, existing password/external-account enrollment, passkey sign-in, backup authenticators, naming/removal, recovery-code rotation and code-plus-email lost-all recovery. Shared identity-core owns WebAuthn verification; the product owns policy, persistence and the hosted UI. See the [implementation and evidence](../openspec/changes/archive/2026-11-14-add-shared-core-passkeys/verification.md) for executed checks and device coverage limits.

## Credential custody

Auth360 stores the public verification key, a directory-local account reference, an opaque authenticator user handle, credential ID, label, counters, backup flags and lifecycle metadata. The authenticator or passkey manager retains the private key. Fingerprint, face and PIN activate that authenticator locally; Auth360 never receives biometric samples or a PIN.

Synced copies of a credential can share the same passkey-manager recovery dependency. An independently usable backup authenticator is useful even when a passkey is synchronized. Backup eligibility/state are verified metadata, not evidence of a particular hardware device or an independently tested backup.

## Ownership and policy

Verification, ceremony expiry/binding, cryptography and authentication evidence live in shared identity-core. Customer Identity owns admission, persistence, permissions, configuration and hosted presentation. Workforce and product-administrator adoption are outside this change. The same library, email or RP hostname does not merge accounts or credentials across directories, products or deployments.

Schema 38 adds default-disabled directory passkey settings, application requirement storage, scoped credentials, server-only ceremonies, restricted enrollment/recovery flows and recovery-code verifiers. Existing password and external identities are preserved. No feature is enabled by upgrading the schema. Open the selected directory’s **Authentication → Authentication methods** page from the sidebar. **Allow passkeys** offers optional passkey signup/sign-in; **Require passkeys** is a separate stricter choice. Preview changes before applying them; require passkeys only after active customers have enrolled. External sign-in remains configured on **Identity providers**, linked from this page. An application requirement leaves account setup available through other permitted methods but requires passkey evidence for that application’s OAuth access. Policy changes use current revisions and scoped administrator permissions and revoke affected sessions or grants. Preview rejects disabling sole-method users or enforcing a directory requirement before enrollment. Existing scopes, organization memberships and assignments still apply.

## RP and origin configuration

The API recognizes the optional all-or-none pair `CUSTOMER_PASSKEY_RP_ID` and `CUSTOMER_PASSKEY_ALLOWED_ORIGINS`. Both absent means unconfigured. When present, independent authentication and delivery configuration must also be complete. Allowed origins are a comma-separated list of at most eight exact canonical origins including the origin of `CUSTOMER_AUTH_UI_ORIGIN`; that hosted origin must agree with the UI's `CUSTOMER_UI_PUBLIC_ORIGIN`. The API issuer `CUSTOMER_PUBLIC_ORIGIN` remains separate.

For disposable local development, use RP ID `localhost`, exact browser origin `http://localhost:3012` and explicit `CUSTOMER_ENVIRONMENT=local`, with the UI configured for the same hostname. Existing `127.0.0.1` URLs are not interchangeable with `localhost` for WebAuthn. Production requires HTTPS and a valid DNS RP identity. IP literals, public suffixes, wildcard origins, arbitrary ports and cross-origin embedded ceremonies are rejected. Prefer the exact hosted UI DNS name as RP ID; an explicitly selected parent domain carries broader DNS trust.

The first configured startup pins RP ID, sorted allowed origins and a purpose-separated binding of the passkey proof-custody key in the installation. Subsequent missing or drifted settings fail closed without changing accounts. `CUSTOMER_CHALLENGE_KEY` also protects long-lived recovery-code verifiers; silently replacing it would invalidate saved codes. Preserve and back up that key. Changing it after passkey configuration requires an explicit credential/key migration rather than regenerating it during restart. Credentials cannot be moved to a different RP ID by renaming a domain or editing a configuration value. Domain/origin migrations require an explicit reviewed procedure and compatible application release; this implementation does not provide an automatic migration endpoint.

Standalone Compose reads these settings from the existing API environment file. The local managed template fixes RP `localhost` and origin `http://localhost:3000`, with per-deployment URL paths handled by the BFF. Configuring a verifier does not automatically enable directory passkeys. Deploy the compatible API and UI together before enabling policy. After adoption, retain a passkey-capable release; older binaries cannot safely interpret the new session evidence. Preserve data and keys and fix forward.

## Enrollment and recovery contract

The new-user sequence is: request a password-free pending signup, confirm the dedicated browser-bound email proof, receive restricted enrollment authority, register a user-verifying passkey, save the newly generated recovery kit, then confirm activation. Registration or email verification does not issue a normal session. Activation removes any credential seeded on the pending account before the owner selected password-free enrollment. A separate signed passkey assertion creates the first normal session.

Open `/identity-directories/<id>/passkeys/manage` from **Account → Security → Passkeys**. Existing password accounts enter their current password. External-only accounts reauthenticate an already-linked provider using action-bound state/nonce/PKCE and a signed fresh `auth_time`; providers that cannot prove freshness cannot authorize enrollment. Existing methods survive cancellation and staging. Once a passkey exists, backup enrollment, renaming, removal and kit rotation require a fresh UV passkey assertion bound to that exact action and target. Revoking the initiating session or changing its credential/policy invalidates pending enrollment.

Backup enrollment retains the current kit and activates only after confirmation. Renaming/removal/kit rotation revoke current sessions; sign in again. Last-key removal checks directory and admitted-application requirements and current usable password/provider alternatives under the same transaction gate. Recovery codes are never counted as an ordinary sign-in method.

The approved recovery journey requires one saved, unspent offline code plus confirmation of the existing verified email. It grants only temporary replacement-enrollment authority. Completion retires old passkeys/codes, revokes affected online sessions and refresh families, queues an informational security notice and requires fresh replacement-passkey sign-in. Email alone, a password reset or administrator intervention must not bypass a passkey requirement. This emergency bootstrap has different assurance from phishing-resistant login and is not represented as passkey authentication.

Recovery codes are generated once and stored only as directory/purpose/kit-bound keyed verifiers. They cannot be retrieved. Losing every passkey and saved code or access to the recovery mailbox cannot be solved through an undocumented support override. Enrollment must explain and establish recovery before activation. If a code-display response is lost, the raw codes cannot be retrieved. Restart first enrollment if it has not activated, or use a current passkey to rotate the kit. New codes replace the previous kit immediately when rotation commits. If a recovery attempt expires before replacement activation, the old passkeys remain usable; a spent code stays spent.

## Verification boundaries

`webauthn-rs` is pinned to 0.6.2 in the shared adapter. The enabled serialization feature is for trusted server storage only. Credential-internal access is used to inspect verified public credential metadata and enforce immutable backup eligibility; signature verification stays in the maintained high-level API. Vendor trace/debug events are suppressed locally during synchronous verification because they can contain ceremony material. Host audit/telemetry remains enabled outside that scope.

Signed fixtures cover registration and authentication, exact origin/RP, type/challenge/UP/UV, user-handle and signature binding, unsupported algorithms, cross-origin assertion rejection, zero counters, positive counter regression and backup eligibility. Orchestration tests cover expiry, scope/purpose/revision changes, limiting, failed commits and single-use completion. Real PostgreSQL fixtures cover ownership, constraints, audit rollback, staged activation, distinct session evidence, revocation and RP pinning. Production-built Chromium journeys use virtual authenticators to exercise new signup, existing password/external enrollment, backup, rotation and lost-all replacement. They do not establish real-device biometric behavior or synchronization; manual platform/roaming/synced-device checks remain a release qualification step.

Identifier-first login pads public credential descriptors with stable keyed decoys and returns no account-existence status. This mitigates obvious response/count differences; it is not a guarantee of perfect timing or metadata indistinguishability.

See [the archived verification record](../openspec/changes/archive/2026-11-14-add-shared-core-passkeys/verification.md) for commands actually run, completed acceptance and remaining device-coverage limits.

## Hosted routes and troubleshooting

The directory login/signup pages link to passkeys when current policy allows them. Dedicated native routes are `/passkeys/signup`, `/passkeys/login`, `/passkeys/enroll`, `/passkeys/manage` and `/passkeys/recovery` under `/identity-directories/<id>`. Email links are captured on GET without consuming authority and require a confirmed native POST. Passwords, email proofs, recovery codes and restricted grants are never React hydration data. Ceremony pages run only the fixed hash-authorized local controller; unsupported browsers and disabled JavaScript receive explicit guidance. Public options and transient authenticator responses never enter analytics or browser storage.

These remain customer pages: their task titles use trusted product context when
available and neutral customer wording otherwise. The brand mark is non-interactive
and does not open deployment administration. **Other sign-in methods** returns to
the same directory's customer login, and available signup/recovery links follow
current policy. Email-based enrollment and recovery use **Email address** wording;
copy changes neither identifier acceptance nor existing passkey sequencing. Use
the application's customer sign-in link to restart an expired flow, rather than
the service landing page or administrator login. No hostname or RP configuration
change is needed for this presentation update; the pinned-origin migration
constraints above continue to apply independently.

- **No passkey choice:** check operator RP configuration, then directory policy. A configured API with disabled directory policy is intentional.
- **Wrong origin or no device prompt:** use the exact configured hostname and port, HTTPS in production, and a top-level browser window. `127.0.0.1` and `localhost` differ. Do not bypass certificate/origin checks.
- **Expired or changed step:** restart enrollment/sign-in; proof lifetimes are bounded and current account, policy, source session and credential generations are checked again at commit.
- **External enrollment rejected:** the provider must honor `max_age=0`/`prompt=login` and return a fresh signed `auth_time` for the already-linked subject. An ordinary recent login is insufficient.
- **Lost every key:** use a saved code and the existing email at `/passkeys/recovery`. Neither email alone nor a password reset creates a first fallback password for a passkey-only account. Support can suspend an account but cannot bypass proof policy.
- **Application requires a passkey:** sign in with a passkey or enroll through account settings, then return to the still-current request. Bound/expired requests must restart from the application.

Online sessions, code exchange, refresh, introspection and UserInfo check current method evidence. Already issued offline JWTs retain their documented expiry; local offline verification cannot observe revocation immediately. No new standardized `acr` assurance level or biometric modality is advertised.


## Directory authentication methods

Schema 39 adds independent password allowance, enabled by default for existing and
new directories. It preserves all passwords, passkeys, RP bindings and current
passkey settings. The dedicated Authentication methods page consolidates Passwords
and Passkeys controls; Directory settings links there. No future SMS/TOTP methods
are advertised. Administrator authentication remains separate and unaffected.

Disabling passwords preserves stored credentials but stops password signup,
invitation completion, authentication and password recovery/setup from granting
access. Hosted signup/login reflect current effective methods. Requiring passkeys
suppresses other normal sign-in paths even if their allowance is retained. Current
API policy and online session/token checks enforce this independently of the UI;
already issued offline JWTs retain their documented expiry.

The existing authorized, revision-checked preview/apply boundary evaluates the
complete proposed method set under the security transaction. It blocks disabling
all configured routes or stranding active customers; an external provider counts
for an existing customer only with a usable owned link. Apply rechecks current
eligibility and may revoke customer sessions. Add another usable method before
disabling the one a customer depends on. Policy changes never delete credentials.

Deploy compatible schema-39 API/UI images together using the maintained managed
image-pin procedure. Preserve current data, custody/session/proof keys and pinned
RP/origins. Use forward-compatible images after schema advancement; do not reset
or roll back to schema-38-only binaries. Platform-auth adoption, account carryover
and internal platform/customer integration remain deferred.


The policy review stays in the administrator dashboard with explicit Current and
Proposed columns, highlighted changes and separate impact/lockout results.
Directory review never asks for Client id or allows switching directory scope;
application-specific requirements use their own flow. **Back to edit** preserves
proposed boolean choices and **Apply changes** rechecks current revision and
safety. Previewing Disabled must show Disabled in the proposed column; verify
that value before applying a deliberate policy change.


If an application still requires passkeys, directory disablement is blocked.
The preview names authorized blocking applications beside a disabled **Apply
changes — blocked** button. Follow **Review <application> authentication** to
**Application authentication**, review that application's saved requirement and
preview any deliberate change using its own revision. Nothing changes automatically.
Return to Authentication methods and preview the directory change again afterward.
Application names require application read permission; otherwise ask an application
administrator. Larger blocker lists state their count and link the app inventory.

The saved policy cards remain authoritative. Dropdown selections and Back-to-edit
drafts show **Unsaved changes** until Apply succeeds. Editing, previewing and
navigating away never save policy; only **Apply changes** commits it.
