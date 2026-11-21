//! One-use external OIDC transactions and explicit links; no email-based account merging.
use crate::{
    identity_store::{audit, context},
    provider_store::{PgFederationStore, provider, secret_context},
};
use customer_identity_application::{
    administration::AdministrationError as Error,
    federation::{
        ExternalCallback, ExternalIdentity, ExternalRedirect, ExternalResult, LinkedIdentity,
    },
};
use identity_core_application::{
    authentication::input::PasswordHash,
    ports::{
        envelope::{EnvelopeContext, SecretEnvelope},
        opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose, TokenVerifier},
    },
    session::token::SessionToken,
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
/// Encrypted transient nonce/PKCE material; never stored or logged in plaintext.
#[derive(Serialize, Deserialize)]
struct Payload {
    /// Optional action-bound fresh proof; ordinary external login cannot set it.
    #[serde(default)]
    passkey_enrollment: Option<PasskeyReauthentication>,
    /// Independent ID-token replay binding.
    nonce: String,
    /// Proof for the upstream code exchange.
    verifier: String,
    /// Exact callback selected at start; absent only for legacy direct transactions.
    #[serde(default)]
    callback_uri: Option<String>,
    /// Whether the trusted UI origin was selected.
    #[serde(default)]
    hosted: bool,
}
/// Product-issued action binding, encrypted with the upstream transaction.
#[derive(Serialize, Deserialize)]
pub(crate) struct PasskeyReauthentication {
    /// Existing local owner; never resolved from an email claim.
    pub(crate) owner: Uuid,
    /// Pending browser-bound enrollment transaction.
    pub(crate) flow: Uuid,
    /// Lower freshness boundary requested with max_age=0.
    pub(crate) started: i64,
}
/// Trusted transaction projection; lookup never authenticates without both proofs.
#[derive(sqlx::FromRow)]
struct ExternalRow {
    /// Provider revision accepted at start.
    provider_revision: i64,
    /// Directory policy revision accepted at start.
    policy_revision: i64,
    /// One-use callback verifier.
    state_verifier: Vec<u8>,
    /// Independent browser verifier.
    browser_verifier: Vec<u8>,
    /// Context-bound ciphertext.
    encrypted_payload: Vec<u8>,
    /// Explicit configured custody discriminator.
    custody_backend: String,
    /// Explicit link target, never selected from an email match.
    linking_user_id: Option<Uuid>,
    /// Recent session proving ownership of the local account.
    linking_session_id: Option<Uuid>,
}
/// Exact context for state/browser proof; route-selected purpose is never read from the token.
fn proof_context(
    directory: IdentityDirectoryId,
    id: IdentityId,
    purpose: TokenPurpose,
) -> TokenContext {
    TokenContext {
        scope: IdentityScope::Application {
            directory_id: directory,
        },
        subject: id,
        purpose,
    }
}
/// Non-secret same-directory federation audit, including attempts without an authenticated user.
async fn federation_audit(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    provider: IdentityId,
    user: Option<Uuid>,
    action: &str,
    target: Uuid,
) -> Result<(), Error> {
    sqlx::query("INSERT INTO customer_federation_audit(identity_directory_id,id,provider_id,user_id,action,target_id) VALUES($1,$2,$3,$4,$5,$6)").bind(directory.as_uuid()).bind(Uuid::new_v4()).bind(provider.as_uuid()).bind(user).bind(action).bind(target).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    Ok(())
}
/// Directory policy version is rechecked after external I/O, never held in a stale cache.
async fn policy(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
) -> Result<(i64, String), Error> {
    sqlx::query_as(
        "SELECT revision,signup_policy FROM identity_directories WHERE id=$1 AND status='active'",
    )
    .bind(directory.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Error::Unavailable)?
    .ok_or(Error::Unauthenticated)
}
/// Rechecks a recent linking session after the upstream round trip without persisting its bearer.
async fn link_session(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    user: Uuid,
    session: Uuid,
) -> Result<(), Error> {
    let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_user_sessions s JOIN customer_users u ON (u.identity_directory_id,u.id)=(s.identity_directory_id,s.user_id) WHERE s.identity_directory_id=$1 AND s.id=$2 AND s.user_id=$3 AND NOT s.revoked AND u.status='active' AND s.security_revision=u.security_revision AND s.issued_at_seconds>floor(extract(epoch FROM clock_timestamp()))::bigint-300 AND s.expires_at_seconds>floor(extract(epoch FROM clock_timestamp()))::bigint)").bind(directory.as_uuid()).bind(session).bind(user).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    if !valid {
        return Err(Error::Unauthenticated);
    }
    crate::session_evidence::validate(tx, directory, session)
        .await
        .map_err(|_| Error::Unauthenticated)
}
impl ExternalIdentity for PgFederationStore {
    async fn start_external(
        &self,
        directory: IdentityDirectoryId,
        provider: IdentityId,
        link: Option<&SessionToken>,
    ) -> Result<ExternalRedirect, Error> {
        self.start_external_mode(directory, provider, link, false, None)
            .await
    }
    async fn start_external_hosted(
        &self,
        directory: IdentityDirectoryId,
        provider: IdentityId,
        link: Option<&SessionToken>,
    ) -> Result<ExternalRedirect, Error> {
        self.start_external_mode(directory, provider, link, true, None)
            .await
    }
    async fn complete_external(
        &self,
        input: ExternalCallback<'_>,
    ) -> Result<ExternalResult, Error> {
        self.finish_external(input, false).await
    }
    async fn cancel_external(&self, input: ExternalCallback<'_>) -> Result<ExternalResult, Error> {
        self.finish_external(input, true).await
    }
    async fn linked_identities(
        &self,
        directory: IdentityDirectoryId,
        session: &SessionToken,
        after: Option<IdentityId>,
        limit: u16,
    ) -> Result<Vec<LinkedIdentity>, Error> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let actor = self
            .identities
            .actor(
                &mut tx,
                IdentityScope::Application {
                    directory_id: directory,
                },
                session,
                false,
            )
            .await?;
        let rows:Vec<(Uuid,Uuid,String,bool,i64)>=sqlx::query_as("SELECT id,provider_id,issuer,active,revision FROM customer_external_links WHERE identity_directory_id=$1 AND user_id=$2 AND ($3::uuid IS NULL OR id>$3) ORDER BY id LIMIT $4").bind(directory.as_uuid()).bind(actor.owner).bind(after.map(|v|*v.as_uuid())).bind(limit as i64).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(rows
            .into_iter()
            .map(|r| LinkedIdentity {
                id: IdentityId::from_uuid(r.0),
                provider: IdentityId::from_uuid(r.1),
                issuer: r.2,
                active: r.3,
                revision: r.4 as u64,
            })
            .collect())
    }
    async fn unlink_identity(
        &self,
        directory: IdentityDirectoryId,
        session: &SessionToken,
        link: IdentityId,
        revision: u64,
    ) -> Result<(), Error> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let actor = self
            .identities
            .actor(
                &mut tx,
                IdentityScope::Application {
                    directory_id: directory,
                },
                session,
                false,
            )
            .await?;
        if actor.created < jiff::Timestamp::now().as_second() - 300 {
            return Err(Error::Unauthenticated);
        }
        let (provider,stored,active):(Uuid,i64,bool)=sqlx::query_as("SELECT provider_id,revision,active FROM customer_external_links WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3").bind(directory.as_uuid()).bind(link.as_uuid()).bind(actor.owner).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)?;
        if stored as u64 != revision || revision >= i64::MAX as u64 || !active {
            return Err(Error::Conflict);
        }
        let alternative:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_user_credentials c JOIN identity_directories d ON d.id=c.identity_directory_id WHERE c.identity_directory_id=$1 AND c.user_id=$2 AND d.passwords_allowed AND NOT d.passkey_required) OR EXISTS(SELECT 1 FROM customer_external_links l JOIN customer_identity_providers p ON (p.identity_directory_id,p.id)=(l.identity_directory_id,l.provider_id) WHERE l.identity_directory_id=$1 AND l.user_id=$2 AND l.id<>$3 AND l.active AND p.enabled AND NOT p.retired AND p.encrypted_secret IS NOT NULL AND l.issuer=p.issuer) OR EXISTS(SELECT 1 FROM customer_passkeys k JOIN identity_directories d ON d.id=k.identity_directory_id WHERE k.identity_directory_id=$1 AND k.user_id=$2 AND k.status='active' AND d.passkeys_allowed AND d.status='active')").bind(directory.as_uuid()).bind(actor.owner).bind(link.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if !alternative {
            return Err(Error::Conflict);
        }
        sqlx::query("UPDATE customer_external_links SET active=false,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(link.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_user_sessions SET revoked=true,revision=revision+1 WHERE identity_directory_id=$1 AND external_link_id=$2 AND NOT revoked").bind(directory.as_uuid()).bind(link.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        federation_audit(
            &mut tx,
            directory,
            IdentityId::from_uuid(provider),
            Some(actor.owner),
            "external.unlinked",
            *link.as_uuid(),
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(())
    }
    async fn enroll_first_password(
        &self,
        directory: IdentityDirectoryId,
        session: &SessionToken,
        password: PasswordHash,
    ) -> Result<(), Error> {
        self.passwords
            .validate_hash(&password)
            .map_err(|_| Error::Invalid)?;
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let scope = IdentityScope::Application {
            directory_id: directory,
        };
        let actor = self
            .identities
            .actor(&mut tx, scope, session, false)
            .await?;
        let (evidence, valid) = crate::session_evidence::evidence(&mut tx, directory, actor.id)
            .await
            .map_err(|_| Error::Unavailable)?;
        if !valid
            || !matches!(
                evidence,
                identity_core_domain::session::AuthenticationEvidence::External { .. }
            )
            || actor.created < jiff::Timestamp::now().as_second() - 300
        {
            return Err(Error::Unauthenticated);
        }
        let allowed: bool = sqlx::query_scalar("SELECT passwords_allowed AND NOT passkey_required FROM identity_directories WHERE id=$1").bind(directory.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if !allowed {
            return Err(Error::Forbidden);
        }
        let count=sqlx::query("INSERT INTO customer_user_credentials(identity_directory_id,user_id,password_hash) VALUES($1,$2,$3) ON CONFLICT(identity_directory_id,user_id) DO NOTHING").bind(directory.as_uuid()).bind(actor.owner).bind(password.expose_secret()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?.rows_affected();
        if count != 1 {
            return Err(Error::Conflict);
        }
        sqlx::query("UPDATE customer_users SET security_revision=security_revision+1,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(actor.owner).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_user_sessions SET revoked=true,revision=revision+1 WHERE identity_directory_id=$1 AND user_id=$2 AND NOT revoked").bind(directory.as_uuid()).bind(actor.owner).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        audit(
            &mut tx,
            scope,
            actor.owner,
            "password.enrolled",
            actor.owner,
            actor.current_revision + 1,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(())
    }
}
/// Creates only a fully validated subject link with composite directory ownership.
async fn insert_link(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    provider: IdentityId,
    user: Uuid,
    link: Uuid,
    claims: &crate::provider_token::Claims,
) -> Result<(), Error> {
    sqlx::query("INSERT INTO customer_external_links(identity_directory_id,id,user_id,provider_id,issuer,subject) VALUES($1,$2,$3,$4,$5,$6)").bind(directory.as_uuid()).bind(link).bind(user).bind(provider.as_uuid()).bind(&claims.iss).bind(&claims.sub).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    Ok(())
}

impl PgFederationStore {
    pub(crate) async fn start_external_mode(
        &self,
        directory: IdentityDirectoryId,
        id: IdentityId,
        link: Option<&SessionToken>,
        hosted: bool,
        passkey_enrollment: Option<PasskeyReauthentication>,
    ) -> Result<ExternalRedirect, Error> {
        if self.ui_origin.is_none() {
            return Err(Error::Unavailable);
        }
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let (policy_revision, _) = policy(&mut tx, directory).await?;
        let provider = provider(&mut tx, directory, id).await?;
        if !provider.enabled
            || provider.encrypted_secret.is_none()
            || provider.custody_backend.as_deref() != Some(self.custody.name())
        {
            return Err(Error::Unauthenticated);
        }
        let scope = IdentityScope::Application {
            directory_id: directory,
        };
        let actor = if let Some(token) = link {
            let actor = self.identities.actor(&mut tx, scope, token, false).await?;
            if actor.created < jiff::Timestamp::now().as_second() - 300 {
                return Err(Error::Unauthenticated);
            }
            Some(actor)
        } else {
            None
        };
        let count:i64=sqlx::query_scalar("SELECT count(*) FROM customer_external_transactions WHERE NOT consumed AND expires_at_seconds>floor(extract(epoch FROM clock_timestamp()))::bigint").fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if count >= 10000 {
            return Err(Error::Unavailable);
        }
        let transaction = IdentityId::from_uuid(Uuid::new_v4());
        let protector = self.identities.protector(scope);
        let state = protector.generate().map_err(|_| Error::Unavailable)?;
        let browser = protector.generate().map_err(|_| Error::Unavailable)?;
        let nonce = protector.generate().map_err(|_| Error::Unavailable)?;
        let verifier = protector.generate().map_err(|_| Error::Unavailable)?;
        let callback = format!(
            "{}/v1/identity-directories/{}/auth/external/{}/callback",
            if hosted {
                self.ui_origin.as_deref().ok_or(Error::Unavailable)?
            } else {
                &self.public_origin
            },
            directory.as_uuid(),
            id.as_uuid()
        );
        let payload = Payload {
            passkey_enrollment,
            callback_uri: Some(callback.clone()),
            hosted,
            nonce: nonce.expose_secret().into(),
            verifier: verifier.expose_secret().into(),
        };
        let envelope = EnvelopeContext {
            token: proof_context(directory, id, TokenPurpose::ExternalState),
            record: transaction,
        };
        let encrypted = self
            .custody
            .seal(
                envelope,
                &serde_json::to_vec(&payload).map_err(|_| Error::Unavailable)?,
            )
            .await
            .map_err(|_| Error::Unavailable)?;
        let state_verifier = protector.derive(
            proof_context(directory, transaction, TokenPurpose::ExternalState),
            &state,
        );
        let browser_verifier = protector.derive(
            proof_context(directory, transaction, TokenPurpose::InteractionCsrf),
            &browser,
        );
        sqlx::query("INSERT INTO customer_external_transactions(identity_directory_id,id,provider_id,provider_revision,policy_revision,state_verifier,browser_verifier,encrypted_payload,custody_backend,linking_user_id,linking_session_id,expires_at_seconds) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)").bind(directory.as_uuid()).bind(transaction.as_uuid()).bind(id.as_uuid()).bind(provider.revision).bind(policy_revision).bind(state_verifier.expose_bytes().as_slice()).bind(browser_verifier.expose_bytes().as_slice()).bind(encrypted).bind(self.custody.name()).bind(actor.as_ref().map(|a|a.owner)).bind(actor.as_ref().map(|a|a.id)).bind(jiff::Timestamp::now().as_second()+300).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        use base64::Engine;
        use sha2::{Digest, Sha256};
        let mut url = self
            .network
            .endpoint(&provider.registration(), &provider.authorization_endpoint)?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &provider.client_id)
            .append_pair("redirect_uri", &callback)
            .append_pair("scope", "openid email profile")
            .append_pair(
                "state",
                &format!("{}.{}", transaction.as_uuid(), state.expose_secret()),
            )
            .append_pair("nonce", &payload.nonce)
            .append_pair(
                "code_challenge",
                &base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(Sha256::digest(payload.verifier.as_bytes())),
            )
            .append_pair("code_challenge_method", "S256");
        if payload.passkey_enrollment.is_some() {
            url.query_pairs_mut()
                .append_pair("max_age", "0")
                .append_pair("prompt", "login");
        }
        federation_audit(
            &mut tx,
            directory,
            id,
            actor.as_ref().map(|a| a.owner),
            "external.started",
            *transaction.as_uuid(),
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(ExternalRedirect {
            authorization_url: url.into(),
            browser_proof: browser.expose_secret().into(),
        })
    }
    async fn finish_external(
        &self,
        input: ExternalCallback<'_>,
        denied: bool,
    ) -> Result<ExternalResult, Error> {
        if input.state.len() > 256
            || (!denied && input.code.is_empty())
            || input.code.len() > 4096
            || input.browser_proof.len() > 256
        {
            return Err(Error::Unauthenticated);
        }
        let (id, secret) = input.state.split_once('.').ok_or(Error::Unauthenticated)?;
        let id = IdentityId::from_uuid(Uuid::parse_str(id).map_err(|_| Error::Unauthenticated)?);
        let secret = SessionToken::new(secret.to_owned()).map_err(|_| Error::Unauthenticated)?;
        let browser = SessionToken::new(input.browser_proof.to_owned())
            .map_err(|_| Error::Unauthenticated)?;
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let row:ExternalRow=sqlx::query_as("SELECT provider_revision,policy_revision,state_verifier,browser_verifier,encrypted_payload,custody_backend,linking_user_id,linking_session_id FROM customer_external_transactions WHERE identity_directory_id=$1 AND id=$2 AND provider_id=$3 AND NOT consumed AND expires_at_seconds>floor(extract(epoch FROM clock_timestamp()))::bigint").bind(input.directory.as_uuid()).bind(id.as_uuid()).bind(input.provider.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::Unauthenticated)?;
        let scope = IdentityScope::Application {
            directory_id: input.directory,
        };
        let protector = self.identities.protector(scope);
        for (value, bytes, purpose) in [
            (&secret, &row.state_verifier, TokenPurpose::ExternalState),
            (
                &browser,
                &row.browser_verifier,
                TokenPurpose::InteractionCsrf,
            ),
        ] {
            let verifier = TokenVerifier::from_bytes(
                bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Unavailable)?,
            );
            if !protector.verify(
                proof_context(input.directory, id, purpose),
                value,
                &verifier,
            ) {
                return Err(Error::Unauthenticated);
            }
        }
        let upstream = provider(&mut tx, input.directory, input.provider).await?;
        if !upstream.enabled
            || upstream.revision != row.provider_revision
            || policy(&mut tx, input.directory).await?.0 != row.policy_revision
            || row.custody_backend != self.custody.name()
        {
            return Err(Error::Unauthenticated);
        }
        if let (Some(user), Some(session)) = (row.linking_user_id, row.linking_session_id) {
            link_session(&mut tx, input.directory, user, session).await?;
        }
        sqlx::query("UPDATE customer_external_transactions SET consumed=true,encrypted_payload=NULL WHERE identity_directory_id=$1 AND id=$2").bind(input.directory.as_uuid()).bind(id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        federation_audit(
            &mut tx,
            input.directory,
            input.provider,
            row.linking_user_id,
            "external.callback_consumed",
            *id.as_uuid(),
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        if denied {
            return Ok(ExternalResult {
                session: None,
                expires_in_seconds: None,
            });
        }
        // One-use consumption commits before remote I/O. Failures require a fresh flow, never callback replay.
        let envelope = EnvelopeContext {
            token: proof_context(input.directory, input.provider, TokenPurpose::ExternalState),
            record: id,
        };
        let plain = self
            .custody
            .open(envelope, &row.encrypted_payload)
            .await
            .map_err(|_| Error::Unavailable)?;
        let payload: Payload = serde_json::from_slice(&plain).map_err(|_| Error::Unavailable)?;
        if upstream.custody_backend.as_deref() != Some(self.custody.name()) {
            return Err(Error::Unavailable);
        }
        let version = IdentityId::from_uuid(upstream.secret_version.ok_or(Error::Unavailable)?);
        let credential = self
            .custody
            .open(
                secret_context(input.directory, input.provider, version),
                upstream
                    .encrypted_secret
                    .as_ref()
                    .ok_or(Error::Unavailable)?,
            )
            .await
            .map_err(|_| Error::Unavailable)?;
        let credential = std::str::from_utf8(&credential).map_err(|_| Error::Unavailable)?;
        let callback = format!(
            "{}/v1/identity-directories/{}/auth/external/{}/callback",
            if payload.hosted {
                self.ui_origin.as_deref().ok_or(Error::Unavailable)?
            } else {
                &self.public_origin
            },
            input.directory.as_uuid(),
            input.provider.as_uuid()
        );
        if payload
            .callback_uri
            .as_ref()
            .is_some_and(|stored| stored != &callback)
        {
            return Err(Error::Unauthenticated);
        }
        let registration = upstream.registration();
        let token_url = self
            .network
            .endpoint(&registration, &upstream.token_endpoint)?;
        let response = self
            .network
            .json(
                &token_url,
                Some(&[
                    ("grant_type", "authorization_code"),
                    ("client_id", &upstream.client_id),
                    ("client_secret", credential),
                    ("code", input.code),
                    ("redirect_uri", &callback),
                    ("code_verifier", &payload.verifier),
                ]),
            )
            .await?;
        let token = response["id_token"]
            .as_str()
            .ok_or(Error::Unauthenticated)?;
        let jwks = self
            .network
            .json(
                &self.network.endpoint(&registration, &upstream.jwks_uri)?,
                None,
            )
            .await?;
        let claims = crate::provider_token::validate(
            token,
            &jwks,
            &upstream.issuer,
            &upstream.client_id,
            &payload.nonce,
        )?;
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let current = provider(&mut tx, input.directory, input.provider).await?;
        let (policy_revision, signup) = policy(&mut tx, input.directory).await?;
        let passkey_required: bool =
            sqlx::query_scalar("SELECT passkey_required FROM identity_directories WHERE id=$1")
                .bind(input.directory.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        if passkey_required && row.linking_user_id.is_none() {
            return Err(Error::Unauthenticated);
        }
        if !current.enabled
            || current.revision != row.provider_revision
            || policy_revision != row.policy_revision
        {
            return Err(Error::Unauthenticated);
        }
        let existing:Option<(Uuid,Uuid,i64,bool)>=sqlx::query_as("SELECT id,user_id,revision,active FROM customer_external_links WHERE identity_directory_id=$1 AND provider_id=$2 AND issuer=$3 AND subject=$4").bind(input.directory.as_uuid()).bind(input.provider.as_uuid()).bind(&claims.iss).bind(&claims.sub).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if let Some(action) = payload.passkey_enrollment {
            // Fresh upstream proof may authorize only this already-linked owner
            // and pending action. It cannot link, JIT-enroll or mint a session.
            let now = jiff::Timestamp::now().as_second();
            if passkey_required
                || row.linking_user_id.is_some()
                || claims
                    .auth_time
                    .is_none_or(|time| time < action.started || time > now + 30 || time < now - 300)
            {
                return Err(Error::Unauthenticated);
            }
            let Some((link, owner, _, true)) = existing else {
                return Err(Error::Unauthenticated);
            };
            if owner != action.owner {
                return Err(Error::Unauthenticated);
            }
            let source:Option<Uuid>=sqlx::query_scalar("SELECT f.source_session_id FROM customer_passkey_flows f JOIN customer_users u ON (u.identity_directory_id,u.id)=(f.identity_directory_id,f.user_id) JOIN identity_directories d ON d.id=f.identity_directory_id JOIN customer_passkey_rp r ON r.singleton WHERE f.identity_directory_id=$1 AND f.id=$2 AND f.user_id=$3 AND f.purpose='enrollment' AND f.phase='reauth_pending' AND f.expires_at_seconds>$4 AND f.issued_at_seconds<=$4 AND f.security_revision=u.security_revision AND f.policy_revision=d.revision AND f.configuration_revision=r.revision AND u.status='active' AND NOT u.passkey_reauthentication_required AND d.status='active' AND d.passkeys_allowed AND NOT EXISTS(SELECT 1 FROM customer_passkeys p WHERE (p.identity_directory_id,p.user_id)=(f.identity_directory_id,f.user_id) AND p.status='active')").bind(input.directory.as_uuid()).bind(action.flow).bind(owner).bind(now).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.flatten();
            let source = source.ok_or(Error::Unauthenticated)?;
            let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_user_sessions s JOIN customer_users u ON (u.identity_directory_id,u.id)=(s.identity_directory_id,s.user_id) WHERE s.identity_directory_id=$1 AND s.id=$2 AND s.user_id=$3 AND NOT s.revoked AND s.security_revision=u.security_revision AND s.issued_at_seconds<=$4 AND s.expires_at_seconds>$4)").bind(input.directory.as_uuid()).bind(source).bind(owner).bind(now).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            if !valid {
                return Err(Error::Unauthenticated);
            }
            crate::session_evidence::validate(&mut tx, input.directory, source)
                .await
                .map_err(|_| Error::Unauthenticated)?;
            sqlx::query("UPDATE customer_passkey_flows SET phase='authorized' WHERE identity_directory_id=$1 AND id=$2 AND phase='reauth_pending'").bind(input.directory.as_uuid()).bind(action.flow).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            federation_audit(
                &mut tx,
                input.directory,
                input.provider,
                Some(owner),
                "passkey.external_enrollment_authorized",
                link,
            )
            .await?;
            tx.commit().await.map_err(|_| Error::Unavailable)?;
            return Ok(ExternalResult {
                session: None,
                expires_in_seconds: None,
            });
        }
        let (user, link, link_revision) = if let (Some(user), Some(session)) =
            (row.linking_user_id, row.linking_session_id)
        {
            link_session(&mut tx, input.directory, user, session).await?;
            if let Some((link, owner, revision, active)) = existing {
                if owner != user {
                    return Err(Error::Conflict);
                }
                if !active {
                    sqlx::query("UPDATE customer_external_links SET active=true,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(input.directory.as_uuid()).bind(link).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
                }
                (user, link, revision + i64::from(!active))
            } else {
                let link = Uuid::new_v4();
                insert_link(
                    &mut tx,
                    input.directory,
                    input.provider,
                    user,
                    link,
                    &claims,
                )
                .await?;
                (user, link, 1)
            }
        } else if let Some((link, user, revision, true)) = existing {
            (user, link, revision)
        } else if existing.is_some() {
            return Err(Error::Unauthenticated);
        } else {
            if signup != "open" || claims.email_verified != Some(true) {
                return Err(Error::Unauthenticated);
            }
            let email = customer_identity_domain::customer::normalize_identifier(
                claims.email.as_deref().ok_or(Error::Unauthenticated)?,
            )
            .map_err(|_| Error::Unauthenticated)?;
            if email.parse::<lettre::Address>().is_err() {
                return Err(Error::Unauthenticated);
            }
            let collision:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_user_identifiers WHERE identity_directory_id=$1 AND normalized_identifier=$2)").bind(input.directory.as_uuid()).bind(&email).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            if collision {
                return Err(Error::Unauthenticated);
            }
            let user = Uuid::new_v4();
            let link = Uuid::new_v4();
            let name = claims
                .name
                .as_deref()
                .filter(|s| !s.trim().is_empty() && s.chars().count() <= 200)
                .unwrap_or("Customer");
            sqlx::query("INSERT INTO customer_users(identity_directory_id,id,display_name,status) VALUES($1,$2,$3,'active')").bind(input.directory.as_uuid()).bind(user).bind(name).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            sqlx::query("INSERT INTO customer_user_identifiers(identity_directory_id,user_id,normalized_identifier,verified) VALUES($1,$2,$3,true)").bind(input.directory.as_uuid()).bind(user).bind(email).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            insert_link(
                &mut tx,
                input.directory,
                input.provider,
                user,
                link,
                &claims,
            )
            .await?;
            (user, link, 1)
        };
        let security:i64=sqlx::query_scalar("SELECT u.security_revision FROM customer_users u JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(u.identity_directory_id,u.id) WHERE u.identity_directory_id=$1 AND u.id=$2 AND u.status='active' AND NOT u.passkey_reauthentication_required AND i.verified").bind(input.directory.as_uuid()).bind(user).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::Unauthenticated)?;
        let session = if row.linking_user_id.is_none() {
            let session = Uuid::new_v4();
            let secret = protector.generate().map_err(|_| Error::Unavailable)?;
            let verifier = protector.derive(context(scope, user), &secret);
            let now = jiff::Timestamp::now().as_second();
            sqlx::query("INSERT INTO customer_user_sessions(identity_directory_id,id,user_id,token_verifier,security_revision,issued_at_seconds,expires_at_seconds,external_provider_id,external_link_id,provider_revision,link_revision,policy_revision) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)").bind(input.directory.as_uuid()).bind(session).bind(user).bind(verifier.expose_bytes().as_slice()).bind(security).bind(now).bind(now+3600).bind(input.provider.as_uuid()).bind(link).bind(current.revision).bind(link_revision).bind(policy_revision).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            Some(format!("{session}.{}", secret.expose_secret()))
        } else {
            None
        };
        federation_audit(
            &mut tx,
            input.directory,
            input.provider,
            Some(user),
            if session.is_some() {
                "external.authenticated"
            } else {
                "external.linked"
            },
            link,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(ExternalResult {
            expires_in_seconds: session.as_ref().map(|_| 3600),
            session,
        })
    }
}
