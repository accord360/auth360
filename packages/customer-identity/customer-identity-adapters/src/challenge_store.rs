//! Atomic customer challenges with encrypted durable delivery, independent of SMTP.
use crate::{
    directory_store::{authorize_directory, directory_audit},
    identity_store::{PgIdentityStore, audit},
};
use customer_identity_application::{
    administration::{AdministrationError as Error, AdministratorContext},
    challenge::{ChallengeReceipt, CompleteChallenge, CustomerChallenges},
};
use customer_identity_domain::challenge::ChallengePurpose;
use identity_core_adapters::{opaque_token::HmacTokenProtector, password::Argon2PasswordVerifier};
use identity_core_application::{
    ports::{
        envelope::{EnvelopeContext, SecretEnvelope},
        opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose, TokenVerifier},
    },
    session::token::SessionToken,
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

/// Constructor-injected custody; local development and future KMS share one port.
pub struct PgChallengeStore<E> {
    /// Shared serialized security transactions.
    pub(crate) identities: PgIdentityStore,
    /// Dedicated challenge key, distinct from both session keys at composition.
    pub(crate) protector: HmacTokenProtector,
    /// Explicitly chosen recoverable-secret custody.
    pub(crate) envelope: E,
    /// Existing bounded crypto profile validator; hashing occurs before completion.
    passwords: Arc<Argon2PasswordVerifier>,
}
impl<E: SecretEnvelope> PgChallengeStore<E> {
    /// Enforces the configured exact bounded hash profile before persistence.
    pub(crate) fn validate_password(
        &self,
        hash: &identity_core_application::authentication::input::PasswordHash,
    ) -> Result<(), Error> {
        self.passwords
            .validate_hash(hash)
            .map_err(|_| Error::Invalid)
    }
    /// Composition must supply a dedicated challenge key and explicit custody, with no fallback.
    pub fn new(
        identities: PgIdentityStore,
        challenge_key: &[u8; 32],
        envelope: E,
        passwords: Arc<Argon2PasswordVerifier>,
    ) -> Self {
        Self {
            identities,
            protector: HmacTokenProtector::new(challenge_key),
            envelope,
            passwords,
        }
    }
}
/// Shared transactional enqueue used by both authenticated invitations and public signup.
impl<E: SecretEnvelope> PgChallengeStore<E> {
    /// Creates a verifier and encrypted payload without committing the caller's transaction.
    pub(crate) async fn enqueue(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        directory: IdentityDirectoryId,
        user: IdentityId,
        purpose: ChallengePurpose,
        security: i64,
        recipient: String,
    ) -> Result<ChallengeReceipt, Error> {
        let id = IdentityId::from_uuid(Uuid::new_v4());
        let context = challenge_context(directory, user, purpose, id);
        let secret = self.protector.generate().map_err(|_| Error::Unavailable)?;
        let verifier = self.protector.derive(context.token, &secret);
        let payload = serde_json::to_vec(&ChallengeDelivery {
            recipient,
            token: format!("{}.{}", id.as_uuid(), secret.expose_secret()),
            purpose: purpose.as_str().into(),
        })
        .map_err(|_| Error::Unavailable)?;
        let ciphertext = self
            .envelope
            .seal(context, &payload)
            .await
            .map_err(|_| Error::Unavailable)?;
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut **tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        let expires = now + purpose.lifetime_seconds();
        sqlx::query("UPDATE customer_user_challenges SET consumed=true,revision=revision+1 WHERE identity_directory_id=$1 AND user_id=$2 AND (purpose=$3 OR ($3 IN ('activation','verification') AND purpose IN ('activation','verification'))) AND NOT consumed").bind(directory.as_uuid()).bind(user.as_uuid()).bind(purpose.as_str()).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_delivery_outbox SET encrypted_payload=NULL,status='expired',lease_id=NULL,lease_expires_at_seconds=NULL,revision=revision+1 WHERE identity_directory_id=$1 AND user_id=$2 AND (purpose=$3 OR ($3 IN ('activation','verification') AND purpose IN ('activation','verification'))) AND status IN ('pending','leased')").bind(directory.as_uuid()).bind(user.as_uuid()).bind(purpose.as_str()).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("INSERT INTO customer_user_challenges(identity_directory_id,id,user_id,purpose,token_verifier,security_revision,expires_at_seconds) VALUES($1,$2,$3,$4,$5,$6,$7)").bind(directory.as_uuid()).bind(id.as_uuid()).bind(user.as_uuid()).bind(purpose.as_str()).bind(verifier.expose_bytes().as_slice()).bind(security).bind(expires).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("INSERT INTO customer_delivery_outbox(identity_directory_id,id,user_id,purpose,encrypted_payload,available_at_seconds,expires_at_seconds) VALUES($1,$2,$3,$4,$5,$6,$7)").bind(directory.as_uuid()).bind(id.as_uuid()).bind(user.as_uuid()).bind(purpose.as_str()).bind(ciphertext).bind(now).bind(expires).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
        Ok(ChallengeReceipt {
            id,
            expires_at_seconds: expires,
        })
    }
}
/// Transient mail material is serialized only inside an authenticated encrypted envelope.
/// It is never an HTTP response or an operational diagnostic.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeDelivery {
    /// Delivery recipient from the stored account, never from a completion request.
    pub recipient: String,
    /// Selector plus independent bearer, to be encoded into the configured UI link by delivery.
    pub token: String,
    /// Allowlisted delivery template purpose.
    pub purpose: String,
}
/// Builds an unambiguous context from trusted persisted owner and purpose.
pub fn challenge_context(
    directory: IdentityDirectoryId,
    user: IdentityId,
    purpose: ChallengePurpose,
    id: IdentityId,
) -> EnvelopeContext {
    EnvelopeContext {
        token: TokenContext {
            scope: IdentityScope::Application {
                directory_id: directory,
            },
            subject: user,
            purpose: match purpose {
                ChallengePurpose::Activation => TokenPurpose::Activation,
                ChallengePurpose::Verification => TokenPurpose::Verification,
                ChallengePurpose::Recovery => TokenPurpose::Recovery,
                ChallengePurpose::Invitation => TokenPurpose::Invitation,
                ChallengePurpose::PasskeySignup => TokenPurpose::PasskeySignup,
                ChallengePurpose::PasskeyRecovery => TokenPurpose::PasskeyRecovery,
            },
        },
        record: id,
    }
}
/// Challenge persistence projection intentionally has no Debug implementation.
#[derive(sqlx::FromRow)]
struct ChallengeRow {
    /// Directory-local owning customer.
    user_id: Uuid,
    /// Derived MAC, not the raw bearer.
    token_verifier: Vec<u8>,
    /// Security revision at issuance.
    security_revision: i64,
    /// Database expiration.
    expires_at_seconds: i64,
    /// One-use or resend invalidation flag.
    consumed: bool,
}
impl<E: SecretEnvelope> CustomerChallenges for PgChallengeStore<E> {
    /// Resend invalidates older same-purpose proofs and erases their delivery payloads atomically.
    async fn issue(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        user: IdentityId,
        revision: u64,
        purpose: ChallengePurpose,
    ) -> Result<ChallengeReceipt, Error> {
        if revision == 0 || revision > i64::MAX as u64 {
            return Err(Error::Invalid);
        }
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "users.write").await?;
        let row:Option<(String,String,bool,i64,i64,String,String)>=sqlx::query_as("SELECT i.normalized_identifier,u.status,i.verified,u.revision,u.security_revision,d.status,d.signup_policy FROM customer_users u JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(u.identity_directory_id,u.id) JOIN identity_directories d ON d.id=u.identity_directory_id WHERE u.identity_directory_id=$1 AND u.id=$2")
            .bind(directory.as_uuid()).bind(user.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let (recipient, status, verified, current, security, directory_status, policy) =
            row.ok_or(Error::NotFound)?;
        if current != revision as i64 {
            return Err(Error::Conflict);
        }
        if directory_status != "active" || status == "suspended" {
            return Err(Error::Forbidden);
        }
        if purpose == ChallengePurpose::Activation && policy != "open" {
            return Err(Error::Conflict);
        }
        match purpose {
            ChallengePurpose::Activation | ChallengePurpose::Invitation if status != "pending" => {
                return Err(Error::Conflict);
            }
            ChallengePurpose::Recovery if status != "active" || !verified => {
                return Err(Error::Conflict);
            }
            ChallengePurpose::Verification if verified => return Err(Error::Conflict),
            _ => {}
        }
        let receipt = self
            .enqueue(&mut tx, directory, user, purpose, security, recipient)
            .await?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "customer.challenge_issued",
            *user.as_uuid(),
            current,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(receipt)
    }
    /// Single-use proof and account/credential/session/audit changes commit as one transaction.
    async fn complete(&self, input: CompleteChallenge) -> Result<(), Error> {
        // Passkey email proofs require their dedicated restricted-flow transaction;
        // generic email verification/password recovery cannot consume them as authority.
        if matches!(
            input.purpose,
            ChallengePurpose::PasskeySignup | ChallengePurpose::PasskeyRecovery
        ) {
            return Err(Error::Unauthenticated);
        }
        match (&input.password, input.purpose) {
            (None, ChallengePurpose::Verification | ChallengePurpose::Activation) => {}
            (Some(hash), purpose) if purpose != ChallengePurpose::Verification => self
                .passwords
                .validate_hash(hash)
                .map_err(|_| Error::Invalid)?,
            _ => return Err(Error::Invalid),
        }
        let (selector, secret) = input
            .token
            .expose_secret()
            .split_once('.')
            .ok_or(Error::Unauthenticated)?;
        let id =
            IdentityId::from_uuid(Uuid::parse_str(selector).map_err(|_| Error::Unauthenticated)?);
        let secret = SessionToken::new(secret.to_string()).map_err(|_| Error::Unauthenticated)?;
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let challenge=sqlx::query_as::<_,ChallengeRow>("SELECT user_id,token_verifier,security_revision,expires_at_seconds,consumed FROM customer_user_challenges WHERE identity_directory_id=$1 AND id=$2 AND purpose=$3").bind(input.directory.as_uuid()).bind(id.as_uuid()).bind(input.purpose.as_str()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::Unauthenticated)?;
        let user = IdentityId::from_uuid(challenge.user_id);
        let context = challenge_context(input.directory, user, input.purpose, id);
        let verifier = TokenVerifier::from_bytes(
            challenge
                .token_verifier
                .try_into()
                .map_err(|_| Error::Unavailable)?,
        );
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        if challenge.consumed
            || challenge.expires_at_seconds <= now
            || !self.protector.verify(context.token, &secret, &verifier)
        {
            return Err(Error::Unauthenticated);
        }
        let (status,verified,security,revision,directory_status,policy):(String,bool,i64,i64,String,String)=sqlx::query_as("SELECT u.status,i.verified,u.security_revision,u.revision,d.status,d.signup_policy FROM customer_users u JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(u.identity_directory_id,u.id) JOIN identity_directories d ON d.id=u.identity_directory_id WHERE u.identity_directory_id=$1 AND u.id=$2").bind(input.directory.as_uuid()).bind(user.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if directory_status != "active"
            || status == "suspended"
            || security != challenge.security_revision
        {
            return Err(Error::Unauthenticated);
        }
        if status == "pending"
            && matches!(
                input.purpose,
                ChallengePurpose::Activation | ChallengePurpose::Verification
            )
            && policy != "open"
        {
            return Err(Error::Unauthenticated);
        }
        if input.password.is_some()
            || (status == "pending" && input.purpose == ChallengePurpose::Verification)
            || matches!(
                input.purpose,
                ChallengePurpose::Activation | ChallengePurpose::Recovery
            )
        {
            let permitted: bool = sqlx::query_scalar("SELECT passwords_allowed AND NOT passkey_required FROM identity_directories WHERE id=$1")
                .bind(input.directory.as_uuid()).fetch_one(&mut *tx).await.map_err(|_| Error::Unavailable)?;
            if !permitted {
                return Err(Error::Unauthenticated);
            }
        }
        if input.purpose == ChallengePurpose::Recovery {
            // Email-only password reset must not create a hidden fallback on an
            // account established with passkeys and no password. Recheck inside
            // the same security transaction even if an old proof was queued.
            let passkey_only:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_passkeys WHERE identity_directory_id=$1 AND user_id=$2 AND status='active') AND NOT EXISTS(SELECT 1 FROM customer_user_credentials WHERE identity_directory_id=$1 AND user_id=$2)").bind(input.directory.as_uuid()).bind(user.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            if passkey_only {
                return Err(Error::Unauthenticated);
            }
        }
        if input.password.is_none() && input.purpose == ChallengePurpose::Activation {
            let enrolled:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_user_credentials WHERE identity_directory_id=$1 AND user_id=$2)").bind(input.directory.as_uuid()).bind(user.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            if !enrolled {
                return Err(Error::Invalid);
            }
        }
        match input.purpose {
            ChallengePurpose::Activation | ChallengePurpose::Invitation if status != "pending" => {
                return Err(Error::Unauthenticated);
            }
            ChallengePurpose::Recovery if status != "active" || !verified => {
                return Err(Error::Unauthenticated);
            }
            ChallengePurpose::Verification if verified => return Err(Error::Unauthenticated),
            _ => {}
        }
        if let Some(password) = input.password {
            sqlx::query("INSERT INTO customer_user_credentials(identity_directory_id,user_id,password_hash) VALUES($1,$2,$3) ON CONFLICT(identity_directory_id,user_id) DO UPDATE SET password_hash=EXCLUDED.password_hash,revision=customer_user_credentials.revision+1").bind(input.directory.as_uuid()).bind(user.as_uuid()).bind(password.expose_secret()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        }
        sqlx::query("UPDATE customer_user_identifiers SET verified=true WHERE identity_directory_id=$1 AND user_id=$2").bind(input.directory.as_uuid()).bind(user.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        // Verification alone cannot make a credential-less pending customer active.
        sqlx::query("UPDATE customer_users u SET status=CASE WHEN EXISTS(SELECT 1 FROM customer_user_credentials c WHERE c.identity_directory_id=u.identity_directory_id AND c.user_id=u.id) THEN 'active' ELSE u.status END,security_revision=security_revision+1,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(input.directory.as_uuid()).bind(user.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_user_sessions SET revoked=true,revision=revision+1 WHERE identity_directory_id=$1 AND user_id=$2 AND NOT revoked").bind(input.directory.as_uuid()).bind(user.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_user_challenges SET consumed=true,revision=revision+1 WHERE identity_directory_id=$1 AND user_id=$2 AND NOT consumed").bind(input.directory.as_uuid()).bind(user.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_delivery_outbox SET encrypted_payload=NULL,status='expired',lease_id=NULL,lease_expires_at_seconds=NULL,revision=revision+1 WHERE identity_directory_id=$1 AND user_id=$2 AND status IN ('pending','leased')").bind(input.directory.as_uuid()).bind(user.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        audit(
            &mut tx,
            context.token.scope,
            *user.as_uuid(),
            "challenge.completed",
            *id.as_uuid(),
            revision + 1,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(())
    }
}
