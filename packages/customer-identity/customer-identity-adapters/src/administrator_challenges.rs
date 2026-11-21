//! Management-only invitation/recovery proofs and encrypted durable notification.
use crate::{
    administrator_store::admin_audit,
    challenge_store::PgChallengeStore,
    directory_store::validate_administrator,
    notification_store::{enqueue, notification_context},
};
use customer_identity_application::{
    administration::{AdministrationError as Error, AdministratorContext},
    administrator::{AdministratorChallenges, AdministratorInvitation},
    delivery::DeliveryPurpose,
};
use customer_identity_domain::customer::normalize_identifier;
use identity_core_application::{
    authentication::input::PasswordHash,
    ports::{
        envelope::SecretEnvelope,
        opaque_token::{OpaqueTokenProtector, TokenVerifier},
    },
    session::token::SessionToken,
};
use identity_core_domain::identity::{IdentityId, IdentityScope};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
impl<E: SecretEnvelope> PgChallengeStore<E> {
    /// Replaces old proofs and encrypted delivery material in the caller's transaction.
    async fn admin_notification(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        administrator: Uuid,
        identifier: String,
        security: i64,
        purpose: DeliveryPurpose,
    ) -> Result<AdministratorInvitation, Error> {
        let id = IdentityId::from_uuid(Uuid::new_v4());
        let subject = IdentityId::from_uuid(administrator);
        let context = notification_context(IdentityScope::Management, subject, purpose, id);
        let prepared = self
            .prepare_notification(context, purpose, identifier)
            .await?;
        let expires = jiff::Timestamp::now().as_second() + 3600;
        sqlx::query("UPDATE customer_administrator_challenges SET consumed=true,revision=revision+1 WHERE administrator_id=$1 AND purpose=$2 AND NOT consumed").bind(administrator).bind(purpose.as_str()).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_notification_outbox SET encrypted_payload=NULL,status='expired',lease_id=NULL,lease_expires_at_seconds=NULL,revision=revision+1 WHERE administrator_id=$1 AND purpose=$2 AND status IN ('pending','leased')").bind(administrator).bind(purpose.as_str()).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("INSERT INTO customer_administrator_challenges(id,administrator_id,purpose,token_verifier,security_revision,expires_at_seconds) VALUES($1,$2,$3,$4,$5,$6)").bind(id.as_uuid()).bind(administrator).bind(purpose.as_str()).bind(prepared.verifier.expose_bytes().as_slice()).bind(security).bind(expires).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
        enqueue(tx, context, purpose, prepared.payload, expires).await?;
        Ok(AdministratorInvitation {
            administrator: subject,
            id,
            expires_at_seconds: expires,
        })
    }
}
impl<E: SecretEnvelope> AdministratorChallenges for PgChallengeStore<E> {
    async fn invite_administrator(
        &self,
        actor: AdministratorContext,
        identifier: String,
        display_name: String,
    ) -> Result<AdministratorInvitation, Error> {
        let identifier = normalize_identifier(&identifier).map_err(|_| Error::Invalid)?;
        if identifier.parse::<lettre::Address>().is_err()
            || display_name.trim().is_empty()
            || display_name.chars().count() > 200
        {
            return Err(Error::Invalid);
        }
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        if !validate_administrator(&mut tx, actor).await? {
            return Err(Error::Forbidden);
        }
        let existing:Option<(Uuid,String,i64)>=sqlx::query_as("SELECT id,status,security_revision FROM customer_administrators WHERE normalized_identifier=$1").bind(&identifier).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let (id, security) = if let Some((id, status, security)) = existing {
            if status != "pending" {
                return Err(Error::Conflict);
            }
            (id, security)
        } else {
            let id = Uuid::new_v4();
            sqlx::query("INSERT INTO customer_administrators(id,normalized_identifier,display_name,status,must_rotate_credential) VALUES($1,$2,$3,'pending',false)").bind(id).bind(&identifier).bind(display_name).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            (id, 1)
        };
        let receipt = self
            .admin_notification(
                &mut tx,
                id,
                identifier,
                security,
                DeliveryPurpose::AdministratorInvitation,
            )
            .await?;
        admin_audit(&mut tx, Some(actor), "administrator.invited", id, security).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(receipt)
    }
    async fn recover_administrator(&self, identifier: String) -> Result<(), Error> {
        let Ok(identifier) = normalize_identifier(&identifier) else {
            return Ok(());
        };
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let row:Option<(Uuid,i64)>=sqlx::query_as("SELECT id,security_revision FROM customer_administrators WHERE normalized_identifier=$1 AND status='active'").bind(&identifier).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if let Some((id, security)) = row {
            // Bound mail amplification independently of source-based HTTP admission.
            let recent:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_administrator_challenges WHERE administrator_id=$1 AND purpose='administrator_recovery' AND created_at>clock_timestamp()-interval '60 seconds')").bind(id).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            if !recent {
                self.admin_notification(
                    &mut tx,
                    id,
                    identifier,
                    security,
                    DeliveryPurpose::AdministratorRecovery,
                )
                .await?;
                sqlx::query("INSERT INTO customer_administration_audit(id,actor_kind,action,target_id,revision) VALUES($1,'public','administrator.recovery_requested',$2,$3)").bind(Uuid::new_v4()).bind(id).bind(security).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            }
        }
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(())
    }
    async fn complete_administrator_challenge(
        &self,
        token: &SessionToken,
        invitation: bool,
        password: PasswordHash,
    ) -> Result<(), Error> {
        self.validate_password(&password)?;
        let (selector, secret) = token
            .expose_secret()
            .split_once('.')
            .ok_or(Error::Unauthenticated)?;
        let id =
            IdentityId::from_uuid(Uuid::parse_str(selector).map_err(|_| Error::Unauthenticated)?);
        let secret = SessionToken::new(secret.to_owned()).map_err(|_| Error::Unauthenticated)?;
        let purpose = if invitation {
            DeliveryPurpose::AdministratorInvitation
        } else {
            DeliveryPurpose::AdministratorRecovery
        };
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let row:Option<(Uuid,Vec<u8>,i64)>=sqlx::query_as("SELECT c.administrator_id,c.token_verifier,c.security_revision FROM customer_administrator_challenges c JOIN customer_administrators a ON a.id=c.administrator_id WHERE c.id=$1 AND c.purpose=$2 AND NOT c.consumed AND c.expires_at_seconds>floor(extract(epoch FROM clock_timestamp()))::bigint AND c.security_revision=a.security_revision AND a.status=$3").bind(id.as_uuid()).bind(purpose.as_str()).bind(if invitation{"pending"}else{"active"}).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let (administrator, verifier, security) = row.ok_or(Error::Unauthenticated)?;
        let context = notification_context(
            IdentityScope::Management,
            IdentityId::from_uuid(administrator),
            purpose,
            id,
        );
        let verifier =
            TokenVerifier::from_bytes(verifier.try_into().map_err(|_| Error::Unavailable)?);
        if !self.protector.verify(context.token, &secret, &verifier) {
            return Err(Error::Unauthenticated);
        }
        sqlx::query("INSERT INTO customer_administrator_credentials(administrator_id,password_hash,revision) VALUES($1,$2,1) ON CONFLICT(administrator_id) DO UPDATE SET password_hash=EXCLUDED.password_hash,revision=customer_administrator_credentials.revision+1").bind(administrator).bind(password.expose_secret()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_administrators SET status='active',must_rotate_credential=false,security_revision=security_revision+1,revision=revision+1 WHERE id=$1").bind(administrator).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_administrator_sessions SET revoked=true,revision=revision+1 WHERE administrator_id=$1 AND NOT revoked").bind(administrator).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_administrator_challenges SET consumed=true,revision=revision+1 WHERE administrator_id=$1 AND NOT consumed").bind(administrator).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_notification_outbox SET status='expired',encrypted_payload=NULL,lease_id=NULL,lease_expires_at_seconds=NULL,revision=revision+1 WHERE administrator_id=$1 AND status IN ('pending','leased')").bind(administrator).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        // The consumed management proof attributes the action to its subject, without inventing a session.
        sqlx::query("INSERT INTO customer_administration_audit(id,administrator_id,actor_kind,action,target_id,revision) VALUES($1,$2,'administrator',$3,$2,$4)").bind(Uuid::new_v4()).bind(administrator).bind(if invitation{"administrator.invitation_accepted"}else{"administrator.recovered"}).bind(security+1).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(())
    }
}
