//! Account/challenge/outbox enrollment transactions with non-disclosing public starts.
use crate::{
    challenge_store::PgChallengeStore,
    directory_store::{authorize_directory, directory_audit},
    identity_store::audit,
};
use customer_identity_application::{
    administration::{AdministrationError as Error, AdministratorContext},
    enrollment::{CustomerEnrollment, CustomerInvitation, SignupCustomer},
};
use customer_identity_domain::{
    challenge::ChallengePurpose,
    customer::{normalize_identifier, validate_display_name},
};
use identity_core_application::ports::envelope::SecretEnvelope;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
use uuid::Uuid;

/// Creates a pending customer and unverified identifier inside an existing security transaction.
async fn pending(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    directory: IdentityDirectoryId,
    identifier: &str,
    name: &str,
) -> Result<IdentityId, Error> {
    let user = IdentityId::from_uuid(Uuid::new_v4());
    sqlx::query("INSERT INTO customer_users(identity_directory_id,id,display_name,status) VALUES($1,$2,$3,'pending')").bind(directory.as_uuid()).bind(user.as_uuid()).bind(name).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    sqlx::query("INSERT INTO customer_user_identifiers(identity_directory_id,user_id,normalized_identifier) VALUES($1,$2,$3)").bind(directory.as_uuid()).bind(user.as_uuid()).bind(identifier).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    Ok(user)
}
impl<E: SecretEnvelope> CustomerEnrollment for PgChallengeStore<E> {
    /// A disallowed or duplicate signup never overwrites an identity, hash or existing challenge.
    async fn signup(&self, input: SignupCustomer) -> Result<(), Error> {
        let identifier = normalize_identifier(&input.identifier).map_err(|_| Error::Invalid)?;
        validate_display_name(&input.display_name).map_err(|_| Error::Invalid)?;
        self.validate_password(&input.password)?;
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let allowed:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM identity_directories WHERE id=$1 AND status='active' AND signup_policy='open' AND passwords_allowed AND NOT passkey_required)").bind(input.directory.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_user_identifiers WHERE identity_directory_id=$1 AND normalized_identifier=$2)").bind(input.directory.as_uuid()).bind(&identifier).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if !allowed || exists {
            tx.commit().await.map_err(|_| Error::Unavailable)?;
            return Ok(());
        }
        let user = pending(&mut tx, input.directory, &identifier, &input.display_name).await?;
        sqlx::query("INSERT INTO customer_user_credentials(identity_directory_id,user_id,password_hash) VALUES($1,$2,$3)").bind(input.directory.as_uuid()).bind(user.as_uuid()).bind(input.password.expose_secret()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        self.enqueue(
            &mut tx,
            input.directory,
            user,
            ChallengePurpose::Activation,
            1,
            identifier,
        )
        .await?;
        audit(
            &mut tx,
            IdentityScope::Application {
                directory_id: input.directory,
            },
            *user.as_uuid(),
            "signup.requested",
            *user.as_uuid(),
            1,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(())
    }
    /// Explicit users.write authority can invite under closed or invite-only signup policies.
    async fn invite(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        identifier: String,
        display_name: String,
    ) -> Result<CustomerInvitation, Error> {
        let identifier = normalize_identifier(&identifier).map_err(|_| Error::Invalid)?;
        validate_display_name(&display_name).map_err(|_| Error::Invalid)?;
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "users.write").await?;
        let status: Option<String> =
            sqlx::query_scalar("SELECT status FROM identity_directories WHERE id=$1")
                .bind(directory.as_uuid())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        match status.as_deref() {
            None => return Err(Error::NotFound),
            Some("active") => {}
            _ => return Err(Error::Conflict),
        }
        let existing:Option<(Uuid,String,i64,i64)>=sqlx::query_as("SELECT u.id,u.status,u.security_revision,u.revision FROM customer_users u JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(u.identity_directory_id,u.id) WHERE i.identity_directory_id=$1 AND i.normalized_identifier=$2").bind(directory.as_uuid()).bind(&identifier).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let (user, security, revision) = match existing {
            Some((id, status, security, revision)) if status == "pending" => {
                (IdentityId::from_uuid(id), security, revision)
            }
            Some(_) => return Err(Error::Conflict),
            None => (
                pending(&mut tx, directory, &identifier, &display_name).await?,
                1,
                1,
            ),
        };
        let challenge = self
            .enqueue(
                &mut tx,
                directory,
                user,
                ChallengePurpose::Invitation,
                security,
                identifier,
            )
            .await?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "customer.invited",
            *user.as_uuid(),
            revision,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(CustomerInvitation { user, challenge })
    }
    /// Unknown, ineligible and disallowed recipients all receive the same successful outcome.
    async fn resend(
        &self,
        directory: IdentityDirectoryId,
        identifier: String,
        recovery: bool,
    ) -> Result<(), Error> {
        let identifier = normalize_identifier(&identifier).map_err(|_| Error::Invalid)?;
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let row:Option<(Uuid,String,bool,i64,i64,String)>=sqlx::query_as("SELECT u.id,u.status,i.verified,u.security_revision,u.revision,d.signup_policy FROM customer_users u JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(u.identity_directory_id,u.id) JOIN identity_directories d ON d.id=u.identity_directory_id WHERE i.identity_directory_id=$1 AND i.normalized_identifier=$2 AND d.status='active'").bind(directory.as_uuid()).bind(&identifier).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if let Some((id, status, verified, security, revision, policy)) = row {
            let passkey_only:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_passkeys WHERE identity_directory_id=$1 AND user_id=$2 AND status='active') AND NOT EXISTS(SELECT 1 FROM customer_user_credentials WHERE identity_directory_id=$1 AND user_id=$2)").bind(directory.as_uuid()).bind(id).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            let passwords_allowed: bool = sqlx::query_scalar("SELECT passwords_allowed AND NOT passkey_required FROM identity_directories WHERE id=$1").bind(directory.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            let purpose = if recovery && status == "active" && verified && passwords_allowed {
                if passkey_only {
                    None
                } else {
                    Some(ChallengePurpose::Recovery)
                }
            } else if !recovery && status == "pending" && policy == "open" {
                Some(ChallengePurpose::Verification)
            } else {
                None
            };
            if let Some(purpose) = purpose {
                let user = IdentityId::from_uuid(id);
                self.enqueue(&mut tx, directory, user, purpose, security, identifier)
                    .await?;
                audit(
                    &mut tx,
                    IdentityScope::Application {
                        directory_id: directory,
                    },
                    id,
                    "challenge.requested",
                    id,
                    revision,
                )
                .await
                .map_err(|_| Error::Unavailable)?;
            }
        }
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(())
    }
}
