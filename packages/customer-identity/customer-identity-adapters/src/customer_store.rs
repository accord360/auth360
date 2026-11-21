//! Transactional customer administration with exact-directory authority and audit.
use crate::{
    directory_store::{authorize_directory, directory_audit},
    identity_store::PgIdentityStore,
};
use customer_identity_application::{
    administration::{AdministrationError as Error, AdministratorContext},
    customer::{Customer, CustomerAdministration, CustomerMutation},
};
use customer_identity_domain::customer::{
    CustomerStatus, normalize_identifier, validate_display_name,
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Database projection excludes all credential and session material.
#[derive(sqlx::FromRow)]
struct CustomerRow {
    /// Directory-local identifier.
    id: Uuid,
    /// Owning directory.
    identity_directory_id: Uuid,
    /// Display-only profile.
    display_name: String,
    /// Canonical login identifier.
    normalized_identifier: String,
    /// Whether challenge consumption proved ownership.
    verified: bool,
    /// Checked database lifecycle value.
    status: String,
    /// Optimistic revision.
    revision: i64,
}
impl CustomerRow {
    /// Rejects unsupported persisted states instead of granting eligibility.
    fn domain(self) -> Result<Customer, Error> {
        Ok(Customer {
            id: IdentityId::from_uuid(self.id),
            directory: IdentityDirectoryId::from_uuid(self.identity_directory_id),
            display_name: self.display_name,
            identifier: self.normalized_identifier,
            verified: self.verified,
            status: match self.status.as_str() {
                "pending" => CustomerStatus::Pending,
                "active" => CustomerStatus::Active,
                "suspended" => CustomerStatus::Suspended,
                _ => return Err(Error::Unavailable),
            },
            revision: self.revision as u64,
        })
    }
}
/// Reads only within the already authorized directory and current transaction.
async fn load(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    id: IdentityId,
) -> Result<Customer, Error> {
    sqlx::query_as::<_,CustomerRow>("SELECT u.id,u.identity_directory_id,u.display_name,u.status,u.revision,i.normalized_identifier,i.verified FROM customer_users u JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(u.identity_directory_id,u.id) WHERE u.identity_directory_id=$1 AND u.id=$2")
        .bind(directory.as_uuid()).bind(id.as_uuid()).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)?.domain()
}
/// Requires a known directory; terminal retirement forbids account mutations.
async fn directory_state(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    mutation: bool,
) -> Result<(), Error> {
    let status: String = sqlx::query_scalar("SELECT status FROM identity_directories WHERE id=$1")
        .bind(directory.as_uuid())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::NotFound)?;
    if mutation && status == "retired" {
        return Err(Error::Conflict);
    }
    Ok(())
}
impl CustomerAdministration for PgIdentityStore {
    /// Pending creation and identifier reservation commit together with administrator audit.
    async fn create(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        identifier: String,
        display_name: String,
    ) -> Result<Customer, Error> {
        let identifier = normalize_identifier(&identifier).map_err(|_| Error::Invalid)?;
        validate_display_name(&display_name).map_err(|_| Error::Invalid)?;
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "users.write").await?;
        directory_state(&mut tx, directory, true).await?;
        let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_user_identifiers WHERE identity_directory_id=$1 AND normalized_identifier=$2)").bind(directory.as_uuid()).bind(&identifier).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if exists {
            return Err(Error::Conflict);
        }
        let id = IdentityId::from_uuid(Uuid::new_v4());
        sqlx::query("INSERT INTO customer_users(identity_directory_id,id,display_name,status) VALUES($1,$2,$3,'pending')").bind(directory.as_uuid()).bind(id.as_uuid()).bind(display_name).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("INSERT INTO customer_user_identifiers(identity_directory_id,user_id,normalized_identifier) VALUES($1,$2,$3)").bind(directory.as_uuid()).bind(id.as_uuid()).bind(identifier).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "customer.created",
            *id.as_uuid(),
            1,
        )
        .await?;
        let value = load(&mut tx, directory, id).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(value)
    }
    /// Non-disclosing lookup follows current permission checks.
    async fn read(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
    ) -> Result<Customer, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "users.read").await?;
        directory_state(&mut tx, directory, false).await?;
        let value = load(&mut tx, directory, id).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(value)
    }
    /// Authorization and scoping precede bounded keyset pagination.
    async fn list(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> Result<Vec<Customer>, Error> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "users.read").await?;
        directory_state(&mut tx, directory, false).await?;
        let rows = sqlx::query_as::<_,CustomerRow>("SELECT u.id,u.identity_directory_id,u.display_name,u.status,u.revision,i.normalized_identifier,i.verified FROM customer_users u JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(u.identity_directory_id,u.id) WHERE u.identity_directory_id=$1 AND ($2::uuid IS NULL OR u.id>$2) ORDER BY u.id LIMIT $3")
            .bind(directory.as_uuid()).bind(after.map(|id|*id.as_uuid())).bind(limit as i64).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let values = rows
            .into_iter()
            .map(CustomerRow::domain)
            .collect::<Result<Vec<_>, _>>()?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(values)
    }
    /// Lifecycle and security revision changes serialize with session issuance.
    async fn mutate(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
        mutation: CustomerMutation,
    ) -> Result<Customer, Error> {
        if revision == 0 || revision >= i64::MAX as u64 {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "users.write").await?;
        directory_state(&mut tx, directory, true).await?;
        let mut customer = load(&mut tx, directory, id).await?;
        if customer.revision != revision {
            return Err(Error::Conflict);
        }
        let (action, invalidate) = match mutation {
            CustomerMutation::Rename(name) => {
                validate_display_name(&name).map_err(|_| Error::Invalid)?;
                customer.display_name = name;
                ("customer.updated", false)
            }
            CustomerMutation::Suspend => {
                customer.status = customer.status.suspend();
                ("customer.suspended", true)
            }
            CustomerMutation::Reactivate => {
                customer.status = customer
                    .status
                    .reactivate(customer.verified)
                    .map_err(|_| Error::Conflict)?;
                ("customer.reactivated", true)
            }
            CustomerMutation::RevokeSessions => ("customer.sessions_revoked", true),
        };
        let status = match customer.status {
            CustomerStatus::Pending => "pending",
            CustomerStatus::Active => "active",
            CustomerStatus::Suspended => "suspended",
        };
        sqlx::query("UPDATE customer_users SET display_name=$3,status=$4,revision=revision+1,security_revision=security_revision+$5 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).bind(&customer.display_name).bind(status).bind(i64::from(invalidate)).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if invalidate {
            sqlx::query("UPDATE customer_user_sessions SET revoked=true,revision=revision+1 WHERE identity_directory_id=$1 AND user_id=$2 AND NOT revoked").bind(directory.as_uuid()).bind(id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        }
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            action,
            *id.as_uuid(),
            revision as i64 + 1,
        )
        .await?;
        customer.revision += 1;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(customer)
    }
}
