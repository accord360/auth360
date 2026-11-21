//! Serialized administrator lifecycle and permission-subset delegation.
use crate::{directory_store::validate_administrator, identity_store::PgIdentityStore};
use customer_identity_application::{
    administration::{AdministrationError as Error, AdministratorContext},
    administrator::{Administrator, Administrators, Grant, SetGrant},
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
/// Accepted administrator permissions, independent of OAuth scope names.
pub(crate) const PERMISSIONS: &[&str] = &[
    "directory.read",
    "directory.write",
    "users.read",
    "users.write",
    "groups.read",
    "groups.write",
    "roles.read",
    "roles.write",
    "clients.read",
    "clients.write",
    "resources.read",
    "resources.write",
    "keys.read",
    "keys.write",
    "organizations.read",
    "organizations.write",
    "connectors.read",
    "connectors.write",
    "agents.read",
    "agents.write",
    "providers.read",
    "providers.write",
    "audit.read",
];
/// Persisted safe metadata projection.
#[derive(sqlx::FromRow)]
struct AdminRow {
    /// Management identity.
    id: Uuid,
    /// Login identifier.
    normalized_identifier: String,
    /// Public display name.
    display_name: String,
    /// Checked lifecycle.
    status: String,
    /// Optimistic revision.
    revision: i64,
}
impl AdminRow {
    /// Converts only non-secret metadata.
    fn dto(self) -> Administrator {
        Administrator {
            id: IdentityId::from_uuid(self.id),
            identifier: self.normalized_identifier,
            display_name: self.display_name,
            status: self.status,
            revision: self.revision as u64,
        }
    }
}
/// Persisted authority projection.
#[derive(sqlx::FromRow)]
struct GrantRow {
    /// Stable grant identity.
    id: Uuid,
    /// Exact directory, absent for deployment owner.
    identity_directory_id: Option<Uuid>,
    /// Explicit owner flag.
    deployment_owner: bool,
    /// Explicit capability names.
    permissions: Vec<String>,
    /// Optimistic revision.
    revision: i64,
}
impl GrantRow {
    /// Converts the metadata to an application-owned value.
    fn dto(self) -> Grant {
        Grant {
            id: IdentityId::from_uuid(self.id),
            directory: self
                .identity_directory_id
                .map(IdentityDirectoryId::from_uuid),
            deployment_owner: self.deployment_owner,
            permissions: self.permissions,
            revision: self.revision as u64,
        }
    }
}
/// Loads a management-plane resource without credential material.
async fn read(tx: &mut Transaction<'_, Postgres>, id: IdentityId) -> Result<Administrator, Error> {
    sqlx::query_as::<_,AdminRow>("SELECT id,normalized_identifier,display_name,status,revision FROM customer_administrators WHERE id=$1").bind(id.as_uuid()).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.map(AdminRow::dto).ok_or(Error::NotFound)
}
/// Appends administrative attribution in the same security transaction.
pub(crate) async fn admin_audit(
    tx: &mut Transaction<'_, Postgres>,
    actor: Option<AdministratorContext>,
    action: &str,
    target: Uuid,
    revision: i64,
) -> Result<(), Error> {
    sqlx::query("INSERT INTO customer_administration_audit(id,administrator_id,actor_kind,action,target_id,revision) VALUES($1,$2,$3,$4,$5,$6)").bind(Uuid::new_v4()).bind(actor.map(|a|*a.actor.id().as_uuid())).bind(if actor.is_some(){"administrator"}else{"operator"}).bind(action).bind(target).bind(revision).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    Ok(())
}
/// Refuses mutations that would strand the deployment without a usable owner.
pub(crate) async fn preserve_owner(tx: &mut Transaction<'_, Postgres>) -> Result<(), Error> {
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_administrators a JOIN customer_administrator_grants g ON g.administrator_id=a.id JOIN customer_administrator_credentials c ON c.administrator_id=a.id WHERE a.status='active' AND NOT a.must_rotate_credential AND g.deployment_owner)").fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    if exists { Ok(()) } else { Err(Error::Conflict) }
}
/// Checks the complete current permission subset; no directory wildcard is inferred.
async fn may_delegate(
    tx: &mut Transaction<'_, Postgres>,
    actor: AdministratorContext,
    owner: bool,
    directory: Option<Uuid>,
    permissions: &[String],
) -> Result<(), Error> {
    if validate_administrator(tx, actor).await? {
        return Ok(());
    }
    if owner {
        return Err(Error::Forbidden);
    }
    let allowed:Option<Vec<String>>=sqlx::query_scalar("SELECT permissions FROM customer_administrator_grants WHERE administrator_id=$1 AND identity_directory_id=$2").bind(actor.actor.id().as_uuid()).bind(directory).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    match allowed {
        Some(allowed) if permissions.iter().all(|p| allowed.contains(p)) => Ok(()),
        Some(_) => Err(Error::Forbidden),
        None => Err(Error::NotFound),
    }
}
impl Administrators for PgIdentityStore {
    async fn administrators(
        &self,
        actor: AdministratorContext,
        after: Option<IdentityId>,
        limit: u16,
    ) -> Result<Vec<Administrator>, Error> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        if !validate_administrator(&mut tx, actor).await? {
            return Err(Error::Forbidden);
        }
        let rows=sqlx::query_as::<_,AdminRow>("SELECT id,normalized_identifier,display_name,status,revision FROM customer_administrators WHERE ($1::uuid IS NULL OR id>$1) ORDER BY id LIMIT $2").bind(after.map(|i|*i.as_uuid())).bind(limit as i64).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(rows.into_iter().map(AdminRow::dto).collect())
    }
    async fn administrator(
        &self,
        actor: AdministratorContext,
        id: IdentityId,
    ) -> Result<Administrator, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        if !validate_administrator(&mut tx, actor).await? {
            return Err(Error::Forbidden);
        }
        let value = read(&mut tx, id).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(value)
    }
    async fn administrator_status(
        &self,
        actor: AdministratorContext,
        id: IdentityId,
        revision: u64,
        active: bool,
    ) -> Result<Administrator, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        if !validate_administrator(&mut tx, actor).await? {
            return Err(Error::Forbidden);
        }
        let old = read(&mut tx, id).await?;
        if old.revision != revision || revision >= i64::MAX as u64 || old.status == "pending" {
            return Err(Error::Conflict);
        }
        sqlx::query("UPDATE customer_administrators SET status=$2,revision=revision+1,security_revision=security_revision+1 WHERE id=$1").bind(id.as_uuid()).bind(if active{"active"}else{"suspended"}).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_administrator_sessions SET revoked=true,revision=revision+1 WHERE administrator_id=$1 AND NOT revoked").bind(id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        preserve_owner(&mut tx).await?;
        admin_audit(
            &mut tx,
            Some(actor),
            if active {
                "administrator.reactivated"
            } else {
                "administrator.suspended"
            },
            *id.as_uuid(),
            revision as i64 + 1,
        )
        .await?;
        let value = read(&mut tx, id).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(value)
    }
    async fn administrator_grants(
        &self,
        actor: AdministratorContext,
        id: IdentityId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> Result<Vec<Grant>, Error> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let owner = validate_administrator(&mut tx, actor).await?;
        let rows=sqlx::query_as::<_,GrantRow>("SELECT g.id,g.identity_directory_id,g.deployment_owner,g.permissions,g.revision FROM customer_administrator_grants g WHERE g.administrator_id=$1 AND ($2 OR (NOT g.deployment_owner AND EXISTS(SELECT 1 FROM customer_administrator_grants a WHERE a.administrator_id=$3 AND a.identity_directory_id=g.identity_directory_id AND a.permissions @> g.permissions))) AND ($4::uuid IS NULL OR g.id>$4) ORDER BY g.id LIMIT $5").bind(id.as_uuid()).bind(owner).bind(actor.actor.id().as_uuid()).bind(after.map(|i|*i.as_uuid())).bind(limit as i64).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(rows.into_iter().map(GrantRow::dto).collect())
    }
    async fn set_administrator_grant(
        &self,
        actor: AdministratorContext,
        input: SetGrant,
    ) -> Result<Grant, Error> {
        if input.expected_revision >= i64::MAX as u64
            || (input.deployment_owner
                && (input.directory.is_some() || !input.permissions.is_empty()))
            || (!input.deployment_owner
                && (input.directory.is_none() || input.permissions.is_empty()))
            || input.permissions.len() > PERMISSIONS.len()
            || input
                .permissions
                .iter()
                .any(|p| !PERMISSIONS.contains(&p.as_str()))
            || input
                .permissions
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != input.permissions.len()
        {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let dir = input.directory.map(|d| *d.as_uuid());
        may_delegate(
            &mut tx,
            actor,
            input.deployment_owner,
            dir,
            &input.permissions,
        )
        .await?;
        read(&mut tx, input.administrator).await?;
        if let Some(dir) = dir {
            let live:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM identity_directories WHERE id=$1 AND status<>'retired')").bind(dir).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            if !live {
                return Err(Error::NotFound);
            }
        }
        let old:Option<GrantRow>=sqlx::query_as("SELECT id,identity_directory_id,deployment_owner,permissions,revision FROM customer_administrator_grants WHERE id=$1 AND administrator_id=$2").bind(input.id.as_uuid()).bind(input.administrator.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if let Some(old) = old {
            if old.revision as u64 != input.expected_revision {
                return Err(Error::Conflict);
            }
            may_delegate(
                &mut tx,
                actor,
                old.deployment_owner,
                old.identity_directory_id,
                &old.permissions,
            )
            .await?;
            if old.identity_directory_id != dir || old.deployment_owner != input.deployment_owner {
                return Err(Error::Invalid);
            }
            sqlx::query("UPDATE customer_administrator_grants SET permissions=$3,revision=revision+1 WHERE id=$1 AND administrator_id=$2").bind(input.id.as_uuid()).bind(input.administrator.as_uuid()).bind(&input.permissions).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        } else {
            if input.expected_revision != 0 {
                return Err(Error::Conflict);
            }
            sqlx::query("INSERT INTO customer_administrator_grants(id,administrator_id,identity_directory_id,deployment_owner,permissions) VALUES($1,$2,$3,$4,$5)").bind(input.id.as_uuid()).bind(input.administrator.as_uuid()).bind(dir).bind(input.deployment_owner).bind(&input.permissions).execute(&mut *tx).await.map_err(|e|if e.as_database_error().is_some_and(|e|e.is_unique_violation()){Error::Conflict}else{Error::Unavailable})?;
        }
        preserve_owner(&mut tx).await?;
        admin_audit(
            &mut tx,
            Some(actor),
            "administrator.grant_set",
            *input.id.as_uuid(),
            input.expected_revision as i64 + 1,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(Grant {
            id: input.id,
            directory: input.directory,
            deployment_owner: input.deployment_owner,
            permissions: input.permissions,
            revision: input.expected_revision + 1,
        })
    }
    async fn remove_administrator_grant(
        &self,
        actor: AdministratorContext,
        administrator: IdentityId,
        grant: IdentityId,
        revision: u64,
    ) -> Result<(), Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        validate_administrator(&mut tx, actor).await?;
        let row:GrantRow=sqlx::query_as("SELECT id,identity_directory_id,deployment_owner,permissions,revision FROM customer_administrator_grants WHERE id=$1 AND administrator_id=$2").bind(grant.as_uuid()).bind(administrator.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)?;
        may_delegate(
            &mut tx,
            actor,
            row.deployment_owner,
            row.identity_directory_id,
            &row.permissions,
        )
        .await?;
        if row.revision as u64 != revision {
            return Err(Error::Conflict);
        }
        sqlx::query(
            "DELETE FROM customer_administrator_grants WHERE id=$1 AND administrator_id=$2",
        )
        .bind(grant.as_uuid())
        .bind(administrator.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
        preserve_owner(&mut tx).await?;
        admin_audit(
            &mut tx,
            Some(actor),
            "administrator.grant_removed",
            *grant.as_uuid(),
            row.revision,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(())
    }
}
