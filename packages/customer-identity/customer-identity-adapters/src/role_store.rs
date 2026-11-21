//! Scoped role definitions and mappings with current authorization and atomic audit.
use crate::{
    directory_store::{authorize_directory, directory_audit},
    identity_store::PgIdentityStore,
};
use customer_identity_application::{
    administration::{AdministrationError as Error, AdministratorContext},
    role::{Role, RoleAdministration, RoleMapping, RoleMappings},
};
use customer_identity_domain::role::{RoleSettings, RoleSubject};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
/// Sanitizes unique-name/mapping collisions as conflicts.
fn database(error: sqlx::Error) -> Error {
    if error
        .as_database_error()
        .is_some_and(|e| e.is_unique_violation())
    {
        Error::Conflict
    } else {
        Error::Unavailable
    }
}
/// Exact-directory authorization and terminal-directory mutation gate.
async fn authorize(
    tx: &mut Transaction<'_, Postgres>,
    actor: AdministratorContext,
    directory: IdentityDirectoryId,
    write: bool,
) -> Result<(), Error> {
    authorize_directory(
        tx,
        actor,
        *directory.as_uuid(),
        if write { "roles.write" } else { "roles.read" },
    )
    .await?;
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM identity_directories WHERE id=$1")
            .bind(directory.as_uuid())
            .fetch_optional(&mut **tx)
            .await
            .map_err(database)?;
    match status.as_deref() {
        None => Err(Error::NotFound),
        Some("retired") if write => Err(Error::Conflict),
        _ => Ok(()),
    }
}
/// Checks the revision range before a possible increment.
fn revision(value: u64) -> Result<(), Error> {
    if value == 0 || value >= i64::MAX as u64 {
        Err(Error::Invalid)
    } else {
        Ok(())
    }
}
/// Reads one nonretired role and its bounded stable scope IDs.
async fn role(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    id: IdentityId,
) -> Result<Role, Error> {
    let row:Option<(String,bool,i64)>=sqlx::query_as("SELECT name,enabled,revision FROM customer_roles WHERE identity_directory_id=$1 AND id=$2 AND NOT retired").bind(directory.as_uuid()).bind(id.as_uuid()).fetch_optional(&mut **tx).await.map_err(database)?;
    let (name, enabled, revision) = row.ok_or(Error::NotFound)?;
    let ids:Vec<Uuid>=sqlx::query_scalar("SELECT scope_id FROM customer_role_scopes WHERE identity_directory_id=$1 AND role_id=$2 ORDER BY scope_id LIMIT 101").bind(directory.as_uuid()).bind(id.as_uuid()).fetch_all(&mut **tx).await.map_err(database)?;
    let settings = RoleSettings {
        name,
        enabled,
        scope_ids: ids.into_iter().map(IdentityId::from_uuid).collect(),
    };
    settings.validate().map_err(|_| Error::Unavailable)?;
    Ok(Role {
        id,
        directory,
        settings,
        revision: revision as u64,
    })
}
/// Validates ownership/lifecycle before replacing scopes, preserving unchanged timestamps.
async fn scopes(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    id: IdentityId,
    ids: &[IdentityId],
) -> Result<(), Error> {
    for scope in ids {
        let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_resource_scopes s JOIN customer_resource_servers r ON (r.identity_directory_id,r.id)=(s.identity_directory_id,s.resource_server_id) WHERE s.identity_directory_id=$1 AND s.id=$2 AND NOT s.retired AND NOT r.retired)").bind(directory.as_uuid()).bind(scope.as_uuid()).fetch_one(&mut **tx).await.map_err(database)?;
        if !exists {
            return Err(Error::NotFound);
        }
    }
    let keep: Vec<Uuid> = ids.iter().map(|v| *v.as_uuid()).collect();
    sqlx::query("DELETE FROM customer_role_scopes WHERE identity_directory_id=$1 AND role_id=$2 AND NOT(scope_id=ANY($3))").bind(directory.as_uuid()).bind(id.as_uuid()).bind(keep).execute(&mut **tx).await.map_err(database)?;
    for scope in ids {
        sqlx::query("INSERT INTO customer_role_scopes(identity_directory_id,role_id,scope_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING").bind(directory.as_uuid()).bind(id.as_uuid()).bind(scope.as_uuid()).execute(&mut **tx).await.map_err(database)?;
    }
    Ok(())
}
/// Trusted typed subject becomes exactly one nullable foreign-key column.
fn columns(subject: RoleSubject) -> (Option<Uuid>, Option<Uuid>) {
    match subject {
        RoleSubject::User(id) => (Some(*id.as_uuid()), None),
        RoleSubject::Group(id) => (None, Some(*id.as_uuid())),
    }
}
/// Foreign subjects are nondisclosing; retired groups cannot receive new mappings.
async fn subject_exists(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    subject: RoleSubject,
    adding: bool,
) -> Result<(), Error> {
    let (user, group) = columns(subject);
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_users WHERE identity_directory_id=$1 AND id=$2) OR EXISTS(SELECT 1 FROM customer_groups WHERE identity_directory_id=$1 AND id=$3 AND (NOT $4 OR status<>'retired'))").bind(directory.as_uuid()).bind(user).bind(group).bind(adding).fetch_one(&mut **tx).await.map_err(database)?;
    if exists { Ok(()) } else { Err(Error::NotFound) }
}
impl RoleAdministration for PgIdentityStore {
    async fn create_role(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        value: RoleSettings,
    ) -> Result<Role, Error> {
        value.validate().map_err(|_| Error::Invalid)?;
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, true).await?;
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM customer_roles WHERE identity_directory_id=$1 AND NOT retired",
        )
        .bind(directory.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(database)?;
        if count >= 200 {
            return Err(Error::Conflict);
        }
        let id = IdentityId::from_uuid(Uuid::new_v4());
        sqlx::query(
            "INSERT INTO customer_roles(identity_directory_id,id,name,enabled) VALUES($1,$2,$3,$4)",
        )
        .bind(directory.as_uuid())
        .bind(id.as_uuid())
        .bind(value.name)
        .bind(value.enabled)
        .execute(&mut *tx)
        .await
        .map_err(database)?;
        scopes(&mut tx, directory, id, &value.scope_ids).await?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "role.created",
            *id.as_uuid(),
            1,
        )
        .await?;
        let result = role(&mut tx, directory, id).await?;
        tx.commit().await.map_err(database)?;
        Ok(result)
    }
    async fn read_role(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
    ) -> Result<Role, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, false).await?;
        let result = role(&mut tx, directory, id).await?;
        tx.commit().await.map_err(database)?;
        Ok(result)
    }
    async fn list_roles(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> Result<Vec<Role>, Error> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, false).await?;
        let ids:Vec<Uuid>=sqlx::query_scalar("SELECT id FROM customer_roles WHERE identity_directory_id=$1 AND NOT retired AND ($2::uuid IS NULL OR id>$2) ORDER BY id LIMIT $3").bind(directory.as_uuid()).bind(after.map(|id|*id.as_uuid())).bind(limit as i64).fetch_all(&mut *tx).await.map_err(database)?;
        let mut result = Vec::with_capacity(ids.len());
        for id in ids {
            result.push(role(&mut tx, directory, IdentityId::from_uuid(id)).await?);
        }
        tx.commit().await.map_err(database)?;
        Ok(result)
    }
    async fn update_role(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        expected: u64,
        value: RoleSettings,
    ) -> Result<Role, Error> {
        revision(expected)?;
        value.validate().map_err(|_| Error::Invalid)?;
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, true).await?;
        if role(&mut tx, directory, id).await?.revision != expected {
            return Err(Error::Conflict);
        }
        sqlx::query("UPDATE customer_roles SET name=$3,enabled=$4,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).bind(value.name).bind(value.enabled).execute(&mut *tx).await.map_err(database)?;
        scopes(&mut tx, directory, id, &value.scope_ids).await?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "role.updated",
            *id.as_uuid(),
            expected as i64 + 1,
        )
        .await?;
        let result = role(&mut tx, directory, id).await?;
        tx.commit().await.map_err(database)?;
        Ok(result)
    }
    async fn retire_role(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        expected: u64,
    ) -> Result<(), Error> {
        revision(expected)?;
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, true).await?;
        if role(&mut tx, directory, id).await?.revision != expected {
            return Err(Error::Conflict);
        }
        let mapped:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_role_mappings WHERE identity_directory_id=$1 AND role_id=$2)").bind(directory.as_uuid()).bind(id.as_uuid()).fetch_one(&mut *tx).await.map_err(database)?;
        if mapped {
            return Err(Error::Conflict);
        }
        sqlx::query("UPDATE customer_roles SET retired=true,enabled=false,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).execute(&mut *tx).await.map_err(database)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "role.retired",
            *id.as_uuid(),
            expected as i64 + 1,
        )
        .await?;
        tx.commit().await.map_err(database)
    }
}
impl RoleMappings for PgIdentityStore {
    async fn add_role_mapping(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        subject: RoleSubject,
        role_id: IdentityId,
    ) -> Result<RoleMapping, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, true).await?;
        subject_exists(&mut tx, directory, subject, true).await?;
        role(&mut tx, directory, role_id).await?;
        let id = IdentityId::from_uuid(Uuid::new_v4());
        let (user, group) = columns(subject);
        sqlx::query("INSERT INTO customer_role_mappings(identity_directory_id,id,role_id,user_id,group_id) VALUES($1,$2,$3,$4,$5)").bind(directory.as_uuid()).bind(id.as_uuid()).bind(role_id.as_uuid()).bind(user).bind(group).execute(&mut *tx).await.map_err(database)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "role.mapping_added",
            *id.as_uuid(),
            1,
        )
        .await?;
        tx.commit().await.map_err(database)?;
        Ok(RoleMapping {
            id,
            subject,
            role: role_id,
            revision: 1,
        })
    }
    async fn role_mappings(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        subject: RoleSubject,
        after: Option<IdentityId>,
        limit: u16,
    ) -> Result<Vec<RoleMapping>, Error> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, false).await?;
        subject_exists(&mut tx, directory, subject, false).await?;
        let (user, group) = columns(subject);
        let rows:Vec<(Uuid,Uuid,i64)>=sqlx::query_as("SELECT id,role_id,revision FROM customer_role_mappings WHERE identity_directory_id=$1 AND (user_id=$2 OR group_id=$3) AND ($4::uuid IS NULL OR id>$4) ORDER BY id LIMIT $5").bind(directory.as_uuid()).bind(user).bind(group).bind(after.map(|id|*id.as_uuid())).bind(limit as i64).fetch_all(&mut *tx).await.map_err(database)?;
        tx.commit().await.map_err(database)?;
        Ok(rows
            .into_iter()
            .map(|(id, role, revision)| RoleMapping {
                id: IdentityId::from_uuid(id),
                subject,
                role: IdentityId::from_uuid(role),
                revision: revision as u64,
            })
            .collect())
    }
    async fn remove_role_mapping(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        subject: RoleSubject,
        id: IdentityId,
        expected: u64,
    ) -> Result<(), Error> {
        revision(expected)?;
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, true).await?;
        let (user, group) = columns(subject);
        let current:Option<i64>=sqlx::query_scalar("SELECT revision FROM customer_role_mappings WHERE identity_directory_id=$1 AND id=$2 AND (user_id=$3 OR group_id=$4)").bind(directory.as_uuid()).bind(id.as_uuid()).bind(user).bind(group).fetch_optional(&mut *tx).await.map_err(database)?;
        if current.ok_or(Error::NotFound)? as u64 != expected {
            return Err(Error::Conflict);
        }
        sqlx::query("DELETE FROM customer_role_mappings WHERE identity_directory_id=$1 AND id=$2")
            .bind(directory.as_uuid())
            .bind(id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(database)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "role.mapping_removed",
            *id.as_uuid(),
            expected as i64,
        )
        .await?;
        tx.commit().await.map_err(database)
    }
}
