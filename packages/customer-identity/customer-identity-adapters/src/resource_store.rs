//! Directory-scoped resources with stable identities and transactional audit.
use crate::{
    directory_store::{authorize_directory, directory_audit},
    identity_store::PgIdentityStore,
};
use customer_identity_application::{
    administration::{AdministrationError as Error, AdministratorContext},
    resource::{
        ResourceAdministration, ResourceScope, ResourceScopes, ResourceServer, ResourceSettings,
        ScopeSettings,
    },
};
use customer_identity_domain::{
    customer::validate_display_name,
    resource::{ResourceSlug, ScopeName},
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Stored resource metadata; explicit columns avoid accidental secret projections.
#[derive(sqlx::FromRow)]
struct ResourceRow {
    /// Stable resource identity.
    id: Uuid,
    /// Immutable directory ownership.
    identity_directory_id: Uuid,
    /// Protocol namespace.
    slug: String,
    /// Display name.
    name: String,
    /// Exact audience, never normalized after registration.
    audience: String,
    /// Current eligibility.
    enabled: bool,
    /// Optimistic revision.
    revision: i64,
}
impl ResourceRow {
    /// Rejects corrupt namespace state rather than issuing invalid scopes.
    fn domain(self) -> Result<ResourceServer, Error> {
        Ok(ResourceServer {
            id: IdentityId::from_uuid(self.id),
            directory: IdentityDirectoryId::from_uuid(self.identity_directory_id),
            slug: ResourceSlug::new(self.slug).map_err(|_| Error::Unavailable)?,
            name: self.name,
            audience: self.audience,
            enabled: self.enabled,
            revision: self.revision as u64,
        })
    }
}
/// Scope plus current resource eligibility and namespace.
#[derive(sqlx::FromRow)]
struct ScopeRow {
    /// Stable scope identity.
    id: Uuid,
    /// Parent resource identity.
    resource_server_id: Uuid,
    /// Exact protocol name.
    name: String,
    /// Display description.
    description: String,
    /// Scope-local eligibility.
    enabled: bool,
    /// Combined resource/directory eligibility.
    resource_enabled: bool,
    /// Namespace for qualified presentation.
    slug: String,
    /// Scope revision.
    revision: i64,
}
impl ScopeRow {
    /// Scope presentation does not itself grant access.
    fn domain(self) -> Result<ResourceScope, Error> {
        let name = ScopeName::new(self.name).map_err(|_| Error::Unavailable)?;
        let slug = ResourceSlug::new(self.slug).map_err(|_| Error::Unavailable)?;
        Ok(ResourceScope {
            id: IdentityId::from_uuid(self.id),
            resource: IdentityId::from_uuid(self.resource_server_id),
            qualified_name: name.qualified(&slug),
            name,
            description: self.description,
            enabled: self.enabled,
            eligible: self.enabled && self.resource_enabled,
            revision: self.revision as u64,
        })
    }
}
/// Rejects unsafe audience syntax without fetching the supplied URL.
fn settings(value: &ResourceSettings) -> Result<(), Error> {
    validate_display_name(&value.name).map_err(|_| Error::Invalid)?;
    customer_identity_domain::resource::validate_audience(&value.audience)
        .map_err(|_| Error::Invalid)
}
/// Applies domain description validation before opening a transaction.
fn description(value: &str) -> Result<(), Error> {
    customer_identity_domain::resource::validate_scope_description(value)
        .map_err(|_| Error::Invalid)
}
/// Ensures next revision remains representable in PostgreSQL.
fn revision(value: u64) -> Result<(), Error> {
    if value == 0 || value >= i64::MAX as u64 {
        Err(Error::Invalid)
    } else {
        Ok(())
    }
}
/// Unique-name and audience collisions are safe conflicts.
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
/// Shared authorization and directory lifecycle gate, always inside the mutation lock.
async fn authorize(
    tx: &mut Transaction<'_, Postgres>,
    actor: AdministratorContext,
    directory: IdentityDirectoryId,
    permission: &str,
    write: bool,
) -> Result<(), Error> {
    authorize_directory(tx, actor, *directory.as_uuid(), permission).await?;
    let state: Option<String> =
        sqlx::query_scalar("SELECT status FROM identity_directories WHERE id=$1")
            .bind(directory.as_uuid())
            .fetch_optional(&mut **tx)
            .await
            .map_err(database)?;
    match state.as_deref() {
        None => Err(Error::NotFound),
        Some("retired") if write => Err(Error::Conflict),
        _ => Ok(()),
    }
}
/// Reads a live resource only under its immutable directory owner.
async fn resource(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    id: IdentityId,
) -> Result<ResourceServer, Error> {
    sqlx::query_as::<_,ResourceRow>("SELECT id,identity_directory_id,slug,name,audience,enabled,revision FROM customer_resource_servers WHERE identity_directory_id=$1 AND id=$2 AND NOT retired").bind(directory.as_uuid()).bind(id.as_uuid()).fetch_optional(&mut **tx).await.map_err(database)?.ok_or(Error::NotFound)?.domain()
}
/// Reads one live scope and its current parent state using composite joins.
async fn scope(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    parent: IdentityId,
    id: IdentityId,
) -> Result<ResourceScope, Error> {
    sqlx::query_as::<_,ScopeRow>("SELECT s.id,s.resource_server_id,s.name,s.description,s.enabled,(r.enabled AND d.status='active') AS resource_enabled,r.slug,s.revision FROM customer_resource_scopes s JOIN customer_resource_servers r ON (r.identity_directory_id,r.id)=(s.identity_directory_id,s.resource_server_id) JOIN identity_directories d ON d.id=s.identity_directory_id WHERE s.identity_directory_id=$1 AND s.resource_server_id=$2 AND s.id=$3 AND NOT s.retired AND NOT r.retired").bind(directory.as_uuid()).bind(parent.as_uuid()).bind(id.as_uuid()).fetch_optional(&mut **tx).await.map_err(database)?.ok_or(Error::NotFound)?.domain()
}
impl ResourceAdministration for PgIdentityStore {
    async fn create_resource(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        slug: ResourceSlug,
        value: ResourceSettings,
    ) -> Result<ResourceServer, Error> {
        settings(&value)?;
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, "resources.write", true).await?;
        let id = IdentityId::from_uuid(Uuid::new_v4());
        sqlx::query("INSERT INTO customer_resource_servers(identity_directory_id,id,slug,name,audience,enabled) VALUES($1,$2,$3,$4,$5,$6)").bind(directory.as_uuid()).bind(id.as_uuid()).bind(slug.as_str()).bind(&value.name).bind(&value.audience).bind(value.enabled).execute(&mut *tx).await.map_err(database)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "resource.created",
            *id.as_uuid(),
            1,
        )
        .await?;
        let result = resource(&mut tx, directory, id).await?;
        tx.commit().await.map_err(database)?;
        Ok(result)
    }
    async fn read_resource(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
    ) -> Result<ResourceServer, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, "resources.read", false).await?;
        let value = resource(&mut tx, directory, id).await?;
        tx.commit().await.map_err(database)?;
        Ok(value)
    }
    async fn list_resources(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> Result<Vec<ResourceServer>, Error> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, "resources.read", false).await?;
        let rows=sqlx::query_as::<_,ResourceRow>("SELECT id,identity_directory_id,slug,name,audience,enabled,revision FROM customer_resource_servers WHERE identity_directory_id=$1 AND NOT retired AND ($2::uuid IS NULL OR id>$2) ORDER BY id LIMIT $3").bind(directory.as_uuid()).bind(after.map(|v|*v.as_uuid())).bind(limit as i64).fetch_all(&mut *tx).await.map_err(database)?;
        let values = rows
            .into_iter()
            .map(ResourceRow::domain)
            .collect::<Result<Vec<_>, _>>()?;
        tx.commit().await.map_err(database)?;
        Ok(values)
    }
    async fn update_resource(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        expected: u64,
        value: ResourceSettings,
    ) -> Result<ResourceServer, Error> {
        revision(expected)?;
        settings(&value)?;
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, "resources.write", true).await?;
        if resource(&mut tx, directory, id).await?.revision != expected {
            return Err(Error::Conflict);
        }
        sqlx::query("UPDATE customer_resource_servers SET name=$3,audience=$4,enabled=$5,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).bind(value.name).bind(value.audience).bind(value.enabled).execute(&mut *tx).await.map_err(database)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "resource.updated",
            *id.as_uuid(),
            expected as i64 + 1,
        )
        .await?;
        let result = resource(&mut tx, directory, id).await?;
        tx.commit().await.map_err(database)?;
        Ok(result)
    }
    async fn retire_resource(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        expected: u64,
    ) -> Result<(), Error> {
        revision(expected)?;
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, "resources.write", true).await?;
        if resource(&mut tx, directory, id).await?.revision != expected {
            return Err(Error::Conflict);
        }
        let children:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_resource_scopes WHERE identity_directory_id=$1 AND resource_server_id=$2 AND NOT retired)").bind(directory.as_uuid()).bind(id.as_uuid()).fetch_one(&mut *tx).await.map_err(database)?;
        if children {
            return Err(Error::Conflict);
        }
        sqlx::query("UPDATE customer_resource_servers SET retired=true,enabled=false,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).execute(&mut *tx).await.map_err(database)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "resource.retired",
            *id.as_uuid(),
            expected as i64 + 1,
        )
        .await?;
        tx.commit().await.map_err(database)
    }
}
impl ResourceScopes for PgIdentityStore {
    async fn create_scope(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        parent: IdentityId,
        name: ScopeName,
        text: String,
    ) -> Result<ResourceScope, Error> {
        description(&text)?;
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, "resources.write", true).await?;
        resource(&mut tx, directory, parent).await?;
        let id = IdentityId::from_uuid(Uuid::new_v4());
        sqlx::query("INSERT INTO customer_resource_scopes(identity_directory_id,id,resource_server_id,name,description) VALUES($1,$2,$3,$4,$5)").bind(directory.as_uuid()).bind(id.as_uuid()).bind(parent.as_uuid()).bind(name.as_str()).bind(text).execute(&mut *tx).await.map_err(database)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "resource.scope_created",
            *id.as_uuid(),
            1,
        )
        .await?;
        let result = scope(&mut tx, directory, parent, id).await?;
        tx.commit().await.map_err(database)?;
        Ok(result)
    }
    async fn list_scopes(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        parent: Option<IdentityId>,
        after: Option<IdentityId>,
        limit: u16,
    ) -> Result<Vec<ResourceScope>, Error> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(
            &mut tx,
            actor,
            directory,
            if parent.is_some() {
                "resources.read"
            } else {
                "roles.read"
            },
            false,
        )
        .await?;
        if let Some(id) = parent {
            resource(&mut tx, directory, id).await?;
        }
        let rows=sqlx::query_as::<_,ScopeRow>("SELECT s.id,s.resource_server_id,s.name,s.description,s.enabled,(r.enabled AND d.status='active') AS resource_enabled,r.slug,s.revision FROM customer_resource_scopes s JOIN customer_resource_servers r ON (r.identity_directory_id,r.id)=(s.identity_directory_id,s.resource_server_id) JOIN identity_directories d ON d.id=s.identity_directory_id WHERE s.identity_directory_id=$1 AND ($2::uuid IS NULL OR s.resource_server_id=$2) AND ($3::uuid IS NULL OR s.id>$3) AND NOT s.retired AND NOT r.retired ORDER BY s.id LIMIT $4").bind(directory.as_uuid()).bind(parent.map(|v|*v.as_uuid())).bind(after.map(|v|*v.as_uuid())).bind(limit as i64).fetch_all(&mut *tx).await.map_err(database)?;
        let values = rows
            .into_iter()
            .map(ScopeRow::domain)
            .collect::<Result<Vec<_>, _>>()?;
        tx.commit().await.map_err(database)?;
        Ok(values)
    }
    async fn update_scope(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        parent: IdentityId,
        id: IdentityId,
        expected: u64,
        value: ScopeSettings,
    ) -> Result<ResourceScope, Error> {
        revision(expected)?;
        description(&value.description)?;
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, "resources.write", true).await?;
        if scope(&mut tx, directory, parent, id).await?.revision != expected {
            return Err(Error::Conflict);
        }
        sqlx::query("UPDATE customer_resource_scopes SET description=$3,enabled=$4,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).bind(value.description).bind(value.enabled).execute(&mut *tx).await.map_err(database)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "resource.scope_updated",
            *id.as_uuid(),
            expected as i64 + 1,
        )
        .await?;
        let result = scope(&mut tx, directory, parent, id).await?;
        tx.commit().await.map_err(database)?;
        Ok(result)
    }
    async fn retire_scope(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        parent: IdentityId,
        id: IdentityId,
        expected: u64,
    ) -> Result<(), Error> {
        revision(expected)?;
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, "resources.write", true).await?;
        if scope(&mut tx, directory, parent, id).await?.revision != expected {
            return Err(Error::Conflict);
        }
        let granted: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_client_scopes WHERE identity_directory_id=$1 AND scope_id=$2)").bind(directory.as_uuid()).bind(id.as_uuid()).fetch_one(&mut *tx).await.map_err(database)?;
        if granted {
            return Err(Error::Conflict);
        }
        sqlx::query("UPDATE customer_resource_scopes SET retired=true,enabled=false,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).execute(&mut *tx).await.map_err(database)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "resource.scope_retired",
            *id.as_uuid(),
            expected as i64 + 1,
        )
        .await?;
        tx.commit().await.map_err(database)
    }
}
