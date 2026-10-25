//! Shared transaction-local authority resolution and independent client assignments.
use crate::{
    directory_store::authorize_directory, directory_store::directory_audit,
    identity_store::PgIdentityStore,
};
use customer_identity_application::{
    administration::{AdministrationError as Error, AdministratorContext},
    authority::{AuthorityPreview, ClientAssignment, ClientAssignments},
};
use customer_identity_domain::{
    authority::{EffectiveAuthority, ScopeEntitlement},
    role::RoleSubject,
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
/// Converts contextual unique violations into safe conflicts.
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
/// Requires an existing nonretired client and a nonretired directory for mutations.
async fn client_exists(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    client: IdentityId,
    write: bool,
) -> Result<(), Error> {
    let status:Option<String>=sqlx::query_scalar("SELECT d.status FROM customer_clients c JOIN identity_directories d ON d.id=c.identity_directory_id WHERE c.identity_directory_id=$1 AND c.id=$2 AND NOT c.retired").bind(directory.as_uuid()).bind(client.as_uuid()).fetch_optional(&mut **tx).await.map_err(database)?;
    match status.as_deref() {
        None => Err(Error::NotFound),
        Some("retired") if write => Err(Error::Conflict),
        _ => Ok(()),
    }
}
/// Trusted typed subject selects one contextual foreign key.
fn columns(subject: RoleSubject) -> (Option<Uuid>, Option<Uuid>) {
    match subject {
        RoleSubject::User(id) => (Some(*id.as_uuid()), None),
        RoleSubject::Group(id) => (None, Some(*id.as_uuid())),
    }
}
/// Resolves current authority within the caller's security-locked transaction.
/// Issuance must call this before committing a grant, never reuse a preview response.
pub(crate) async fn resolve(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    user: IdentityId,
    client: IdentityId,
) -> Result<EffectiveAuthority, Error> {
    let eligible:Option<bool>=sqlx::query_scalar("SELECT d.status='active' AND u.status='active' AND c.enabled AND NOT c.retired FROM identity_directories d JOIN customer_users u ON u.identity_directory_id=d.id JOIN customer_clients c ON c.identity_directory_id=d.id WHERE d.id=$1 AND u.id=$2 AND c.id=$3 AND NOT c.retired").bind(directory.as_uuid()).bind(user.as_uuid()).bind(client.as_uuid()).fetch_optional(&mut **tx).await.map_err(database)?;
    let eligible = eligible.ok_or(Error::NotFound)?;
    let groups:Vec<Uuid>=sqlx::query_scalar("SELECT g.id FROM customer_group_memberships m JOIN customer_groups g ON (g.identity_directory_id,g.id)=(m.identity_directory_id,m.group_id) WHERE m.identity_directory_id=$1 AND m.user_id=$2 AND m.active AND g.status='active' ORDER BY g.id LIMIT 10001").bind(directory.as_uuid()).bind(user.as_uuid()).fetch_all(&mut **tx).await.map_err(database)?;
    if groups.len() > 10000 {
        return Err(Error::Unavailable);
    }
    let assigned:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_client_assignments WHERE identity_directory_id=$1 AND client_id=$2 AND (user_id=$3 OR group_id=ANY($4)))").bind(directory.as_uuid()).bind(client.as_uuid()).bind(user.as_uuid()).bind(&groups).fetch_one(&mut **tx).await.map_err(database)?;
    let policy_admitted: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_clients c JOIN customer_user_identifiers i ON i.identity_directory_id=c.identity_directory_id WHERE c.identity_directory_id=$1 AND c.id=$2 AND i.user_id=$3 AND i.verified AND c.admission='verified_directory_members' AND c.authorization_code AND NOT c.client_credentials AND 'openid'=ANY(c.oidc_scopes) AND NOT EXISTS(SELECT 1 FROM customer_client_scopes s WHERE s.identity_directory_id=c.identity_directory_id AND s.client_id=c.id))")
        .bind(directory.as_uuid()).bind(client.as_uuid()).bind(user.as_uuid())
        .fetch_one(&mut **tx).await.map_err(database)?;
    let policy: String = sqlx::query_scalar(
        "SELECT admission FROM customer_clients WHERE identity_directory_id=$1 AND id=$2",
    )
    .bind(directory.as_uuid())
    .bind(client.as_uuid())
    .fetch_one(&mut **tx)
    .await
    .map_err(database)?;
    let assigned = match policy.as_str() {
        "assigned_only" => assigned,
        "verified_directory_members" => policy_admitted,
        _ => return Err(Error::Unavailable),
    };
    let roles:Vec<Uuid>=sqlx::query_scalar("SELECT DISTINCT r.id FROM customer_role_mappings m JOIN customer_roles r ON (r.identity_directory_id,r.id)=(m.identity_directory_id,m.role_id) WHERE m.identity_directory_id=$1 AND (m.user_id=$2 OR m.group_id=ANY($3)) AND r.enabled AND NOT r.retired ORDER BY r.id LIMIT 201").bind(directory.as_uuid()).bind(user.as_uuid()).bind(&groups).fetch_all(&mut **tx).await.map_err(database)?;
    if roles.len() > 200 {
        return Err(Error::Unavailable);
    }
    let rows:Vec<(Uuid,Uuid,String,String)>=sqlx::query_as("SELECT DISTINCT s.id,r.id,r.audience,(r.slug || ':' || s.name) FROM customer_role_scopes rs JOIN customer_resource_scopes s ON (s.identity_directory_id,s.id)=(rs.identity_directory_id,rs.scope_id) JOIN customer_resource_servers r ON (r.identity_directory_id,r.id)=(s.identity_directory_id,s.resource_server_id) WHERE rs.identity_directory_id=$1 AND rs.role_id=ANY($2) AND s.enabled AND NOT s.retired AND r.enabled AND NOT r.retired ORDER BY s.id LIMIT 20001").bind(directory.as_uuid()).bind(&roles).fetch_all(&mut **tx).await.map_err(database)?;
    if rows.len() > 20000 {
        return Err(Error::Unavailable);
    }
    let allowed:Vec<Uuid>=sqlx::query_scalar("SELECT scope_id FROM customer_client_scopes WHERE identity_directory_id=$1 AND client_id=$2 ORDER BY scope_id LIMIT 101").bind(directory.as_uuid()).bind(client.as_uuid()).fetch_all(&mut **tx).await.map_err(database)?;
    if allowed.len() > 100 {
        return Err(Error::Unavailable);
    }
    Ok(EffectiveAuthority::resolve(
        eligible,
        assigned,
        roles.into_iter().map(IdentityId::from_uuid).collect(),
        rows.into_iter()
            .map(|(id, resource, audience, name)| ScopeEntitlement {
                id: IdentityId::from_uuid(id),
                resource: IdentityId::from_uuid(resource),
                audience,
                name,
            })
            .collect(),
        &allowed
            .into_iter()
            .map(IdentityId::from_uuid)
            .collect::<Vec<_>>(),
    ))
}
impl AuthorityPreview for PgIdentityStore {
    async fn preview_authority(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        user: IdentityId,
        client: IdentityId,
    ) -> Result<EffectiveAuthority, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "roles.read").await?;
        let result = resolve(&mut tx, directory, user, client).await?;
        tx.commit().await.map_err(database)?;
        Ok(result)
    }
}
impl ClientAssignments for PgIdentityStore {
    async fn add_assignment(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        client: IdentityId,
        subject: RoleSubject,
    ) -> Result<ClientAssignment, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "clients.write").await?;
        client_exists(&mut tx, directory, client, true).await?;
        let (user, group) = columns(subject);
        let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_users WHERE identity_directory_id=$1 AND id=$2) OR EXISTS(SELECT 1 FROM customer_groups WHERE identity_directory_id=$1 AND id=$3 AND status<>'retired')").bind(directory.as_uuid()).bind(user).bind(group).fetch_one(&mut *tx).await.map_err(database)?;
        if !exists {
            return Err(Error::NotFound);
        }
        let id = IdentityId::from_uuid(Uuid::new_v4());
        sqlx::query("INSERT INTO customer_client_assignments(identity_directory_id,id,client_id,user_id,group_id) VALUES($1,$2,$3,$4,$5)").bind(directory.as_uuid()).bind(id.as_uuid()).bind(client.as_uuid()).bind(user).bind(group).execute(&mut *tx).await.map_err(database)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "client.assignment_added",
            *id.as_uuid(),
            1,
        )
        .await?;
        tx.commit().await.map_err(database)?;
        Ok(ClientAssignment {
            id,
            client,
            subject,
            revision: 1,
        })
    }
    async fn assignments(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        client: IdentityId,
        groups: bool,
        after: Option<IdentityId>,
        limit: u16,
    ) -> Result<Vec<ClientAssignment>, Error> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "clients.read").await?;
        client_exists(&mut tx, directory, client, false).await?;
        let rows:Vec<(Uuid,Uuid,i64)>=sqlx::query_as("SELECT id,COALESCE(user_id,group_id),revision FROM customer_client_assignments WHERE identity_directory_id=$1 AND client_id=$2 AND (group_id IS NOT NULL)=$3 AND ($4::uuid IS NULL OR id>$4) ORDER BY id LIMIT $5").bind(directory.as_uuid()).bind(client.as_uuid()).bind(groups).bind(after.map(|id|*id.as_uuid())).bind(limit as i64).fetch_all(&mut *tx).await.map_err(database)?;
        tx.commit().await.map_err(database)?;
        Ok(rows
            .into_iter()
            .map(|(id, subject, revision)| ClientAssignment {
                id: IdentityId::from_uuid(id),
                client,
                subject: if groups {
                    RoleSubject::Group(IdentityId::from_uuid(subject))
                } else {
                    RoleSubject::User(IdentityId::from_uuid(subject))
                },
                revision: revision as u64,
            })
            .collect())
    }
    async fn remove_assignment(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        client: IdentityId,
        groups: bool,
        id: IdentityId,
        expected: u64,
    ) -> Result<(), Error> {
        if expected == 0 || expected >= i64::MAX as u64 {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "clients.write").await?;
        client_exists(&mut tx, directory, client, true).await?;
        let current:Option<i64>=sqlx::query_scalar("SELECT revision FROM customer_client_assignments WHERE identity_directory_id=$1 AND client_id=$2 AND id=$3 AND (group_id IS NOT NULL)=$4").bind(directory.as_uuid()).bind(client.as_uuid()).bind(id.as_uuid()).bind(groups).fetch_optional(&mut *tx).await.map_err(database)?;
        if current.ok_or(Error::NotFound)? as u64 != expected {
            return Err(Error::Conflict);
        }
        sqlx::query(
            "DELETE FROM customer_client_assignments WHERE identity_directory_id=$1 AND id=$2",
        )
        .bind(directory.as_uuid())
        .bind(id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(database)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "client.assignment_removed",
            *id.as_uuid(),
            expected as i64,
        )
        .await?;
        tx.commit().await.map_err(database)
    }
}
