//! Directory-local organization persistence with serialized ownership and same-plane audit.
use crate::{
    directory_store::{authorize_directory, directory_audit},
    identity_store::PgIdentityStore,
};
use customer_identity_application::{
    administration::{AdministrationError as Error, AdministratorContext},
    organization::{
        Organization, OrganizationActor, OrganizationMember, OrganizationMutation, Organizations,
    },
};
use customer_identity_domain::organization::{OrganizationRole, valid_name};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
/// Resolved same-plane attribution, rechecked inside the caller's security transaction.
pub(crate) enum OrganizationPrincipal {
    /// Authorized product administrator.
    Administrator(AdministratorContext),
    /// Current customer and optional organization role.
    Customer(Uuid, Option<OrganizationRole>),
}
/// Required organization-local authority for customer callers.
#[derive(Clone, Copy)]
pub(crate) enum OrganizationAccess {
    /// Any active membership.
    Read,
    /// Owner or administrator.
    Members,
    /// Owner only.
    Owner,
}
/// Rechecks current caller state and exact directory authority under the mutation lock.
pub(crate) async fn authorize_org(
    store: &PgIdentityStore,
    tx: &mut Transaction<'_, Postgres>,
    actor: OrganizationActor<'_>,
    directory: IdentityDirectoryId,
    organization: Option<IdentityId>,
    permission: &str,
    access: OrganizationAccess,
) -> Result<OrganizationPrincipal, Error> {
    match actor {
        OrganizationActor::Administrator(actor) => {
            authorize_directory(tx, actor, *directory.as_uuid(), permission).await?;
            Ok(OrganizationPrincipal::Administrator(actor))
        }
        OrganizationActor::Customer(token) => {
            let actor = store
                .actor(
                    tx,
                    IdentityScope::Application {
                        directory_id: directory,
                    },
                    token,
                    false,
                )
                .await?;
            let role = if let Some(organization) = organization {
                let role:String=sqlx::query_scalar("SELECT role FROM customer_organization_memberships WHERE identity_directory_id=$1 AND organization_id=$2 AND user_id=$3 AND active").bind(directory.as_uuid()).bind(organization.as_uuid()).bind(actor.owner).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)?;
                let role = OrganizationRole::parse(&role).ok_or(Error::Unavailable)?;
                if matches!(access, OrganizationAccess::Owner) && role != OrganizationRole::Owner
                    || matches!(access, OrganizationAccess::Members)
                        && role == OrganizationRole::Member
                {
                    return Err(Error::Forbidden);
                }
                Some(role)
            } else {
                None
            };
            Ok(OrganizationPrincipal::Customer(actor.owner, role))
        }
    }
}
/// Appends the mutation's audit without crossing the administrator/customer identity planes.
pub(crate) async fn org_audit(
    tx: &mut Transaction<'_, Postgres>,
    actor: &OrganizationPrincipal,
    directory: IdentityDirectoryId,
    action: &'static str,
    target: IdentityId,
    revision: u64,
) -> Result<(), Error> {
    match actor {
        OrganizationPrincipal::Administrator(actor) => {
            directory_audit(
                tx,
                *actor,
                *directory.as_uuid(),
                action,
                *target.as_uuid(),
                revision as i64,
            )
            .await
        }
        OrganizationPrincipal::Customer(user, _) => crate::identity_store::audit(
            tx,
            IdentityScope::Application {
                directory_id: directory,
            },
            *user,
            action,
            *target.as_uuid(),
            revision as i64,
        )
        .await
        .map_err(|_| Error::Unavailable),
    }
}
/// Reads safe organization metadata within an already authorized transaction.
pub(crate) async fn organization(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    id: IdentityId,
) -> Result<Organization, Error> {
    let (name,enabled,revision):(String,bool,i64)=sqlx::query_as("SELECT name,enabled,revision FROM customer_organizations WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)?;
    Ok(Organization {
        id,
        name,
        enabled,
        revision: revision as u64,
    })
}
/// Reads retained membership state without granting authority.
pub(crate) async fn member(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    id: IdentityId,
    user: IdentityId,
) -> Result<OrganizationMember, Error> {
    let (role,active,revision):(String,bool,i64)=sqlx::query_as("SELECT role,active,revision FROM customer_organization_memberships WHERE identity_directory_id=$1 AND organization_id=$2 AND user_id=$3").bind(directory.as_uuid()).bind(id.as_uuid()).bind(user.as_uuid()).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)?;
    Ok(OrganizationMember {
        user,
        role: OrganizationRole::parse(&role).ok_or(Error::Unavailable)?,
        active,
        revision: revision as u64,
    })
}
/// Requires an eligible target identity in the exact same directory.
pub(crate) async fn eligible_user(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    user: IdentityId,
) -> Result<(), Error> {
    let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_users u JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(u.identity_directory_id,u.id) WHERE u.identity_directory_id=$1 AND u.id=$2 AND u.status='active' AND i.verified)").bind(directory.as_uuid()).bind(user.as_uuid()).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    if valid { Ok(()) } else { Err(Error::NotFound) }
}
impl Organizations for PgIdentityStore {
    async fn create_organization(
        &self,
        actor: OrganizationActor<'_>,
        directory: IdentityDirectoryId,
        name: String,
        owner: Option<IdentityId>,
    ) -> Result<Organization, Error> {
        if !valid_name(&name) {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let actor = authorize_org(
            self,
            &mut tx,
            actor,
            directory,
            None,
            "organizations.write",
            OrganizationAccess::Owner,
        )
        .await?;
        let (status, allowed): (String, bool) = sqlx::query_as(
            "SELECT status,allow_organization_creation FROM identity_directories WHERE id=$1",
        )
        .bind(directory.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::NotFound)?;
        if status != "active" {
            return Err(Error::Conflict);
        }
        let owner = match actor {
            OrganizationPrincipal::Administrator(_) => owner.ok_or(Error::Invalid)?,
            OrganizationPrincipal::Customer(user, _) => {
                if !allowed || owner.is_some_and(|id| *id.as_uuid() != user) {
                    return Err(Error::Forbidden);
                }
                IdentityId::from_uuid(user)
            }
        };
        eligible_user(&mut tx, directory, owner).await?;
        let id = IdentityId::from_uuid(Uuid::new_v4());
        sqlx::query(
            "INSERT INTO customer_organizations(identity_directory_id,id,name) VALUES($1,$2,$3)",
        )
        .bind(directory.as_uuid())
        .bind(id.as_uuid())
        .bind(&name)
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
        sqlx::query("INSERT INTO customer_organization_memberships(identity_directory_id,organization_id,user_id,role) VALUES($1,$2,$3,'owner')").bind(directory.as_uuid()).bind(id.as_uuid()).bind(owner.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        org_audit(&mut tx, &actor, directory, "organization.created", id, 1).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(Organization {
            id,
            name,
            enabled: true,
            revision: 1,
        })
    }
    async fn organizations(
        &self,
        actor: OrganizationActor<'_>,
        directory: IdentityDirectoryId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> Result<Vec<Organization>, Error> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let actor = authorize_org(
            self,
            &mut tx,
            actor,
            directory,
            None,
            "organizations.read",
            OrganizationAccess::Read,
        )
        .await?;
        let user = match actor {
            OrganizationPrincipal::Customer(user, _) => Some(user),
            _ => None,
        };
        let ids:Vec<Uuid>=sqlx::query_scalar("SELECT o.id FROM customer_organizations o WHERE o.identity_directory_id=$1 AND ($2::uuid IS NULL OR EXISTS(SELECT 1 FROM customer_organization_memberships m WHERE m.identity_directory_id=o.identity_directory_id AND m.organization_id=o.id AND m.user_id=$2 AND m.active)) AND ($3::uuid IS NULL OR o.id>$3) ORDER BY o.id LIMIT $4").bind(directory.as_uuid()).bind(user).bind(after.map(|id|*id.as_uuid())).bind(limit as i64).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let mut rows = Vec::new();
        for id in ids {
            rows.push(organization(&mut tx, directory, IdentityId::from_uuid(id)).await?);
        }
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(rows)
    }
    async fn organization(
        &self,
        actor: OrganizationActor<'_>,
        directory: IdentityDirectoryId,
        id: IdentityId,
    ) -> Result<Organization, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_org(
            self,
            &mut tx,
            actor,
            directory,
            Some(id),
            "organizations.read",
            OrganizationAccess::Read,
        )
        .await?;
        let result = organization(&mut tx, directory, id).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
    async fn mutate_organization(
        &self,
        actor: OrganizationActor<'_>,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
        mutation: OrganizationMutation,
    ) -> Result<Organization, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let actor = authorize_org(
            self,
            &mut tx,
            actor,
            directory,
            Some(id),
            "organizations.write",
            OrganizationAccess::Owner,
        )
        .await?;
        let mut result = organization(&mut tx, directory, id).await?;
        if result.revision != revision || revision >= i64::MAX as u64 {
            return Err(Error::Conflict);
        }
        match mutation {
            OrganizationMutation::Rename(name) => {
                if !valid_name(&name) {
                    return Err(Error::Invalid);
                }
                result.name = name;
            }
            OrganizationMutation::SetEnabled(enabled) => result.enabled = enabled,
        };
        result.revision += 1;
        sqlx::query("UPDATE customer_organizations SET name=$3,enabled=$4,revision=$5 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).bind(&result.name).bind(result.enabled).bind(result.revision as i64).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        org_audit(
            &mut tx,
            &actor,
            directory,
            "organization.updated",
            id,
            result.revision,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
    async fn organization_members(
        &self,
        actor: OrganizationActor<'_>,
        directory: IdentityDirectoryId,
        id: IdentityId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> Result<Vec<OrganizationMember>, Error> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_org(
            self,
            &mut tx,
            actor,
            directory,
            Some(id),
            "organizations.write",
            OrganizationAccess::Read,
        )
        .await?;
        organization(&mut tx, directory, id).await?;
        let ids:Vec<Uuid>=sqlx::query_scalar("SELECT user_id FROM customer_organization_memberships WHERE identity_directory_id=$1 AND organization_id=$2 AND ($3::uuid IS NULL OR user_id>$3) ORDER BY user_id LIMIT $4").bind(directory.as_uuid()).bind(id.as_uuid()).bind(after.map(|id|*id.as_uuid())).bind(limit as i64).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let mut rows = Vec::new();
        for user in ids {
            rows.push(member(&mut tx, directory, id, IdentityId::from_uuid(user)).await?);
        }
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(rows)
    }
    async fn change_organization_member(
        &self,
        actor: OrganizationActor<'_>,
        directory: IdentityDirectoryId,
        id: IdentityId,
        user: IdentityId,
        revision: u64,
        role: Option<OrganizationRole>,
    ) -> Result<OrganizationMember, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let actor = authorize_org(
            self,
            &mut tx,
            actor,
            directory,
            Some(id),
            "organizations.write",
            OrganizationAccess::Members,
        )
        .await?;
        let mut result = member(&mut tx, directory, id, user).await?;
        if revision != result.revision || revision >= i64::MAX as u64 {
            return Err(Error::Conflict);
        }
        let authority = match actor {
            OrganizationPrincipal::Administrator(_) => OrganizationRole::Owner,
            OrganizationPrincipal::Customer(_, role) => role.ok_or(Error::Forbidden)?,
        };
        if !authority.may_change(result.role, role) {
            return Err(Error::Forbidden);
        }
        match role {
            Some(role) => result.role = role,
            None => result.active = false,
        };
        result.revision += 1;
        sqlx::query("UPDATE customer_organization_memberships SET role=$4,active=$5,revision=$6 WHERE identity_directory_id=$1 AND organization_id=$2 AND user_id=$3").bind(directory.as_uuid()).bind(id.as_uuid()).bind(user.as_uuid()).bind(result.role.as_str()).bind(result.active).bind(result.revision as i64).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        org_audit(
            &mut tx,
            &actor,
            directory,
            "organization.member_changed",
            user,
            result.revision,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
    async fn transfer_organization(
        &self,
        actor: OrganizationActor<'_>,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
        new_owner: IdentityId,
    ) -> Result<Organization, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let actor = authorize_org(
            self,
            &mut tx,
            actor,
            directory,
            Some(id),
            "organizations.write",
            OrganizationAccess::Owner,
        )
        .await?;
        let mut result = organization(&mut tx, directory, id).await?;
        if result.revision != revision || revision >= i64::MAX as u64 {
            return Err(Error::Conflict);
        }
        let target = member(&mut tx, directory, id, new_owner).await?;
        if !target.active || target.role == OrganizationRole::Owner {
            return Err(Error::Conflict);
        }
        eligible_user(&mut tx, directory, new_owner).await?;
        let changed=sqlx::query("UPDATE customer_organization_memberships SET role='admin',revision=revision+1 WHERE identity_directory_id=$1 AND organization_id=$2 AND role='owner' AND active").bind(directory.as_uuid()).bind(id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?.rows_affected();
        if changed != 1 {
            return Err(Error::Conflict);
        }
        sqlx::query("UPDATE customer_organization_memberships SET role='owner',revision=revision+1 WHERE identity_directory_id=$1 AND organization_id=$2 AND user_id=$3").bind(directory.as_uuid()).bind(id.as_uuid()).bind(new_owner.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_organizations SET revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        result.revision += 1;
        org_audit(
            &mut tx,
            &actor,
            directory,
            "organization.ownership_transferred",
            id,
            result.revision,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
}
