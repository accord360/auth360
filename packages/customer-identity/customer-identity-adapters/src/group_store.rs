//! Group and membership persistence with composite ownership and current permission checks.
use crate::{
    directory_store::{authorize_directory, directory_audit},
    identity_store::PgIdentityStore,
};
use customer_identity_application::{
    administration::{AdministrationError as Error, AdministratorContext},
    group::{Group, GroupAdministration, GroupMembers, GroupMembership},
};
use customer_identity_domain::{customer::validate_display_name, group::GroupStatus};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Raw group projection, translated into explicit lifecycle values.
#[derive(sqlx::FromRow)]
struct GroupRow {
    /// Group identity within its directory.
    id: Uuid,
    /// Immutable directory owner.
    identity_directory_id: Uuid,
    /// Display-only name.
    name: String,
    /// Checked persisted lifecycle.
    status: String,
    /// Optimistic revision.
    revision: i64,
}
impl GroupRow {
    /// Unknown storage states fail closed.
    fn domain(self) -> Result<Group, Error> {
        Ok(Group {
            id: IdentityId::from_uuid(self.id),
            directory: IdentityDirectoryId::from_uuid(self.identity_directory_id),
            name: self.name,
            status: GroupStatus::parse(&self.status).ok_or(Error::Unavailable)?,
            revision: self.revision as u64,
        })
    }
}
/// Membership projection preserves removed history and derives current eligibility.
#[derive(sqlx::FromRow)]
struct MembershipRow {
    /// Stable membership identity.
    id: Uuid,
    /// Directory-local group.
    group_id: Uuid,
    /// Directory-local user.
    user_id: Uuid,
    /// Membership has not been removed.
    active: bool,
    /// Current user eligibility.
    user_active: bool,
    /// Current group lifecycle.
    group_status: String,
    /// Optimistic revision.
    revision: i64,
}
impl MembershipRow {
    /// Membership eligibility never implies application assignment or scopes.
    fn domain(self) -> Result<GroupMembership, Error> {
        Ok(GroupMembership {
            id: IdentityId::from_uuid(self.id),
            group: IdentityId::from_uuid(self.group_id),
            user: IdentityId::from_uuid(self.user_id),
            active: self.active,
            eligible: GroupStatus::parse(&self.group_status)
                .ok_or(Error::Unavailable)?
                .membership_eligible(self.active, self.user_active),
            revision: self.revision as u64,
        })
    }
}
/// Checks exact-directory existence/lifecycle after authority, avoiding foreign disclosure.
async fn directory(
    tx: &mut Transaction<'_, Postgres>,
    id: IdentityDirectoryId,
    write: bool,
) -> Result<(), Error> {
    let state: Option<String> =
        sqlx::query_scalar("SELECT status FROM identity_directories WHERE id=$1")
            .bind(id.as_uuid())
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| Error::Unavailable)?;
    match state.as_deref() {
        None => Err(Error::NotFound),
        Some("retired") if write => Err(Error::Conflict),
        _ => Ok(()),
    }
}
/// Reads a nonretired group only within the trusted directory.
async fn group(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    id: IdentityId,
) -> Result<Group, Error> {
    sqlx::query_as::<_,GroupRow>("SELECT id,identity_directory_id,name,status,revision FROM customer_groups WHERE identity_directory_id=$1 AND id=$2 AND status<>'retired'").bind(directory.as_uuid()).bind(id.as_uuid()).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)?.domain()
}
/// Rejects unrepresentable or overflowing revision values before writes.
fn revision(value: u64) -> Result<(), Error> {
    if value == 0 || value >= i64::MAX as u64 {
        Err(Error::Invalid)
    } else {
        Ok(())
    }
}
impl GroupAdministration for PgIdentityStore {
    /// Creates the group and scoped administrator audit atomically.
    async fn create_group(
        &self,
        actor: AdministratorContext,
        scope: IdentityDirectoryId,
        name: String,
    ) -> Result<Group, Error> {
        validate_display_name(&name).map_err(|_| Error::Invalid)?;
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *scope.as_uuid(), "groups.write").await?;
        directory(&mut tx, scope, true).await?;
        let id = IdentityId::from_uuid(Uuid::new_v4());
        sqlx::query("INSERT INTO customer_groups(identity_directory_id,id,name) VALUES($1,$2,$3)")
            .bind(scope.as_uuid())
            .bind(id.as_uuid())
            .bind(&name)
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
        directory_audit(
            &mut tx,
            actor,
            *scope.as_uuid(),
            "group.created",
            *id.as_uuid(),
            1,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(Group {
            id,
            directory: scope,
            name,
            status: GroupStatus::Active,
            revision: 1,
        })
    }
    /// Reads after current groups.read authorization.
    async fn read_group(
        &self,
        actor: AdministratorContext,
        scope: IdentityDirectoryId,
        id: IdentityId,
    ) -> Result<Group, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *scope.as_uuid(), "groups.read").await?;
        let value = group(&mut tx, scope, id).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(value)
    }
    /// Lists only same-directory nonretired groups with a bounded keyset.
    async fn list_groups(
        &self,
        actor: AdministratorContext,
        scope: IdentityDirectoryId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> Result<Vec<Group>, Error> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *scope.as_uuid(), "groups.read").await?;
        directory(&mut tx, scope, false).await?;
        let rows=sqlx::query_as::<_,GroupRow>("SELECT id,identity_directory_id,name,status,revision FROM customer_groups WHERE identity_directory_id=$1 AND status<>'retired' AND ($2::uuid IS NULL OR id>$2) ORDER BY id LIMIT $3").bind(scope.as_uuid()).bind(after.map(|v|*v.as_uuid())).bind(limit as i64).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let values = rows
            .into_iter()
            .map(GroupRow::domain)
            .collect::<Result<Vec<_>, _>>()?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(values)
    }
    /// Retirement is exposed only through the explicit delete operation.
    async fn update_group(
        &self,
        actor: AdministratorContext,
        scope: IdentityDirectoryId,
        id: IdentityId,
        expected: u64,
        name: String,
        status: GroupStatus,
    ) -> Result<Group, Error> {
        revision(expected)?;
        validate_display_name(&name).map_err(|_| Error::Invalid)?;
        if status == GroupStatus::Retired {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *scope.as_uuid(), "groups.write").await?;
        directory(&mut tx, scope, true).await?;
        let mut value = group(&mut tx, scope, id).await?;
        if value.revision != expected || !value.status.may_transition(status) {
            return Err(Error::Conflict);
        }
        sqlx::query("UPDATE customer_groups SET name=$3,status=$4,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(scope.as_uuid()).bind(id.as_uuid()).bind(&name).bind(status.as_str()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        directory_audit(
            &mut tx,
            actor,
            *scope.as_uuid(),
            "group.updated",
            *id.as_uuid(),
            expected as i64 + 1,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        value.name = name;
        value.status = status;
        value.revision += 1;
        Ok(value)
    }
    /// Logical deletion preserves identities for future grant/replay references.
    async fn retire_group(
        &self,
        actor: AdministratorContext,
        scope: IdentityDirectoryId,
        id: IdentityId,
        expected: u64,
    ) -> Result<(), Error> {
        revision(expected)?;
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *scope.as_uuid(), "groups.write").await?;
        directory(&mut tx, scope, true).await?;
        let value = group(&mut tx, scope, id).await?;
        if value.revision != expected {
            return Err(Error::Conflict);
        }
        sqlx::query("UPDATE customer_groups SET status='retired',revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(scope.as_uuid()).bind(id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        directory_audit(
            &mut tx,
            actor,
            *scope.as_uuid(),
            "group.retired",
            *id.as_uuid(),
            expected as i64 + 1,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(())
    }
}
impl GroupMembers for PgIdentityStore {
    /// Returns current eligibility so disabled groups and users are never reported as effective members.
    async fn members(
        &self,
        actor: AdministratorContext,
        scope: IdentityDirectoryId,
        group_id: IdentityId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> Result<Vec<GroupMembership>, Error> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *scope.as_uuid(), "groups.read").await?;
        group(&mut tx, scope, group_id).await?;
        let rows=sqlx::query_as::<_,MembershipRow>("SELECT m.id,m.group_id,m.user_id,m.active,(u.status='active' AND d.status='active') AS user_active,g.status AS group_status,m.revision FROM customer_group_memberships m JOIN customer_groups g ON (g.identity_directory_id,g.id)=(m.identity_directory_id,m.group_id) JOIN customer_users u ON (u.identity_directory_id,u.id)=(m.identity_directory_id,m.user_id) JOIN identity_directories d ON d.id=m.identity_directory_id WHERE m.identity_directory_id=$1 AND m.group_id=$2 AND ($3::uuid IS NULL OR m.id>$3) ORDER BY m.id LIMIT $4").bind(scope.as_uuid()).bind(group_id.as_uuid()).bind(after.map(|v|*v.as_uuid())).bind(limit as i64).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let values = rows
            .into_iter()
            .map(MembershipRow::domain)
            .collect::<Result<Vec<_>, _>>()?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(values)
    }
    /// Re-adding a removed membership requires its last observed revision, preventing stale reactivation.
    async fn add_member(
        &self,
        actor: AdministratorContext,
        scope: IdentityDirectoryId,
        group_id: IdentityId,
        user: IdentityId,
        expected: Option<u64>,
    ) -> Result<GroupMembership, Error> {
        if let Some(value) = expected {
            revision(value)?;
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *scope.as_uuid(), "groups.write").await?;
        directory(&mut tx, scope, true).await?;
        if group(&mut tx, scope, group_id).await?.status != GroupStatus::Active {
            return Err(Error::Conflict);
        }
        let status:Option<String>=sqlx::query_scalar("SELECT CASE WHEN d.status='active' THEN u.status ELSE 'suspended' END FROM customer_users u JOIN identity_directories d ON d.id=u.identity_directory_id WHERE u.identity_directory_id=$1 AND u.id=$2").bind(scope.as_uuid()).bind(user.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        match status.as_deref() {
            None => return Err(Error::NotFound),
            Some("active") => {}
            _ => return Err(Error::Conflict),
        }
        let prior:Option<(Uuid,bool,i64)>=sqlx::query_as("SELECT id,active,revision FROM customer_group_memberships WHERE identity_directory_id=$1 AND group_id=$2 AND user_id=$3").bind(scope.as_uuid()).bind(group_id.as_uuid()).bind(user.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let (id, next) = match prior {
            Some((id, false, revision)) if expected == Some(revision as u64) => {
                (IdentityId::from_uuid(id), revision + 1)
            }
            Some(_) => return Err(Error::Conflict),
            None if expected.is_none() => (IdentityId::from_uuid(Uuid::new_v4()), 1),
            None => return Err(Error::Conflict),
        };
        sqlx::query("INSERT INTO customer_group_memberships(identity_directory_id,id,group_id,user_id) VALUES($1,$2,$3,$4) ON CONFLICT(identity_directory_id,group_id,user_id) DO UPDATE SET active=true,revision=customer_group_memberships.revision+1").bind(scope.as_uuid()).bind(id.as_uuid()).bind(group_id.as_uuid()).bind(user.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        directory_audit(
            &mut tx,
            actor,
            *scope.as_uuid(),
            "group.member_added",
            *id.as_uuid(),
            next,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(GroupMembership {
            id,
            group: group_id,
            user,
            active: true,
            eligible: true,
            revision: next as u64,
        })
    }
    /// Removal and its audit commit together; foreign membership selectors return NotFound.
    async fn remove_member(
        &self,
        actor: AdministratorContext,
        scope: IdentityDirectoryId,
        group_id: IdentityId,
        id: IdentityId,
        expected: u64,
    ) -> Result<(), Error> {
        revision(expected)?;
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *scope.as_uuid(), "groups.write").await?;
        directory(&mut tx, scope, true).await?;
        group(&mut tx, scope, group_id).await?;
        let prior:Option<(bool,i64)>=sqlx::query_as("SELECT active,revision FROM customer_group_memberships WHERE identity_directory_id=$1 AND group_id=$2 AND id=$3").bind(scope.as_uuid()).bind(group_id.as_uuid()).bind(id.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let (active, revision) = prior.ok_or(Error::NotFound)?;
        if expected != revision as u64 {
            return Err(Error::Conflict);
        }
        if active {
            sqlx::query("UPDATE customer_group_memberships SET active=false,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(scope.as_uuid()).bind(id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            directory_audit(
                &mut tx,
                actor,
                *scope.as_uuid(),
                "group.member_removed",
                *id.as_uuid(),
                revision + 1,
            )
            .await?;
        }
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(())
    }
}
