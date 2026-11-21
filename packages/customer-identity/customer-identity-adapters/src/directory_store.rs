//! Directory administration with transactionally current administrator authority.
use crate::identity_store::PgIdentityStore;
use customer_identity_application::administration::{
    AdministrationError as Error, AdministratorContext, DirectoryAdministration, DirectoryMutation,
    DirectoryReader,
};
use customer_identity_domain::directory::{
    DirectoryError, DirectoryStatus, IdentityDirectory, SignupPolicy,
};
use identity_core_application::session::token::SessionToken;
use identity_core_domain::{
    identity::{IdentityDirectoryId, IdentityId, IdentityRef, IdentityScope},
    session::SessionId,
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Directory-specific atomic adapter with a startup-validated immutable issuer origin.
#[derive(Clone)]
pub struct PgDirectoryStore {
    /// Shared transaction/identity infrastructure.
    pub identities: PgIdentityStore,
    /// Configured immutable origin checked against deployment metadata.
    pub public_origin: String,
}
/// Authentication and authorization are distinct checks, both transactionally current.
impl PgIdentityStore {
    /// Resolves proof into a context whose session and revision are rechecked at use.
    pub(crate) async fn administrator_context(
        &self,
        token: &SessionToken,
    ) -> Result<AdministratorContext, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let actor = self
            .actor(&mut tx, IdentityScope::Management, token, false)
            .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(AdministratorContext {
            actor: IdentityRef::new(
                IdentityId::from_uuid(actor.owner),
                IdentityScope::Management,
            ),
            session_id: SessionId::from_uuid(actor.id),
            security_revision: actor.current_revision as u64,
        })
    }
}
/// Rechecks the previously authenticated proof's backing session under the mutation lock.
pub(crate) async fn validate_administrator(
    tx: &mut Transaction<'_, Postgres>,
    actor: AdministratorContext,
) -> Result<bool, Error> {
    if actor.actor.scope() != IdentityScope::Management {
        return Err(Error::Unauthenticated);
    }
    let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_administrators u JOIN customer_administrator_sessions s ON s.administrator_id=u.id WHERE u.id=$1 AND s.id=$2 AND u.status='active' AND NOT u.must_rotate_credential AND NOT s.revoked AND u.security_revision=$3 AND s.security_revision=u.security_revision AND s.issued_at_seconds<=extract(epoch FROM clock_timestamp()) AND s.expires_at_seconds>extract(epoch FROM clock_timestamp()))").bind(actor.actor.id().as_uuid()).bind(actor.session_id.as_uuid()).bind(actor.security_revision as i64).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    if !valid {
        return Err(Error::Unauthenticated);
    }
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_administrator_grants WHERE administrator_id=$1 AND deployment_owner)").bind(actor.actor.id().as_uuid()).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)
}
/// Directory mutation/read permission never follows from a grant in another directory.
pub(crate) async fn authorize_directory(
    tx: &mut Transaction<'_, Postgres>,
    actor: AdministratorContext,
    id: Uuid,
    permission: &str,
) -> Result<(), Error> {
    if validate_administrator(tx, actor).await? {
        return Ok(());
    }
    let permissions:Option<Vec<String>>=sqlx::query_scalar("SELECT permissions FROM customer_administrator_grants WHERE administrator_id=$1 AND identity_directory_id=$2").bind(actor.actor.id().as_uuid()).bind(id).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    match permissions {
        None => Err(Error::NotFound),
        Some(values) if values.iter().any(|v| v == permission) => Ok(()),
        Some(_) => Err(Error::Forbidden),
    }
}
/// Persistence projection translated into validated domain values.
#[derive(sqlx::FromRow)]
struct DirectoryRow {
    /// Directory scope ID.
    id: Uuid,
    /// Display name.
    name: String,
    /// Immutable issuer.
    issuer: String,
    /// Persisted lifecycle value.
    status: String,
    /// Persisted enrollment policy.
    signup_policy: String,
    /// Explicit customer organization creation policy.
    allow_organization_creation: bool,
    allow_agent_delegation: bool,
    /// Current revision.
    revision: i64,
}
/// Rejects unknown persisted state instead of interpreting it as active.
impl DirectoryRow {
    /// Reconstitutes only supported domain states.
    fn domain(self) -> Result<IdentityDirectory, Error> {
        let status = match self.status.as_str() {
            "active" => DirectoryStatus::Active,
            "disabled" => DirectoryStatus::Disabled,
            "retired" => DirectoryStatus::Retired,
            _ => return Err(Error::Unavailable),
        };
        let signup = match self.signup_policy.as_str() {
            "open" => SignupPolicy::Open,
            "invite_only" => SignupPolicy::InviteOnly,
            "closed" => SignupPolicy::Closed,
            _ => return Err(Error::Unavailable),
        };
        IdentityDirectory::restore(
            IdentityDirectoryId::from_uuid(self.id),
            self.name,
            self.issuer,
            status,
            signup,
            self.revision as u64,
            self.allow_organization_creation,
        )
        .map(|d| d.with_agent_delegation(self.allow_agent_delegation))
        .map_err(|_| Error::Unavailable)
    }
}
/// Maps a domain lifecycle into the database's checked vocabulary.
fn status(value: DirectoryStatus) -> &'static str {
    match value {
        DirectoryStatus::Active => "active",
        DirectoryStatus::Disabled => "disabled",
        DirectoryStatus::Retired => "retired",
    }
}
/// Maps the enrollment policy without serializing internal Rust enum layout.
fn signup(value: SignupPolicy) -> &'static str {
    match value {
        SignupPolicy::Open => "open",
        SignupPolicy::InviteOnly => "invite_only",
        SignupPolicy::Closed => "closed",
    }
}
/// Appends attribution in the administrator plane and exact target directory.
pub(crate) async fn directory_audit(
    tx: &mut Transaction<'_, Postgres>,
    actor: AdministratorContext,
    id: Uuid,
    action: &str,
    target: Uuid,
    revision: i64,
) -> Result<(), Error> {
    sqlx::query("INSERT INTO customer_administration_audit(id,identity_directory_id,administrator_id,actor_kind,action,target_id,revision) VALUES ($1,$2,$3,'administrator',$4,$5,$6)").bind(Uuid::new_v4()).bind(id).bind(actor.actor.id().as_uuid()).bind(action).bind(target).bind(revision).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    Ok(())
}
/// All mutations share the identity issuance lock and commit audit atomically.
impl DirectoryAdministration for PgDirectoryStore {
    /// Only deployment owners create new independent identity boundaries.
    async fn create(
        &self,
        actor: AdministratorContext,
        name: String,
    ) -> Result<IdentityDirectory, Error> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        if !validate_administrator(&mut tx, actor).await? {
            return Err(Error::Forbidden);
        }
        let id = Uuid::new_v4();
        let directory = IdentityDirectory::new(
            IdentityDirectoryId::from_uuid(id),
            name,
            format!("{}/directories/{id}", self.public_origin),
        )
        .map_err(|_| Error::Invalid)?;
        sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES ($1,$2,$3,'active','closed')").bind(id).bind(directory.name()).bind(directory.issuer()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        directory_audit(&mut tx, actor, id, "directory.created", id, 1).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(directory)
    }
    /// Domain invariants and current transaction authority both govern lifecycle changes.
    async fn mutate(
        &self,
        actor: AdministratorContext,
        id: IdentityDirectoryId,
        revision: u64,
        mutation: DirectoryMutation,
    ) -> Result<IdentityDirectory, Error> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *id.as_uuid(), "directory.write").await?;
        let row=sqlx::query_as::<_,DirectoryRow>("SELECT id,name,issuer,status,signup_policy,revision,allow_organization_creation,allow_agent_delegation FROM identity_directories WHERE id=$1").bind(id.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)?;
        let mut directory = row.domain()?;
        let action = match &mutation {
            DirectoryMutation::Update { .. } | DirectoryMutation::Settings { .. } => {
                "directory.updated"
            }
            DirectoryMutation::Transition(DirectoryStatus::Active) => "directory.enabled",
            DirectoryMutation::Transition(DirectoryStatus::Disabled) => "directory.disabled",
            DirectoryMutation::Transition(DirectoryStatus::Retired) => "directory.retired",
        };
        let result = match mutation {
            DirectoryMutation::Update {
                name,
                signup_policy,
            } => directory.update(revision, name, signup_policy),
            DirectoryMutation::Settings {
                signup_policy,
                allow_organization_creation,
                allow_agent_delegation,
            } => directory.update_settings(
                revision,
                signup_policy,
                allow_organization_creation,
                allow_agent_delegation,
            ),
            DirectoryMutation::Transition(state) => directory.transition(revision, state),
        };
        result.map_err(|error| match error {
            DirectoryError::Conflict | DirectoryError::Retired => Error::Conflict,
            DirectoryError::Invalid => Error::Invalid,
        })?;
        sqlx::query("UPDATE identity_directories SET name=$2,status=$3,signup_policy=$4,revision=$5,allow_organization_creation=$6,allow_agent_delegation=$7 WHERE id=$1").bind(id.as_uuid()).bind(directory.name()).bind(status(directory.status())).bind(signup(directory.signup_policy())).bind(directory.revision() as i64).bind(directory.allow_organization_creation()).bind(directory.allow_agent_delegation()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        directory_audit(
            &mut tx,
            actor,
            *id.as_uuid(),
            action,
            *id.as_uuid(),
            directory.revision() as i64,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(directory)
    }
}
/// Read paths filter before projecting directory metadata.
impl DirectoryReader for PgDirectoryStore {
    /// Foreign/missing directories are indistinguishable to a scoped administrator.
    async fn read(
        &self,
        actor: AdministratorContext,
        id: IdentityDirectoryId,
    ) -> Result<IdentityDirectory, Error> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *id.as_uuid(), "directory.read").await?;
        let row=sqlx::query_as::<_,DirectoryRow>("SELECT id,name,issuer,status,signup_policy,revision,allow_organization_creation,allow_agent_delegation FROM identity_directories WHERE id=$1").bind(id.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        row.domain()
    }
    /// Keyset pagination excludes directories without current read authority.
    async fn list(
        &self,
        actor: AdministratorContext,
        after: Option<IdentityDirectoryId>,
        limit: u16,
    ) -> Result<Vec<IdentityDirectory>, Error> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let owner = validate_administrator(&mut tx, actor).await?;
        let rows=sqlx::query_as::<_,DirectoryRow>("SELECT d.id,d.name,d.issuer,d.status,d.signup_policy,d.revision,d.allow_organization_creation,d.allow_agent_delegation FROM identity_directories d WHERE ($1 OR EXISTS(SELECT 1 FROM customer_administrator_grants g WHERE g.administrator_id=$2 AND g.identity_directory_id=d.id AND 'directory.read'=ANY(g.permissions))) AND ($3::uuid IS NULL OR d.id>$3) ORDER BY d.id LIMIT $4").bind(owner).bind(actor.actor.id().as_uuid()).bind(after.map(|id|*id.as_uuid())).bind(limit as i64).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        rows.into_iter().map(DirectoryRow::domain).collect()
    }
}
