//! Workspace mutations serialize authorization, revisions and audit atomically.
use auth360_platform_domain::Role;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// Safe workspace operation failure.
#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    /// Workspace or member is absent or outside the caller’s scope.
    NotFound,
    /// No current authority in this workspace.
    Forbidden,
    /// The caller's revision is stale, or the last-owner rule would be broken.
    Conflict,
    /// Invalid bounded input.
    Invalid,
    /// The principal has exhausted the bounded team creation allowance.
    Quota,
    /// Database or audit could not commit.
    Unavailable,
}

async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    workspace: Uuid,
    actor: Uuid,
    action: &str,
    resource: Uuid,
) -> Result<(), Error> {
    sqlx::query("INSERT INTO platform_audit(id,workspace_id,actor_id,action,resource_id) VALUES($1,$2,$3,$4,$5)")
        .bind(Uuid::new_v4()).bind(workspace).bind(actor).bind(action).bind(resource)
        .execute(&mut **tx).await.map_err(|_| Error::Unavailable)?;
    Ok(())
}

/// Create a team for an already authenticated, currently enabled principal.
pub async fn create_team(pool: &PgPool, actor: Uuid, name: &str) -> Result<Uuid, Error> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(Error::Invalid);
    }
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    let enabled: Option<bool> =
        sqlx::query_scalar("SELECT enabled FROM platform_principals WHERE id=$1 FOR UPDATE")
            .bind(actor)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
    if enabled != Some(true) {
        return Err(Error::Forbidden);
    }
    // Serialize on the creator, so parallel requests and ownership transfers
    // cannot bypass the installation's lifetime team-creation safety bound.
    let created: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM platform_audit a JOIN platform_workspaces w ON w.id=a.workspace_id WHERE a.actor_id=$1 AND a.action='workspace.created' AND w.kind='team'",
    )
    .bind(actor)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| Error::Unavailable)?;
    if created >= 20 {
        return Err(Error::Quota);
    }
    let workspace = Uuid::new_v4();
    sqlx::query("INSERT INTO platform_workspaces(id,kind,name) VALUES($1,'team',$2)")
        .bind(workspace)
        .bind(name)
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
    sqlx::query(
        "INSERT INTO platform_memberships(workspace_id,principal_id,role) VALUES($1,$2,'owner')",
    )
    .bind(workspace)
    .bind(actor)
    .execute(&mut *tx)
    .await
    .map_err(|_| Error::Unavailable)?;
    audit(&mut tx, workspace, actor, "workspace.created", workspace).await?;
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(workspace)
}

/// Change/remove an existing team member. Invitation acceptance is a separate
/// operation; this function never silently adds a principal by supplied ID.
pub async fn change_member(
    pool: &PgPool,
    actor: Uuid,
    workspace: Uuid,
    target: Uuid,
    requested: Option<Role>,
    revision: i64,
) -> Result<i64, Error> {
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    // Every membership writer locks the workspace first. This closes concurrent
    // last-owner removal and stale authorization races across different members.
    let row: Option<(String, i64)> =
        sqlx::query_as("SELECT kind,revision FROM platform_workspaces WHERE id=$1 FOR UPDATE")
            .bind(workspace)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
    let (kind, current_revision) = row.ok_or(Error::NotFound)?;
    let role: Option<String> = sqlx::query_scalar("SELECT m.role FROM platform_memberships m JOIN platform_principals p ON p.id=m.principal_id WHERE m.workspace_id=$1 AND m.principal_id=$2 AND p.enabled")
        .bind(workspace).bind(actor).fetch_optional(&mut *tx).await.map_err(|_| Error::Unavailable)?;
    let role = role
        .as_deref()
        .and_then(Role::parse)
        .ok_or(Error::NotFound)?;
    let current: Option<String> = sqlx::query_scalar(
        "SELECT role FROM platform_memberships WHERE workspace_id=$1 AND principal_id=$2",
    )
    .bind(workspace)
    .bind(target)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| Error::Unavailable)?;
    let current = current
        .as_deref()
        .and_then(Role::parse)
        .ok_or(Error::NotFound)?;
    if !role.permits_membership_change(Some(current), requested) {
        return Err(Error::Forbidden);
    }
    if kind != "team" || current_revision != revision {
        return Err(Error::Conflict);
    }
    if current == Role::Owner && requested != Some(Role::Owner) {
        let owners: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_memberships m JOIN platform_principals p ON p.id=m.principal_id WHERE m.workspace_id=$1 AND m.role='owner' AND p.enabled")
            .bind(workspace).fetch_one(&mut *tx).await.map_err(|_| Error::Unavailable)?;
        if owners <= 1 {
            return Err(Error::Conflict);
        }
    }
    if let Some(requested) = requested {
        sqlx::query("UPDATE platform_memberships SET role=$3,updated_at=now() WHERE workspace_id=$1 AND principal_id=$2")
            .bind(workspace).bind(target).bind(requested.as_str()).execute(&mut *tx).await.map_err(|_| Error::Unavailable)?;
    } else {
        sqlx::query("DELETE FROM platform_memberships WHERE workspace_id=$1 AND principal_id=$2")
            .bind(workspace)
            .bind(target)
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
    }
    let next = current_revision.checked_add(1).ok_or(Error::Conflict)?;
    sqlx::query("UPDATE platform_workspaces SET revision=$2,updated_at=now() WHERE id=$1")
        .bind(workspace)
        .bind(next)
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
    audit(
        &mut tx,
        workspace,
        actor,
        if requested.is_some() {
            "membership.role_changed"
        } else {
            "membership.removed"
        },
        target,
    )
    .await?;
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(next)
}

/// Owner-only workspace display settings, with current revision and atomic audit.
pub async fn rename(
    pool: &PgPool,
    workspace: Uuid,
    actor: Uuid,
    name: &str,
    revision: i64,
) -> Result<(), Error> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(Error::Invalid);
    }
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    crate::deployments::authorize(
        &mut tx,
        workspace,
        actor,
        auth360_platform_domain::Action::UpdateSettings,
    )
    .await
    .map_err(|error| match error {
        crate::deployments::Error::NotFound => Error::NotFound,
        crate::deployments::Error::Unavailable => Error::Unavailable,
        _ => Error::Forbidden,
    })?;
    let changed=sqlx::query("UPDATE platform_workspaces SET name=$3,revision=revision+1,updated_at=now() WHERE id=$1 AND revision=$2").bind(workspace).bind(revision).bind(name).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?.rows_affected();
    if changed != 1 {
        return Err(Error::Conflict);
    }
    audit(&mut tx, workspace, actor, "workspace.renamed", workspace).await?;
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(())
}
